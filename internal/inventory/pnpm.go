package inventory

import (
	"fmt"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/mpsoares/vigil/internal/model"
)

type pnpmLockFile struct {
	LockfileVersion      any                        `yaml:"lockfileVersion"`
	Importers            map[string]pnpmImporter    `yaml:"importers"`
	Dependencies         map[string]any             `yaml:"dependencies"`
	DevDependencies      map[string]any             `yaml:"devDependencies"`
	OptionalDependencies map[string]any             `yaml:"optionalDependencies"`
	Packages             map[string]pnpmPackageMeta `yaml:"packages"`
	Snapshots            map[string]pnpmSnapshot    `yaml:"snapshots"`
}

type pnpmImporter struct {
	Dependencies         map[string]pnpmDepSpec `yaml:"dependencies"`
	DevDependencies      map[string]pnpmDepSpec `yaml:"devDependencies"`
	OptionalDependencies map[string]pnpmDepSpec `yaml:"optionalDependencies"`
}

type pnpmDepSpec struct {
	Specifier string `yaml:"specifier"`
	Version   string `yaml:"version"`
}

type pnpmPackageMeta struct {
	Resolution struct {
		Tarball string `yaml:"tarball"`
	} `yaml:"resolution"`
	Dev                  bool              `yaml:"dev"`
	Optional             bool              `yaml:"optional"`
	Dependencies         map[string]string `yaml:"dependencies"`
	OptionalDependencies map[string]string `yaml:"optionalDependencies"`
}

type pnpmSnapshot struct {
	Optional             bool              `yaml:"optional"`
	Dependencies         map[string]string `yaml:"dependencies"`
	OptionalDependencies map[string]string `yaml:"optionalDependencies"`
}

// ParsePnpmLock parses pnpm-lock.yaml (v6 and v9) files, preserving workspaces,
// aliases, dev/optional flags, and shortest transitive introduction paths.
func ParsePnpmLock(lockPath, projectDisplayPath, inventoryDisplayPath string) (NPMParseResult, error) {
	raw, hash, err := ReadFileWithHash(lockPath)
	if err != nil {
		return NPMParseResult{}, fmt.Errorf("read %s: %w", lockPath, err)
	}

	var lock pnpmLockFile
	if err := yaml.Unmarshal(stripUTF8BOM(raw), &lock); err != nil {
		return NPMParseResult{}, fmt.Errorf("malformed pnpm-lock.yaml (%s): %w", inventoryDisplayPath, err)
	}

	res := NPMParseResult{
		InventoryFile: model.InventoryFile{
			Path:      inventoryDisplayPath,
			SHA256:    hash,
			Kind:      "pnpm-lock.yaml",
			Ecosystem: model.EcosystemNPM,
		},
		Occurrences:   []model.PackageOccurrence{},
		Unresolved:    []model.UnresolvedItem{},
		WorkspaceDirs: []string{},
	}

	// Normalize importers: v6/v9 multi-workspace uses importers; single-package v6 may put deps at top-level.
	importers := make(map[string]pnpmImporter)
	for impKey, imp := range lock.Importers {
		cleanKey := strings.TrimSuffix(filepath.ToSlash(strings.TrimSpace(impKey)), "/")
		if cleanKey == "" {
			cleanKey = "."
		}
		importers[cleanKey] = imp
	}
	if len(importers) == 0 && (len(lock.Dependencies) > 0 || len(lock.DevDependencies) > 0 || len(lock.OptionalDependencies) > 0) {
		importers["."] = pnpmImporter{
			Dependencies:         coercePnpmDepMap(lock.Dependencies),
			DevDependencies:      coercePnpmDepMap(lock.DevDependencies),
			OptionalDependencies: coercePnpmDepMap(lock.OptionalDependencies),
		}
	}

	projectDir := filepath.Dir(lockPath)
	impKeys := make([]string, 0, len(importers))
	for k := range importers {
		impKeys = append(impKeys, k)
		if k != "." {
			res.WorkspaceDirs = append(res.WorkspaceDirs, filepath.Join(projectDir, filepath.FromSlash(k)))
		}
	}
	sort.Strings(impKeys)

	// Build normalized package table from packages + snapshots (v9 stores deps in snapshots, v6 in packages).
	type pkgNode struct {
		key      string
		name     string
		version  string
		dev      bool
		optional bool
		tarball  string
		deps     map[string]string
		optDeps  map[string]string
	}
	nodesByNameVer := make(map[string]*pkgNode)
	var allNodes []*pkgNode

	pkgKeys := make([]string, 0, len(lock.Packages))
	for k := range lock.Packages {
		pkgKeys = append(pkgKeys, k)
	}
	sort.Strings(pkgKeys)

	for _, pk := range pkgKeys {
		meta := lock.Packages[pk]
		name, ver := parsePnpmPackageKey(pk)
		if name == "" {
			continue
		}
		nv := name + "@" + ver
		node := &pkgNode{
			key:      pk,
			name:     name,
			version:  ver,
			dev:      meta.Dev,
			optional: meta.Optional,
			tarball:  meta.Resolution.Tarball,
			deps:     cloneStringMap(meta.Dependencies),
			optDeps:  cloneStringMap(meta.OptionalDependencies),
		}
		nodesByNameVer[nv] = node
		allNodes = append(allNodes, node)
	}

	// Merge v9 snapshots (which contain dependency edges per resolved version).
	snapKeys := make([]string, 0, len(lock.Snapshots))
	for k := range lock.Snapshots {
		snapKeys = append(snapKeys, k)
	}
	sort.Strings(snapKeys)
	for _, sk := range snapKeys {
		snap := lock.Snapshots[sk]
		name, ver := parsePnpmPackageKey(sk)
		if name == "" {
			continue
		}
		nv := name + "@" + ver
		node, ok := nodesByNameVer[nv]
		if !ok {
			node = &pkgNode{
				key:      sk,
				name:     name,
				version:  ver,
				optional: snap.Optional,
				deps:     make(map[string]string),
				optDeps:  make(map[string]string),
			}
			nodesByNameVer[nv] = node
			allNodes = append(allNodes, node)
		}
		if snap.Optional {
			node.optional = true
		}
		for dn, dv := range snap.Dependencies {
			node.deps[dn] = dv
		}
		for dn, dv := range snap.OptionalDependencies {
			node.optDeps[dn] = dv
		}
	}

	resolvePnpmTarget := func(depName, rawVer string) *pkgNode {
		v := stripPnpmPeerSuffix(strings.TrimSpace(rawVer))
		if v == "" || strings.HasPrefix(v, "link:") || strings.HasPrefix(v, "workspace:") {
			return nil
		}
		// Alias format: "real-pkg@1.2.3" or "/real-pkg@1.2.3"
		if strings.Contains(v, "@") && !strings.HasPrefix(v, "@") {
			if n, vr := parsePnpmPackageKey(v); n != "" {
				if hit := nodesByNameVer[n+"@"+vr]; hit != nil {
					return hit
				}
			}
		}
		if strings.HasPrefix(v, "@") && strings.Count(v, "@") >= 2 {
			if n, vr := parsePnpmPackageKey(v); n != "" {
				if hit := nodesByNameVer[n+"@"+vr]; hit != nil {
					return hit
				}
			}
		}
		if hit := nodesByNameVer[depName+"@"+v]; hit != nil {
			return hit
		}
		return nil
	}

	rootLabel := path.Base(strings.ReplaceAll(projectDisplayPath, "\\", "/"))
	if rootLabel == "" || rootLabel == "." || rootLabel == "/" {
		rootLabel = projectDisplayPath
	}

	// Track direct contexts, shortest transitive paths, and prod/dev/opt reachability.
	type directHit struct {
		ctx        string
		localAlias string
		isDev      bool
		isOpt      bool
	}
	directHits := make(map[*pkgNode][]directHit)
	paths := make(map[*pkgNode][]string)
	reachProd := make(map[*pkgNode]bool)
	reachDev := make(map[*pkgNode]bool)
	reachOpt := make(map[*pkgNode]bool)

	type bfsItem struct {
		node *pkgNode
		kind string
	}
	var queue []bfsItem

	for _, impKey := range impKeys {
		imp := importers[impKey]
		ctxLabel := rootLabel
		if impKey != "." {
			ctxLabel = impKey
		}
		addImporterDeps := func(m map[string]pnpmDepSpec, kind string) {
			names := make([]string, 0, len(m))
			for n := range m {
				names = append(names, n)
			}
			sort.Strings(names)
			for _, depName := range names {
				spec := m[depName]
				rawVer := strings.TrimSpace(spec.Version)
				if strings.HasPrefix(rawVer, "link:") || strings.HasPrefix(rawVer, "workspace:") {
					continue
				}
				if reason, rawSpec := detectAmbiguousNPMOrigin(npmLockPkgEntry{Version: rawVer}, spec.Specifier); reason != "" {
					res.Unresolved = append(res.Unresolved, model.UnresolvedItem{
						ProjectPath:   projectDisplayPath,
						InventoryPath: inventoryDisplayPath,
						Ecosystem:     string(model.EcosystemNPM),
						Name:          depName,
						RawSpec:       rawSpec,
						Reason:        reason,
					})
					continue
				}
				target := resolvePnpmTarget(depName, rawVer)
				if target == nil {
					continue
				}
				alias := ""
				if depName != target.name {
					alias = depName
				}
				directHits[target] = append(directHits[target], directHit{
					ctx:        impKey,
					localAlias: alias,
					isDev:      kind == "dev",
					isOpt:      kind == "opt",
				})
				if _, seen := paths[target]; !seen {
					paths[target] = []string{ctxLabel, target.name + "@" + target.version}
				}
				queue = append(queue, bfsItem{node: target, kind: kind})
			}
		}
		addImporterDeps(imp.Dependencies, "prod")
		addImporterDeps(imp.OptionalDependencies, "opt")
		addImporterDeps(imp.DevDependencies, "dev")
	}

	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		switch cur.kind {
		case "prod":
			if reachProd[cur.node] {
				continue
			}
			reachProd[cur.node] = true
		case "dev":
			if reachDev[cur.node] {
				continue
			}
			reachDev[cur.node] = true
		case "opt":
			if reachOpt[cur.node] {
				continue
			}
			reachOpt[cur.node] = true
		}
		curPath := paths[cur.node]
		dNames := make([]string, 0, len(cur.node.deps)+len(cur.node.optDeps))
		for dn := range cur.node.deps {
			dNames = append(dNames, dn)
		}
		for dn := range cur.node.optDeps {
			dNames = append(dNames, dn)
		}
		sort.Strings(dNames)
		for _, dn := range dNames {
			rv := cur.node.deps[dn]
			childKind := cur.kind
			if rv == "" {
				rv = cur.node.optDeps[dn]
				if childKind == "prod" {
					childKind = "opt"
				}
			}
			child := resolvePnpmTarget(dn, rv)
			if child == nil || child == cur.node {
				continue
			}
			if _, seen := paths[child]; !seen && len(curPath) > 0 {
				np := make([]string, len(curPath)+1)
				copy(np, curPath)
				np[len(curPath)] = child.name + "@" + child.version
				paths[child] = np
			}
			queue = append(queue, bfsItem{node: child, kind: childKind})
		}
	}

	for _, node := range allNodes {
		if node.version == "" {
			res.Unresolved = append(res.Unresolved, model.UnresolvedItem{
				ProjectPath:   projectDisplayPath,
				InventoryPath: inventoryDisplayPath,
				Ecosystem:     string(model.EcosystemNPM),
				Name:          node.name,
				RawSpec:       node.key,
				Reason:        "missing resolved version in pnpm-lock.yaml",
			})
			continue
		}

		var resolvedDeps []string
		for dn, rv := range node.deps {
			if ch := resolvePnpmTarget(dn, rv); ch != nil && ch.name != "" && ch.version != "" {
				resolvedDeps = append(resolvedDeps, ch.name+"@"+ch.version)
			}
		}
		sort.Strings(resolvedDeps)

		if hits := directHits[node]; len(hits) > 0 {
			for _, h := range hits {
				res.Occurrences = append(res.Occurrences, model.PackageOccurrence{
					Ecosystem:         model.EcosystemNPM,
					Name:              node.name,
					ResolvedVersion:   node.version,
					LocalAlias:        h.localAlias,
					ProjectPath:       projectDisplayPath,
					Context:           h.ctx,
					InventoryPath:     inventoryDisplayPath,
					DependencyContext: model.DepDirect,
					Dependencies:      resolvedDeps,
					IsDev:             model.BoolPtr(h.isDev),
					IsOptional:        model.BoolPtr(h.isOpt),
				})
			}
			continue
		}

		isDev := (node.dev || reachDev[node]) && !reachProd[node] && !reachOpt[node]
		isOpt := (node.optional || reachOpt[node]) && !reachProd[node]
		var depPath []string
		if p, ok := paths[node]; ok && len(p) > 0 {
			depPath = append([]string(nil), p...)
		}
		res.Occurrences = append(res.Occurrences, model.PackageOccurrence{
			Ecosystem:         model.EcosystemNPM,
			Name:              node.name,
			ResolvedVersion:   node.version,
			ProjectPath:       projectDisplayPath,
			Context:           ".",
			InventoryPath:     inventoryDisplayPath,
			DependencyContext: model.DepTransitive,
			DependencyPath:    depPath,
			Dependencies:      resolvedDeps,
			IsDev:             model.BoolPtr(isDev),
			IsOptional:        model.BoolPtr(isOpt),
		})
	}

	return res, nil
}

// parsePnpmPackageKey parses v6 ("/lodash@4.17.21", "/@scope/pkg@1.0.0(peer@2.0.0)")
// and v9 ("lodash@4.17.21", "@scope/pkg@1.0.0(peer@2.0.0)") keys.
func parsePnpmPackageKey(raw string) (name, version string) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "/")
	s = stripPnpmPeerSuffix(s)
	if s == "" {
		return "", ""
	}
	searchFrom := 0
	if strings.HasPrefix(s, "@") {
		searchFrom = 1
	}
	atIdx := strings.IndexByte(s[searchFrom:], '@')
	if atIdx > 0 {
		return s[:searchFrom+atIdx], s[searchFrom+atIdx+1:]
	}
	// Legacy v5 slash form: name/version or @scope/name/version
	if strings.HasPrefix(s, "@") {
		parts := strings.SplitN(s, "/", 3)
		if len(parts) == 3 {
			return parts[0] + "/" + parts[1], parts[2]
		}
	} else if slash := strings.IndexByte(s, '/'); slash > 0 {
		return s[:slash], s[slash+1:]
	}
	return s, ""
}

func stripPnpmPeerSuffix(s string) string {
	if idx := strings.IndexByte(s, '('); idx > 0 {
		return s[:idx]
	}
	if idx := strings.IndexByte(s, '_'); idx > 0 && strings.Contains(s[idx:], "@") {
		return s[:idx]
	}
	return s
}

func coercePnpmDepMap(m map[string]any) map[string]pnpmDepSpec {
	out := make(map[string]pnpmDepSpec, len(m))
	for k, v := range m {
		switch tv := v.(type) {
		case string:
			out[k] = pnpmDepSpec{Version: tv}
		case map[string]any:
			var ds pnpmDepSpec
			if s, ok := tv["specifier"].(string); ok {
				ds.Specifier = s
			}
			if vr, ok := tv["version"].(string); ok {
				ds.Version = vr
			}
			out[k] = ds
		}
	}
	return out
}

func cloneStringMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

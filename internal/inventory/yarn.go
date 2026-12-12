package inventory

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/mpsoares/vigil/internal/model"
)

type yarnEntry struct {
	Descriptors []string
	Name        string
	Version     string
	Resolved    string
	Deps        map[string]string
	OptDeps     map[string]string
}

// ParseYarnLock parses Yarn Classic (v1) and Yarn Berry (v2+/v3/v4) yarn.lock files paired with package.json.
func ParseYarnLock(lockPath, pkgJSONPath, projectDisplayPath, inventoryDisplayPath string) (NPMParseResult, error) {
	raw, hash, err := ReadFileWithHash(lockPath)
	if err != nil {
		return NPMParseResult{}, fmt.Errorf("read %s: %w", lockPath, err)
	}
	cleaned := stripUTF8BOM(raw)

	res := NPMParseResult{
		InventoryFile: model.InventoryFile{
			Path:      inventoryDisplayPath,
			SHA256:    hash,
			Kind:      "yarn.lock",
			Ecosystem: model.EcosystemNPM,
		},
		Occurrences:   []model.PackageOccurrence{},
		Unresolved:    []model.UnresolvedItem{},
		WorkspaceDirs: []string{},
	}

	var entries []yarnEntry
	var parseErr error
	if isYarnBerry(cleaned) {
		entries, parseErr = parseYarnBerryEntries(cleaned)
	} else {
		entries, parseErr = parseYarnV1Entries(cleaned)
	}
	if parseErr != nil {
		return res, fmt.Errorf("malformed yarn.lock (%s): %w", inventoryDisplayPath, parseErr)
	}

	var manifest npmPackageJSON
	if pkgJSONPath != "" {
		if mRaw, rErr := os.ReadFile(pkgJSONPath); rErr == nil {
			_ = json.Unmarshal(stripUTF8BOM(mRaw), &manifest)
		}
	}

	// Map direct dependencies from package.json
	directProd := make(map[string]string)
	directDev := make(map[string]string)
	directOpt := make(map[string]string)
	for k, v := range manifest.Dependencies {
		directProd[k] = v
	}
	for k, v := range manifest.DevDependencies {
		directDev[k] = v
	}
	for k, v := range manifest.OptionalDependencies {
		directOpt[k] = v
	}

	// Build descriptor -> entry index and package-name -> entry index for BFS path resolution.
	byDesc := make(map[string]*yarnEntry)
	byName := make(map[string]*yarnEntry)
	for i := range entries {
		e := &entries[i]
		for _, d := range e.Descriptors {
			byDesc[d] = e
		}
		if e.Name != "" && byName[e.Name] == nil {
			byName[e.Name] = e
		}
	}

	rootLabel := path.Base(strings.ReplaceAll(projectDisplayPath, "\\", "/"))
	if rootLabel == "" || rootLabel == "." || rootLabel == "/" {
		rootLabel = projectDisplayPath
	}

	// BFS from direct dependencies to find shortest transitive paths and classify prod vs dev reachability.
	paths := make(map[*yarnEntry][]string)
	reachableFromProd := make(map[*yarnEntry]bool)
	reachableFromDev := make(map[*yarnEntry]bool)
	reachableFromOpt := make(map[*yarnEntry]bool)

	resolveEntry := func(depName, spec string) *yarnEntry {
		if e, ok := byDesc[depName+"@"+spec]; ok {
			return e
		}
		if e, ok := byDesc[depName+"@npm:"+spec]; ok {
			return e
		}
		return byName[depName]
	}

	type bfsItem struct {
		e    *yarnEntry
		kind string // prod | dev | opt
	}
	var queue []bfsItem
	enqueueDirect := func(m map[string]string, kind string) {
		names := make([]string, 0, len(m))
		for n := range m {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			spec := m[n]
			if e := resolveEntry(n, spec); e != nil {
				if _, seen := paths[e]; !seen {
					paths[e] = []string{rootLabel, e.Name + "@" + e.Version}
				}
				queue = append(queue, bfsItem{e: e, kind: kind})
			}
		}
	}
	enqueueDirect(directProd, "prod")
	enqueueDirect(directOpt, "opt")
	enqueueDirect(directDev, "dev")

	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		switch cur.kind {
		case "prod":
			if reachableFromProd[cur.e] {
				continue
			}
			reachableFromProd[cur.e] = true
		case "dev":
			if reachableFromDev[cur.e] {
				continue
			}
			reachableFromDev[cur.e] = true
		case "opt":
			if reachableFromOpt[cur.e] {
				continue
			}
			reachableFromOpt[cur.e] = true
		}
		curPath := paths[cur.e]
		depNames := make([]string, 0, len(cur.e.Deps)+len(cur.e.OptDeps))
		for d := range cur.e.Deps {
			depNames = append(depNames, d)
		}
		for d := range cur.e.OptDeps {
			depNames = append(depNames, d)
		}
		sort.Strings(depNames)
		for _, dn := range depNames {
			spec := cur.e.Deps[dn]
			childKind := cur.kind
			if spec == "" {
				spec = cur.e.OptDeps[dn]
				if childKind == "prod" {
					childKind = "opt"
				}
			}
			child := resolveEntry(dn, spec)
			if child == nil || child == cur.e {
				continue
			}
			if _, seen := paths[child]; !seen && len(curPath) > 0 {
				np := make([]string, len(curPath)+1)
				copy(np, curPath)
				np[len(curPath)] = child.Name + "@" + child.Version
				paths[child] = np
			}
			queue = append(queue, bfsItem{e: child, kind: childKind})
		}
	}

	seenOcc := make(map[string]bool)
	for i := range entries {
		e := &entries[i]
		if e.Name == "" {
			continue
		}
		// Skip workspace internal links (resolution: "...@workspace:...")
		if strings.Contains(strings.ToLower(e.Resolved), "@workspace:") || strings.HasPrefix(strings.ToLower(e.Resolved), "workspace:") {
			continue
		}

		// Detect alias (descriptor name != canonical package name)
		localAlias := ""
		isDirect := false
		matchedSpec := ""
		for _, d := range e.Descriptors {
			dName := yarnDescriptorName(d)
			if dName != "" && dName != e.Name {
				localAlias = dName
			}
			if sp, ok := directProd[dName]; ok {
				isDirect = true
				matchedSpec = sp
			} else if sp, ok := directDev[dName]; ok {
				isDirect = true
				if matchedSpec == "" {
					matchedSpec = sp
				}
			} else if sp, ok := directOpt[dName]; ok {
				isDirect = true
				if matchedSpec == "" {
					matchedSpec = sp
				}
			}
		}

		// Check ambiguous origins
		ambEntry := npmLockPkgEntry{Name: e.Name, Version: e.Version, Resolved: e.Resolved}
		if reason, rawSpec := detectAmbiguousNPMOrigin(ambEntry, matchedSpec); reason != "" {
			res.Unresolved = append(res.Unresolved, model.UnresolvedItem{
				ProjectPath:   projectDisplayPath,
				InventoryPath: inventoryDisplayPath,
				Ecosystem:     string(model.EcosystemNPM),
				Name:          e.Name,
				RawSpec:       rawSpec,
				Reason:        reason,
			})
			continue
		}

		occKey := e.Name + "@" + e.Version + "|" + localAlias
		if seenOcc[occKey] {
			continue
		}
		seenOcc[occKey] = true

		depCtx := model.DepTransitive
		var depPath []string
		if isDirect {
			depCtx = model.DepDirect
		} else if p, ok := paths[e]; ok && len(p) > 0 {
			depPath = append([]string(nil), p...)
		}

		isDev := reachableFromDev[e] && !reachableFromProd[e] && !reachableFromOpt[e]
		isOpt := reachableFromOpt[e] && !reachableFromProd[e]

		var resolvedDeps []string
		for dn, sp := range e.Deps {
			if ch := resolveEntry(dn, sp); ch != nil && ch.Name != "" && ch.Version != "" {
				resolvedDeps = append(resolvedDeps, ch.Name+"@"+ch.Version)
			}
		}
		sort.Strings(resolvedDeps)

		res.Occurrences = append(res.Occurrences, model.PackageOccurrence{
			Ecosystem:         model.EcosystemNPM,
			Name:              e.Name,
			ResolvedVersion:   e.Version,
			LocalAlias:        localAlias,
			ProjectPath:       projectDisplayPath,
			Context:           ".",
			InventoryPath:     inventoryDisplayPath,
			DependencyContext: depCtx,
			DependencyPath:    depPath,
			Dependencies:      resolvedDeps,
			IsDev:             model.BoolPtr(isDev),
			IsOptional:        model.BoolPtr(isOpt),
		})
	}

	sort.Slice(res.Occurrences, func(i, j int) bool {
		a, b := res.Occurrences[i], res.Occurrences[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.ResolvedVersion < b.ResolvedVersion
	})
	return res, nil
}

func isYarnBerry(raw []byte) bool {
	s := string(raw)
	return strings.Contains(s, "\n__metadata:") || strings.HasPrefix(strings.TrimSpace(s), "__metadata:")
}

type yarnBerryEntry struct {
	Version              string            `yaml:"version"`
	Resolution           string            `yaml:"resolution"`
	Dependencies         map[string]string `yaml:"dependencies"`
	OptionalDependencies map[string]string `yaml:"optionalDependencies"`
}

func parseYarnBerryEntries(raw []byte) ([]yarnEntry, error) {
	var doc map[string]yarnBerryEntry
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(doc))
	for k := range doc {
		if k == "__metadata" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []yarnEntry
	for _, k := range keys {
		v := doc[k]
		descs := splitYarnDescriptors(k)
		canonicalName := yarnResolutionName(v.Resolution)
		if canonicalName == "" && len(descs) > 0 {
			canonicalName = yarnDescriptorCanonicalName(descs[0])
		}
		out = append(out, yarnEntry{
			Descriptors: descs,
			Name:        canonicalName,
			Version:     strings.TrimSpace(v.Version),
			Resolved:    strings.TrimSpace(v.Resolution),
			Deps:        v.Dependencies,
			OptDeps:     v.OptionalDependencies,
		})
	}
	return out, nil
}

func parseYarnV1Entries(raw []byte) ([]yarnEntry, error) {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	var entries []yarnEntry
	var cur *yarnEntry
	section := "" // "" | "deps" | "optdeps"

	flush := func() {
		if cur != nil {
			entries = append(entries, *cur)
			cur = nil
		}
		section = ""
	}

	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			if trimmed == "" {
				flush()
			}
			continue
		}

		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		if indent == 0 {
			flush()
			if !strings.HasSuffix(trimmed, ":") {
				return nil, fmt.Errorf("unexpected top-level line in yarn.lock: %q", trimmed)
			}
			header := strings.TrimSuffix(trimmed, ":")
			descs := splitYarnDescriptors(header)
			cName := ""
			if len(descs) > 0 {
				cName = yarnDescriptorCanonicalName(descs[0])
			}
			cur = &yarnEntry{
				Descriptors: descs,
				Name:        cName,
				Deps:        make(map[string]string),
				OptDeps:     make(map[string]string),
			}
			continue
		}

		if cur == nil {
			continue
		}

		if indent == 2 {
			section = ""
			switch {
			case strings.HasPrefix(trimmed, "version "):
				cur.Version = unquoteYarn(strings.TrimSpace(strings.TrimPrefix(trimmed, "version ")))
			case strings.HasPrefix(trimmed, "resolved "):
				cur.Resolved = unquoteYarn(strings.TrimSpace(strings.TrimPrefix(trimmed, "resolved ")))
			case trimmed == "dependencies:":
				section = "deps"
			case trimmed == "optionalDependencies:":
				section = "optdeps"
			}
			continue
		}

		if indent >= 4 && (section == "deps" || section == "optdeps") {
			k, v := splitYarnKV(trimmed)
			if k != "" {
				if section == "deps" {
					cur.Deps[k] = v
				} else {
					cur.OptDeps[k] = v
				}
			}
		}
	}
	flush()
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return entries, nil
}

func splitYarnDescriptors(header string) []string {
	parts := strings.Split(header, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		t := unquoteYarn(strings.TrimSpace(p))
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

func unquoteYarn(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

func splitYarnKV(line string) (string, string) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", ""
	}
	if line[0] == '"' {
		end := strings.IndexByte(line[1:], '"')
		if end > 0 {
			k := line[1 : end+1]
			v := unquoteYarn(strings.TrimSpace(line[end+2:]))
			return k, v
		}
	}
	fields := strings.Fields(line)
	if len(fields) >= 2 {
		return unquoteYarn(fields[0]), unquoteYarn(strings.Join(fields[1:], " "))
	}
	return "", ""
}

func yarnDescriptorName(desc string) string {
	desc = strings.TrimSpace(desc)
	if desc == "" {
		return ""
	}
	searchFrom := 0
	if strings.HasPrefix(desc, "@") {
		searchFrom = 1
	}
	idx := strings.IndexByte(desc[searchFrom:], '@')
	if idx < 0 {
		return desc
	}
	return desc[:searchFrom+idx]
}

func yarnDescriptorCanonicalName(desc string) string {
	desc = strings.TrimSpace(desc)
	if desc == "" {
		return ""
	}
	// Handle npm: alias descriptors like "my-alias@npm:real-pkg@^1.2.3"
	if idx := strings.Index(desc, "@npm:"); idx > 0 {
		rest := desc[idx+len("@npm:"):]
		if target := yarnDescriptorName(rest); target != "" && !strings.HasPrefix(rest, "^") && !strings.HasPrefix(rest, "~") && !isDigitByte(rest[0]) {
			return target
		}
	}
	return yarnDescriptorName(desc)
}

func yarnResolutionName(res string) string {
	res = strings.TrimSpace(res)
	if res == "" {
		return ""
	}
	return yarnDescriptorName(res)
}

func isDigitByte(b byte) bool {
	return b >= '0' && b <= '9'
}

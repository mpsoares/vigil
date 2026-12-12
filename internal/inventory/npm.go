package inventory

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mpsoares/vigil/internal/model"
)

// ErrUnsupportedNPMLockfile indicates lockfileVersion 1 or an unknown lockfile version.
var ErrUnsupportedNPMLockfile = errors.New("unsupported npm lockfile version")

// NPMParseResult holds parsed npm dependencies, unresolved entries, and covered workspace paths.
type NPMParseResult struct {
	InventoryFile   model.InventoryFile
	Occurrences     []model.PackageOccurrence
	Unresolved      []model.UnresolvedItem
	WorkspaceDirs   []string
	LockfileVersion int
}

type npmPackageJSON struct {
	Name                 string            `json:"name"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
}

type npmLockfile struct {
	Name            string                     `json:"name"`
	LockfileVersion int                        `json:"lockfileVersion"`
	Packages        map[string]npmLockPkgEntry `json:"packages"`
}

type npmLockPkgEntry struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	Resolved             string            `json:"resolved"`
	License              json.RawMessage   `json:"license"`
	Link                 bool              `json:"link"`
	Dev                  bool              `json:"dev"`
	Optional             bool              `json:"optional"`
	DevOptional          bool              `json:"devOptional"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
}

type directDepInfo struct {
	inProd     bool
	inDev      bool
	inOptional bool
	rawSpec    string
}

// ParseNPMLockfile parses an npm package-lock.json (v2/v3) or npm-shrinkwrap.json paired with package.json.
func ParseNPMLockfile(lockPath, pkgJSONPath, projectDisplayPath, inventoryDisplayPath, kind string) (NPMParseResult, error) {
	return ParseNPMLockfileWithOptions(lockPath, pkgJSONPath, projectDisplayPath, inventoryDisplayPath, kind, false)
}

// ParseNPMLockfileWithOptions parses an npm lockfile and optionally extracts SPDX license strings
// directly from lockfile entries (zero network calls).
func ParseNPMLockfileWithOptions(lockPath, pkgJSONPath, projectDisplayPath, inventoryDisplayPath, kind string, extractLicenses bool) (NPMParseResult, error) {
	raw, hash, err := ReadFileWithHash(lockPath)
	if err != nil {
		return NPMParseResult{}, fmt.Errorf("read %s: %w", lockPath, err)
	}

	var lock npmLockfile
	if err := json.Unmarshal(stripUTF8BOM(raw), &lock); err != nil {
		return NPMParseResult{}, fmt.Errorf("malformed %s (%s): %w", kind, inventoryDisplayPath, err)
	}

	res := NPMParseResult{
		InventoryFile: model.InventoryFile{
			Path:      inventoryDisplayPath,
			SHA256:    hash,
			Kind:      kind,
			Ecosystem: model.EcosystemNPM,
		},
		Occurrences:     []model.PackageOccurrence{},
		Unresolved:      []model.UnresolvedItem{},
		WorkspaceDirs:   []string{},
		LockfileVersion: lock.LockfileVersion,
	}

	if lock.LockfileVersion != 2 && lock.LockfileVersion != 3 {
		return res, fmt.Errorf("%w: lockfileVersion %d in %s (only versions 2 and 3 are supported in V1)", ErrUnsupportedNPMLockfile, lock.LockfileVersion, inventoryDisplayPath)
	}
	if lock.Packages == nil {
		return res, fmt.Errorf("invalid %s (%s): missing 'packages' map", kind, inventoryDisplayPath)
	}

	// Read companion package.json (if present) to capture raw specs (for ambiguous git+/file:/http: detection and direct dep classification).
	var rootManifest npmPackageJSON
	if pkgJSONPath != "" {
		if mRaw, err := os.ReadFile(pkgJSONPath); err == nil {
			_ = json.Unmarshal(stripUTF8BOM(mRaw), &rootManifest)
		}
	}

	// Collect direct dependencies per workspace context ("" / "." for root, and "<ws>" for each workspace member).
	directByCtx := make(map[string]map[string]directDepInfo)
	mergeDirectMap := func(ctx string, m map[string]string, depKind string) {
		if len(m) == 0 {
			return
		}
		if directByCtx[ctx] == nil {
			directByCtx[ctx] = make(map[string]directDepInfo)
		}
		for name, spec := range m {
			info := directByCtx[ctx][name]
			if info.rawSpec == "" {
				info.rawSpec = spec
			}
			switch depKind {
			case "prod":
				info.inProd = true
			case "dev":
				info.inDev = true
			case "opt":
				info.inOptional = true
			}
			directByCtx[ctx][name] = info
		}
	}

	mergeDirectMap(".", rootManifest.Dependencies, "prod")
	mergeDirectMap(".", rootManifest.DevDependencies, "dev")
	mergeDirectMap(".", rootManifest.OptionalDependencies, "opt")

	if rootEntry, ok := lock.Packages[""]; ok {
		mergeDirectMap(".", rootEntry.Dependencies, "prod")
		mergeDirectMap(".", rootEntry.DevDependencies, "dev")
		mergeDirectMap(".", rootEntry.OptionalDependencies, "opt")
	}

	// Identify local workspace entries (keys != "" without "node_modules/" and not link: true)
	projectDir := filepath.Dir(lockPath)
	wsSet := make(map[string]bool)
	keys := make([]string, 0, len(lock.Packages))
	for k := range lock.Packages {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		if k == "" || strings.Contains(k, "node_modules/") {
			continue
		}
		entry := lock.Packages[k]
		if entry.Link {
			continue
		}
		wsCtx := strings.TrimSuffix(filepath.ToSlash(k), "/")
		wsSet[wsCtx] = true
		res.WorkspaceDirs = append(res.WorkspaceDirs, filepath.Join(projectDir, filepath.FromSlash(wsCtx)))
		mergeDirectMap(wsCtx, entry.Dependencies, "prod")
		mergeDirectMap(wsCtx, entry.DevDependencies, "dev")
		mergeDirectMap(wsCtx, entry.OptionalDependencies, "opt")

		// Also inspect workspace package.json if available
		wsPkgJSON := filepath.Join(projectDir, filepath.FromSlash(wsCtx), "package.json")
		if wRaw, err := os.ReadFile(wsPkgJSON); err == nil {
			var wm npmPackageJSON
			if err := json.Unmarshal(stripUTF8BOM(wRaw), &wm); err == nil {
				mergeDirectMap(wsCtx, wm.Dependencies, "prod")
				mergeDirectMap(wsCtx, wm.DevDependencies, "dev")
				mergeDirectMap(wsCtx, wm.OptionalDependencies, "opt")
			}
		}
	}

	// Build sorted list of workspace contexts for deterministic hoisting attribution.
	wsContexts := make([]string, 0, len(wsSet))
	for ws := range wsSet {
		wsContexts = append(wsContexts, ws)
	}
	sort.Strings(wsContexts)

	// Build shortest-path dependency chains via cycle-safe BFS from root and workspaces.
	rootLabel := path.Base(strings.ReplaceAll(projectDisplayPath, "\\", "/"))
	if rootLabel == "" || rootLabel == "." || rootLabel == "/" {
		rootLabel = projectDisplayPath
	}
	npmNodeLabel := func(k string) string {
		if k == "" {
			return rootLabel
		}
		if !strings.Contains(k, "node_modules/") {
			return strings.TrimSuffix(strings.ReplaceAll(k, "\\", "/"), "/")
		}
		e := lock.Packages[k]
		_, instName, _ := parseNPMPackageKey(k)
		cName := instName
		if strings.TrimSpace(e.Name) != "" {
			cName = strings.TrimSpace(e.Name)
		}
		ver := strings.TrimSpace(e.Version)
		if ver != "" {
			return cName + "@" + ver
		}
		return cName
	}

	collectChildDepNames := func(k string) []string {
		depSet := make(map[string]bool)
		if e, ok := lock.Packages[k]; ok {
			for d := range e.Dependencies {
				depSet[d] = true
			}
			for d := range e.DevDependencies {
				depSet[d] = true
			}
			for d := range e.OptionalDependencies {
				depSet[d] = true
			}
			for d := range e.PeerDependencies {
				depSet[d] = true
			}
		}
		ctxKey := "."
		if k != "" && !strings.Contains(k, "node_modules/") {
			ctxKey = strings.TrimSuffix(strings.ReplaceAll(k, "\\", "/"), "/")
		}
		if k == "" || !strings.Contains(k, "node_modules/") {
			for d := range directByCtx[ctxKey] {
				depSet[d] = true
			}
		}
		names := make([]string, 0, len(depSet))
		for d := range depSet {
			if strings.TrimSpace(d) != "" {
				names = append(names, d)
			}
		}
		sort.Strings(names)
		return names
	}

	pathsByKey := make(map[string][]string, len(lock.Packages))
	queue := make([]string, 0, len(lock.Packages))
	// Seed root "" and sorted workspaces at depth 0.
	pathsByKey[""] = []string{rootLabel}
	queue = append(queue, "")
	for _, ws := range wsContexts {
		if _, seen := pathsByKey[ws]; !seen {
			pathsByKey[ws] = []string{ws}
			queue = append(queue, ws)
		}
	}
	for head := 0; head < len(queue); head++ {
		curKey := queue[head]
		curPath := pathsByKey[curKey]
		for _, depName := range collectChildDepNames(curKey) {
			childKey := resolveNPMChildKey(curKey, depName, lock.Packages)
			if childKey == "" {
				continue
			}
			if _, seen := pathsByKey[childKey]; seen {
				continue
			}
			nextPath := make([]string, len(curPath)+1)
			copy(nextPath, curPath)
			nextPath[len(curPath)] = npmNodeLabel(childKey)
			pathsByKey[childKey] = nextPath
			queue = append(queue, childKey)
		}
	}

	// Process every installed package entry under node_modules/
	for _, k := range keys {
		if k == "" {
			continue
		}
		entry := lock.Packages[k]

		// Workspace links and local symlinks are internal graph edges, not external packages.
		if entry.Link {
			continue
		}
		if !strings.Contains(k, "node_modules/") {
			continue
		}

		wsCtx, installedName, isNested := parseNPMPackageKey(k)
		if installedName == "" {
			continue
		}

		canonicalName := installedName
		localAlias := ""
		if strings.TrimSpace(entry.Name) != "" && entry.Name != installedName {
			canonicalName = strings.TrimSpace(entry.Name)
			localAlias = installedName
		}

		// Collect resolved direct child dependencies (external packages only) for SBOM / graph use.
		childDepsSet := make(map[string]bool)
		for _, depName := range collectChildDepNames(k) {
			childKey := resolveNPMChildKey(k, depName, lock.Packages)
			if childKey == "" || !strings.Contains(childKey, "node_modules/") {
				continue
			}
			ce, ok := lock.Packages[childKey]
			if !ok || ce.Link || strings.TrimSpace(ce.Version) == "" {
				continue
			}
			_, cInst, _ := parseNPMPackageKey(childKey)
			cName := cInst
			if strings.TrimSpace(ce.Name) != "" {
				cName = strings.TrimSpace(ce.Name)
			}
			if cName != "" {
				childDepsSet[cName+"@"+strings.TrimSpace(ce.Version)] = true
			}
		}
		var resolvedDeps []string
		if len(childDepsSet) > 0 {
			resolvedDeps = make([]string, 0, len(childDepsSet))
			for cd := range childDepsSet {
				resolvedDeps = append(resolvedDeps, cd)
			}
			sort.Strings(resolvedDeps)
		}

		// Determine direct contexts and check for ambiguous direct specs
		matchedDirectContexts := []string{}
		var matchedSpec string
		var matchedDirectInfo directDepInfo
		if !isNested {
			if wsCtx != "." {
				if di, ok := directByCtx[wsCtx][installedName]; ok {
					matchedDirectContexts = append(matchedDirectContexts, wsCtx)
					matchedSpec = di.rawSpec
					matchedDirectInfo = di
				}
			} else {
				if di, ok := directByCtx["."][installedName]; ok {
					matchedDirectContexts = append(matchedDirectContexts, ".")
					matchedSpec = di.rawSpec
					matchedDirectInfo = di
				}
				// Check if hoisted on behalf of workspace member(s)
				for _, w := range wsContexts {
					if di, ok := directByCtx[w][installedName]; ok {
						matchedDirectContexts = append(matchedDirectContexts, w)
						if matchedSpec == "" {
							matchedSpec = di.rawSpec
							matchedDirectInfo = di
						}
					}
				}
			}
		}

		// Detect ambiguous origins (git+, git://, github:, file:, http:, https: direct tarball, or missing version)
		if reason, rawSpec := detectAmbiguousNPMOrigin(entry, matchedSpec); reason != "" {
			res.Unresolved = append(res.Unresolved, model.UnresolvedItem{
				ProjectPath:   projectDisplayPath,
				InventoryPath: inventoryDisplayPath,
				Ecosystem:     string(model.EcosystemNPM),
				Name:          canonicalName,
				RawSpec:       rawSpec,
				Reason:        reason,
			})
			continue
		}

		// devOptional also has an optional path from a production dependency;
		// unlike dev, it does not mean the package is development-only.
		isDev := entry.Dev
		isOptional := entry.Optional || entry.DevOptional
		if len(matchedDirectContexts) > 0 {
			if !isDev && !entry.DevOptional && matchedDirectInfo.inDev && !matchedDirectInfo.inProd {
				isDev = true
			}
			if !isOptional && matchedDirectInfo.inOptional && !matchedDirectInfo.inProd {
				isOptional = true
			}
		}

		var pkgLicense string
		if extractLicenses {
			pkgLicense = extractNPMLicense(entry.License)
		}

		if len(matchedDirectContexts) > 0 {
			for _, ctx := range matchedDirectContexts {
				// Per-context dev/optional refinement if declared differently per workspace
				ctxDev := isDev
				ctxOpt := isOptional
				if di, ok := directByCtx[ctx][installedName]; ok {
					if di.inProd {
						ctxDev = false
						ctxOpt = false
					} else {
						if di.inDev && !entry.DevOptional {
							ctxDev = true
						}
						if di.inOptional {
							ctxOpt = true
						}
					}
				}
				res.Occurrences = append(res.Occurrences, model.PackageOccurrence{
					Ecosystem:         model.EcosystemNPM,
					Name:              canonicalName,
					ResolvedVersion:   strings.TrimSpace(entry.Version),
					LocalAlias:        localAlias,
					ProjectPath:       projectDisplayPath,
					Context:           ctx,
					InventoryPath:     inventoryDisplayPath,
					DependencyContext: model.DepDirect,
					IsDev:             model.BoolPtr(ctxDev),
					IsOptional:        model.BoolPtr(ctxOpt),
					Dependencies:      resolvedDeps,
					License:           pkgLicense,
				})
			}
		} else {
			var depPath []string
			if p, ok := pathsByKey[k]; ok && len(p) > 0 {
				depPath = append([]string(nil), p...)
			}
			res.Occurrences = append(res.Occurrences, model.PackageOccurrence{
				Ecosystem:         model.EcosystemNPM,
				Name:              canonicalName,
				ResolvedVersion:   strings.TrimSpace(entry.Version),
				LocalAlias:        localAlias,
				ProjectPath:       projectDisplayPath,
				Context:           wsCtx,
				InventoryPath:     inventoryDisplayPath,
				DependencyContext: model.DepTransitive,
				IsDev:             model.BoolPtr(isDev),
				IsOptional:        model.BoolPtr(isOptional),
				DependencyPath:    depPath,
				Dependencies:      resolvedDeps,
				License:           pkgLicense,
			})
		}
	}

	return res, nil
}

// parseNPMPackageKey extracts the workspace prefix, installed package name (including @scope/pkg),
// and whether the entry is nested inside another package's node_modules.
func parseNPMPackageKey(key string) (wsCtx, installedName string, isNested bool) {
	const marker = "node_modules/"
	firstIdx := strings.Index(key, marker)
	if firstIdx < 0 {
		return ".", "", false
	}
	prefix := strings.TrimSuffix(key[:firstIdx], "/")
	if prefix == "" {
		wsCtx = "."
	} else {
		wsCtx = prefix
	}
	lastIdx := strings.LastIndex(key, marker)
	isNested = lastIdx != firstIdx
	installedName = strings.Trim(key[lastIdx+len(marker):], "/")
	return wsCtx, installedName, isNested
}

// resolveNPMChildKey resolves depName from parentKey by walking up node_modules directories,
// following workspace link: true symlinks safely up to 4 hops.
func resolveNPMChildKey(parentKey, depName string, pkgs map[string]npmLockPkgEntry) string {
	cur := strings.TrimSuffix(strings.ReplaceAll(parentKey, "\\", "/"), "/")
	for {
		var candidate string
		if cur == "" {
			candidate = "node_modules/" + depName
		} else {
			candidate = cur + "/node_modules/" + depName
		}
		if entry, ok := pkgs[candidate]; ok {
			resolvedKey := candidate
			for hops := 0; hops < 4 && entry.Link && strings.TrimSpace(entry.Resolved) != ""; hops++ {
				target := strings.TrimSuffix(strings.ReplaceAll(strings.TrimSpace(entry.Resolved), "\\", "/"), "/")
				if next, exists := pkgs[target]; exists {
					resolvedKey = target
					entry = next
				} else {
					break
				}
			}
			return resolvedKey
		}
		if cur == "" {
			return ""
		}
		if idx := strings.LastIndex(cur, "/node_modules/"); idx >= 0 {
			cur = cur[:idx]
		} else if strings.HasPrefix(cur, "node_modules/") {
			cur = ""
		} else if slash := strings.LastIndexByte(cur, '/'); slash >= 0 {
			cur = cur[:slash]
		} else {
			cur = ""
		}
	}
}

func detectAmbiguousNPMOrigin(entry npmLockPkgEntry, manifestSpec string) (reason, rawSpec string) {
	resolved := strings.TrimSpace(entry.Resolved)
	ver := strings.TrimSpace(entry.Version)
	spec := strings.TrimSpace(manifestSpec)

	lowerResolved := strings.ToLower(resolved)
	lowerVer := strings.ToLower(ver)
	lowerSpec := strings.ToLower(spec)

	if hasPrefixAny(lowerResolved, "git+", "git://", "github:") || hasPrefixAny(lowerVer, "git+", "git://", "github:") || hasPrefixAny(lowerSpec, "git+", "git://", "github:") {
		raw := firstNonEmpty(resolved, spec, ver)
		return "ambiguous git dependency origin; skipped OSV query", raw
	}
	if strings.HasPrefix(lowerResolved, "file:") || strings.HasPrefix(lowerVer, "file:") || strings.HasPrefix(lowerSpec, "file:") {
		raw := firstNonEmpty(resolved, spec, ver)
		return "ambiguous file: dependency origin; skipped OSV query", raw
	}
	if hasPrefixAny(lowerVer, "http://", "https://") || hasPrefixAny(lowerSpec, "http://", "https://") {
		raw := firstNonEmpty(spec, resolved, ver)
		return "ambiguous direct HTTP(S) tarball dependency origin; skipped OSV query", raw
	}
	if ver == "" {
		raw := firstNonEmpty(resolved, spec)
		return "missing resolved version in npm lockfile; skipped OSV query", raw
	}
	return "", ""
}

func hasPrefixAny(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

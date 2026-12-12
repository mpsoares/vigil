package inventory

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/mpsoares/vigil/internal/model"
)

// NuGetProjectInfo captures metadata discovered from a .csproj and ancestor MSBuild props files.
type NuGetProjectInfo struct {
	ProjectPath                    string
	ProjectDir                     string
	ProjectName                    string
	IsSDKStyle                     bool
	HasPackageReferences           bool
	IsTestProject                  bool
	ManagePackageVersionsCentrally bool
	BaseIntermediateOutputPath     string
	PropsBaseDir                   string
	DirectoryBuildPropsPath        string
	DirectoryPackagesPropsPath     string
	TargetFrameworks               []string
}

// NuGetParseResult holds parsed NuGet dependencies and unresolved entries from an inventory file.
type NuGetParseResult struct {
	InventoryFile model.InventoryFile
	Occurrences   []model.PackageOccurrence
	Unresolved    []model.UnresolvedItem
}

type xmlProject struct {
	XMLName        xml.Name           `xml:"Project"`
	Sdk            string             `xml:"Sdk,attr"`
	SdkElements    []xmlSdkElement    `xml:"Sdk"`
	PropertyGroups []xmlPropertyGroup `xml:"PropertyGroup"`
	ItemGroups     []xmlItemGroup     `xml:"ItemGroup"`
}

type xmlSdkElement struct {
	Name string `xml:"Name,attr"`
}

type xmlPropertyGroup struct {
	TargetFramework                string `xml:"TargetFramework"`
	TargetFrameworks               string `xml:"TargetFrameworks"`
	BaseIntermediateOutputPath     string `xml:"BaseIntermediateOutputPath"`
	ManagePackageVersionsCentrally string `xml:"ManagePackageVersionsCentrally"`
	IsTestProject                  string `xml:"IsTestProject"`
}

type xmlItemGroup struct {
	PackageReferences []xmlPackageRef     `xml:"PackageReference"`
	PackageVersions   []xmlPackageVersion `xml:"PackageVersion"`
	ProjectReferences []xmlProjectRef     `xml:"ProjectReference"`
}

type xmlPackageRef struct {
	Include string `xml:"Include,attr"`
	Update  string `xml:"Update,attr"`
	Version string `xml:"Version,attr"`
}

type xmlPackageVersion struct {
	Include string `xml:"Include,attr"`
	Version string `xml:"Version,attr"`
}

type xmlProjectRef struct {
	Include string `xml:"Include,attr"`
}

// InspectNuGetProject parses a .csproj and discovers ancestor Directory.Build.props and Directory.Packages.props.
func InspectNuGetProject(csprojPath, rootDir string) (NuGetProjectInfo, error) {
	info := NuGetProjectInfo{
		ProjectPath: csprojPath,
		ProjectDir:  filepath.Dir(csprojPath),
		ProjectName: strings.TrimSuffix(filepath.Base(csprojPath), filepath.Ext(csprojPath)),
	}

	raw, err := os.ReadFile(csprojPath)
	if err != nil {
		return info, fmt.Errorf("read %s: %w", csprojPath, err)
	}
	var proj xmlProject
	if err := xml.Unmarshal(stripUTF8BOM(raw), &proj); err != nil {
		return info, fmt.Errorf("parse XML %s: %w", csprojPath, err)
	}

	if strings.TrimSpace(proj.Sdk) != "" || len(proj.SdkElements) > 0 {
		info.IsSDKStyle = true
	}

	explicitTestFlag := ""
	for _, pg := range proj.PropertyGroups {
		if v := strings.TrimSpace(pg.BaseIntermediateOutputPath); v != "" {
			info.BaseIntermediateOutputPath = v
			info.PropsBaseDir = info.ProjectDir
		}
		if strings.EqualFold(strings.TrimSpace(pg.ManagePackageVersionsCentrally), "true") {
			info.ManagePackageVersionsCentrally = true
		}
		if v := strings.TrimSpace(pg.IsTestProject); v != "" {
			explicitTestFlag = strings.ToLower(v)
		}
		if tf := strings.TrimSpace(pg.TargetFramework); tf != "" {
			info.TargetFrameworks = append(info.TargetFrameworks, tf)
		}
		if tfs := strings.TrimSpace(pg.TargetFrameworks); tfs != "" {
			for _, part := range strings.Split(tfs, ";") {
				if p := strings.TrimSpace(part); p != "" {
					info.TargetFrameworks = append(info.TargetFrameworks, p)
				}
			}
		}
	}

	hasTestFrameworkRef := false
	for _, ig := range proj.ItemGroups {
		if len(ig.PackageReferences) > 0 {
			info.HasPackageReferences = true
		}
		for _, pr := range ig.PackageReferences {
			name := strings.ToLower(strings.TrimSpace(pr.Include))
			switch name {
			case "microsoft.net.test.sdk", "xunit", "xunit.v3", "nunit", "mstest.testframework", "mstest.sdk":
				hasTestFrameworkRef = true
			}
		}
	}
	if explicitTestFlag == "true" || (explicitTestFlag != "false" && hasTestFrameworkRef) {
		info.IsTestProject = true
	}

	// Search upward for Directory.Build.props and Directory.Packages.props
	searchBoundary := rootDir
	if searchBoundary == "" {
		searchBoundary = info.ProjectDir
	}
	buildProps := findNearestAncestorFile(info.ProjectDir, searchBoundary, "Directory.Build.props")
	if buildProps != "" {
		info.DirectoryBuildPropsPath = buildProps
		if bRaw, err := os.ReadFile(buildProps); err == nil {
			var bp xmlProject
			if err := xml.Unmarshal(stripUTF8BOM(bRaw), &bp); err == nil {
				for _, pg := range bp.PropertyGroups {
					if info.BaseIntermediateOutputPath == "" {
						if v := strings.TrimSpace(pg.BaseIntermediateOutputPath); v != "" {
							info.BaseIntermediateOutputPath = v
							info.PropsBaseDir = filepath.Dir(buildProps)
						}
					}
					if strings.EqualFold(strings.TrimSpace(pg.ManagePackageVersionsCentrally), "true") {
						info.ManagePackageVersionsCentrally = true
					}
				}
			}
		}
	}

	pkgProps := findNearestAncestorFile(info.ProjectDir, searchBoundary, "Directory.Packages.props")
	if pkgProps != "" {
		info.DirectoryPackagesPropsPath = pkgProps
		if pRaw, err := os.ReadFile(pkgProps); err == nil {
			var pp xmlProject
			if err := xml.Unmarshal(stripUTF8BOM(pRaw), &pp); err == nil {
				for _, pg := range pp.PropertyGroups {
					if strings.EqualFold(strings.TrimSpace(pg.ManagePackageVersionsCentrally), "true") {
						info.ManagePackageVersionsCentrally = true
					}
				}
				// Directory.Packages.props present with PackageVersion entries also signals CPM usage
				if !info.ManagePackageVersionsCentrally {
					for _, ig := range pp.ItemGroups {
						if len(ig.PackageVersions) > 0 {
							info.ManagePackageVersionsCentrally = true
							break
						}
					}
				}
			}
		}
	}

	if info.ManagePackageVersionsCentrally {
		info.IsSDKStyle = true
	}

	return info, nil
}

// ResolveProjectAssetsPath returns the expected path to project.assets.json respecting custom BaseIntermediateOutputPath.
func ResolveProjectAssetsPath(info NuGetProjectInfo) string {
	base := info.BaseIntermediateOutputPath
	if base == "" {
		return filepath.Join(info.ProjectDir, "obj", "project.assets.json")
	}
	baseDir := info.PropsBaseDir
	if baseDir == "" {
		baseDir = info.ProjectDir
	}

	expanded := strings.ReplaceAll(base, "$(MSBuildProjectName)", info.ProjectName)
	expanded = strings.ReplaceAll(expanded, "$(MSBuildProjectDirectory)", info.ProjectDir)
	expanded = strings.ReplaceAll(expanded, "$(MSBuildThisFileDirectory)", baseDir+string(os.PathSeparator))
	expanded = strings.ReplaceAll(expanded, "\\", string(os.PathSeparator))
	expanded = strings.ReplaceAll(expanded, "/", string(os.PathSeparator))
	expanded = strings.TrimSpace(expanded)

	if filepath.IsAbs(expanded) {
		return filepath.Join(expanded, "project.assets.json")
	}
	return filepath.Join(info.ProjectDir, expanded, "project.assets.json")
}

// ResolvePackagesLockPath checks for packages.lock.json or packages.<ProjectName>.lock.json next to .csproj.
func ResolvePackagesLockPath(info NuGetProjectInfo) string {
	candidates := []string{
		filepath.Join(info.ProjectDir, "packages.lock.json"),
		filepath.Join(info.ProjectDir, fmt.Sprintf("packages.%s.lock.json", strings.ToLower(info.ProjectName))),
		filepath.Join(info.ProjectDir, fmt.Sprintf("packages.%s.lock.json", info.ProjectName)),
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}

// NormalizeNuGetVersion canonicalizes NuGet versions for OSV queries:
// preserves prerelease suffixes and strips a trailing ".0" only on 4-part numeric versions
// matching 3-part SemVer conventions (e.g., 1.2.3.0 -> 1.2.3, 1.2.3.0-beta.1 -> 1.2.3-beta.1).
func NormalizeNuGetVersion(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return ""
	}
	// Strip build metadata (+...) if present
	if plusIdx := strings.IndexByte(v, '+'); plusIdx >= 0 {
		v = v[:plusIdx]
	}
	core := v
	prerelease := ""
	if dashIdx := strings.IndexByte(v, '-'); dashIdx >= 0 {
		core = v[:dashIdx]
		prerelease = v[dashIdx:]
	}

	parts := strings.Split(core, ".")
	if len(parts) == 4 && parts[3] == "0" {
		allNumeric := true
		for _, p := range parts {
			if _, err := strconv.Atoi(p); err != nil {
				allNumeric = false
				break
			}
		}
		if allNumeric {
			core = strings.Join(parts[:3], ".")
		}
	}

	return core + prerelease
}

type projectAssetsFile struct {
	Version                     int                                   `json:"version"`
	Targets                     map[string]map[string]assetTargetItem `json:"targets"`
	Libraries                   map[string]assetLibraryItem           `json:"libraries"`
	PackageFolders              map[string]any                        `json:"packageFolders"`
	ProjectFileDependencyGroups map[string][]string                   `json:"projectFileDependencyGroups"`
	Project                     assetProjectSection                   `json:"project"`
}

type assetTargetItem struct {
	Type         string            `json:"type"`
	Dependencies map[string]string `json:"dependencies"`
}

type assetLibraryItem struct {
	Type string `json:"type"`
	Path string `json:"path"`
}

type assetProjectSection struct {
	Frameworks map[string]assetFramework `json:"frameworks"`
}

type assetFramework struct {
	TargetAlias  string                     `json:"targetAlias"`
	Dependencies map[string]json.RawMessage `json:"dependencies"`
}

// ParseProjectAssets parses a NuGet project.assets.json file without reading local .nuspec licenses.
func ParseProjectAssets(assetsPath, projectDisplayPath, inventoryDisplayPath string) (NuGetParseResult, error) {
	return ParseProjectAssetsWithOptions(assetsPath, projectDisplayPath, inventoryDisplayPath, false)
}

// ParseProjectAssetsWithOptions parses a NuGet project.assets.json file and optionally extracts
// zero-network SPDX license metadata from local cached .nuspec files via packageFolders.
func ParseProjectAssetsWithOptions(assetsPath, projectDisplayPath, inventoryDisplayPath string, extractLicenses bool) (NuGetParseResult, error) {
	raw, hash, err := ReadFileWithHash(assetsPath)
	if err != nil {
		return NuGetParseResult{}, fmt.Errorf("read %s: %w", assetsPath, err)
	}

	var parsed projectAssetsFile
	if err := json.Unmarshal(stripUTF8BOM(raw), &parsed); err != nil {
		return NuGetParseResult{}, fmt.Errorf("malformed project.assets.json (%s): %w", inventoryDisplayPath, err)
	}
	if parsed.Targets == nil {
		return NuGetParseResult{}, fmt.Errorf("invalid project.assets.json (%s): missing 'targets' section", inventoryDisplayPath)
	}

	res := NuGetParseResult{
		InventoryFile: model.InventoryFile{
			Path:      inventoryDisplayPath,
			SHA256:    hash,
			Kind:      "project.assets.json",
			Ecosystem: model.EcosystemNuGet,
		},
		Occurrences: []model.PackageOccurrence{},
		Unresolved:  []model.UnresolvedItem{},
	}

	// Build alias map from project.frameworks (e.g. ".NETCoreApp,Version=v8.0" -> "net8.0")
	tfmAliases := make(map[string]string)
	directByTFM := make(map[string]map[string]bool)

	addDirect := func(tfmKey, pkgID string) {
		if tfmKey == "" || pkgID == "" {
			return
		}
		k := strings.ToLower(tfmKey)
		if directByTFM[k] == nil {
			directByTFM[k] = make(map[string]bool)
		}
		directByTFM[k][strings.ToLower(pkgID)] = true
	}

	for fwKey, fw := range parsed.Project.Frameworks {
		alias := strings.TrimSpace(fw.TargetAlias)
		if alias != "" {
			tfmAliases[fwKey] = alias
		}
		for depName := range fw.Dependencies {
			addDirect(fwKey, depName)
			if alias != "" {
				addDirect(alias, depName)
			}
		}
	}

	for grpKey, entries := range parsed.ProjectFileDependencyGroups {
		alias := tfmAliases[grpKey]
		for _, entry := range entries {
			pkgName := extractDependencyGroupPackageName(entry)
			addDirect(grpKey, pkgName)
			if alias != "" {
				addDirect(alias, pkgName)
			}
		}
	}

	targetKeys := make([]string, 0, len(parsed.Targets))
	for tk := range parsed.Targets {
		targetKeys = append(targetKeys, tk)
	}
	sort.Strings(targetKeys)

	pkgFolders := make([]string, 0, len(parsed.PackageFolders))
	if extractLicenses {
		for folder := range parsed.PackageFolders {
			if f := strings.TrimSpace(folder); f != "" {
				pkgFolders = append(pkgFolders, f)
			}
		}
		sort.Strings(pkgFolders)
	}
	nuspecCache := make(map[string]string)

	rootLabel := path.Base(strings.ReplaceAll(projectDisplayPath, "\\", "/"))
	if rootLabel == "" || rootLabel == "." || rootLabel == "/" {
		rootLabel = projectDisplayPath
	}

	for _, targetKey := range targetKeys {
		targetPkgs := parsed.Targets[targetKey]
		displayContext := normalizeTargetContext(targetKey, tfmAliases)
		baseTFM := targetKey
		if slash := strings.IndexByte(targetKey, '/'); slash >= 0 {
			baseTFM = targetKey[:slash]
		}
		baseAlias := tfmAliases[baseTFM]

		pkgKeys := make([]string, 0, len(targetPkgs))
		for pk := range targetPkgs {
			pkgKeys = append(pkgKeys, pk)
		}
		sort.Strings(pkgKeys)

		// Build per-TFM dependency graph (including internal project edges) for shortest-path BFS.
		type nugetGraphNode struct {
			lowerName   string
			name        string
			resolvedVer string
			isProject   bool
			deps        []string // sorted lower-case dependency IDs
		}
		nodesByLower := make(map[string]nugetGraphNode, len(pkgKeys))
		inDegree := make(map[string]int, len(pkgKeys))
		for _, pk := range pkgKeys {
			item := targetPkgs[pk]
			itemType := strings.ToLower(strings.TrimSpace(item.Type))
			if itemType == "" {
				if lib, ok := parsed.Libraries[pk]; ok {
					itemType = strings.ToLower(strings.TrimSpace(lib.Type))
				}
			}
			if itemType != "" && itemType != "package" && itemType != "project" {
				continue
			}
			slashIdx := strings.IndexByte(pk, '/')
			if slashIdx <= 0 || slashIdx == len(pk)-1 {
				continue
			}
			pName := pk[:slashIdx]
			rVer := NormalizeNuGetVersion(pk[slashIdx+1:])
			lName := strings.ToLower(pName)
			depIDs := make([]string, 0, len(item.Dependencies))
			for depName := range item.Dependencies {
				depLower := strings.ToLower(strings.TrimSpace(depName))
				if depLower != "" {
					depIDs = append(depIDs, depLower)
					inDegree[depLower]++
				}
			}
			sort.Strings(depIDs)
			nodesByLower[lName] = nugetGraphNode{
				lowerName:   lName,
				name:        pName,
				resolvedVer: rVer,
				isProject:   itemType == "project",
				deps:        depIDs,
			}
		}

		// Compute shortest paths via deterministic cycle-safe BFS from direct dependencies.
		nodeLabel := func(n nugetGraphNode) string {
			if n.isProject || n.resolvedVer == "" {
				return n.name
			}
			return n.name + "@" + n.resolvedVer
		}
		seedNames := make([]string, 0)
		for lName, n := range nodesByLower {
			if isDirectInMaps(directByTFM, lName, targetKey, baseTFM, baseAlias, displayContext) {
				seedNames = append(seedNames, lName)
			} else if n.isProject && inDegree[lName] == 0 {
				seedNames = append(seedNames, lName)
			}
		}
		sort.Strings(seedNames)

		pathsByLower := make(map[string][]string, len(nodesByLower))
		queue := make([]string, 0, len(nodesByLower))
		for _, s := range seedNames {
			if _, seen := pathsByLower[s]; seen {
				continue
			}
			n := nodesByLower[s]
			pathsByLower[s] = []string{rootLabel, nodeLabel(n)}
			queue = append(queue, s)
		}
		for head := 0; head < len(queue); head++ {
			cur := queue[head]
			curNode := nodesByLower[cur]
			curPath := pathsByLower[cur]
			for _, depLower := range curNode.deps {
				child, exists := nodesByLower[depLower]
				if !exists {
					continue
				}
				if _, seen := pathsByLower[depLower]; seen {
					continue
				}
				nextPath := make([]string, len(curPath)+1)
				copy(nextPath, curPath)
				nextPath[len(curPath)] = nodeLabel(child)
				pathsByLower[depLower] = nextPath
				queue = append(queue, depLower)
			}
		}

		for _, pk := range pkgKeys {
			item := targetPkgs[pk]
			itemType := strings.ToLower(strings.TrimSpace(item.Type))
			if itemType == "" {
				if lib, ok := parsed.Libraries[pk]; ok {
					itemType = strings.ToLower(strings.TrimSpace(lib.Type))
				}
			}
			// ProjectReference / internal project graph edge
			if itemType == "project" {
				continue
			}
			if itemType != "" && itemType != "package" {
				continue
			}

			slashIdx := strings.IndexByte(pk, '/')
			if slashIdx <= 0 || slashIdx == len(pk)-1 {
				res.Unresolved = append(res.Unresolved, model.UnresolvedItem{
					ProjectPath:   projectDisplayPath,
					InventoryPath: inventoryDisplayPath,
					Ecosystem:     string(model.EcosystemNuGet),
					Name:          pk,
					RawSpec:       pk,
					Reason:        "missing resolved version in project.assets.json target entry",
				})
				continue
			}

			pkgName := pk[:slashIdx]
			resolvedVer := NormalizeNuGetVersion(pk[slashIdx+1:])
			if resolvedVer == "" {
				res.Unresolved = append(res.Unresolved, model.UnresolvedItem{
					ProjectPath:   projectDisplayPath,
					InventoryPath: inventoryDisplayPath,
					Ecosystem:     string(model.EcosystemNuGet),
					Name:          pkgName,
					RawSpec:       pk,
					Reason:        "empty resolved version in project.assets.json",
				})
				continue
			}

			depCtx := model.DepTransitive
			lowerName := strings.ToLower(pkgName)
			if isDirectInMaps(directByTFM, lowerName, targetKey, baseTFM, baseAlias, displayContext) {
				depCtx = model.DepDirect
			}

			var depPath []string
			if depCtx == model.DepTransitive {
				if p, ok := pathsByLower[lowerName]; ok && len(p) > 0 {
					depPath = append([]string(nil), p...)
				}
			}

			var resolvedDeps []string
			if node, ok := nodesByLower[lowerName]; ok && len(node.deps) > 0 {
				for _, dLower := range node.deps {
					if child, ok := nodesByLower[dLower]; ok && !child.isProject && child.resolvedVer != "" {
						resolvedDeps = append(resolvedDeps, child.name+"@"+child.resolvedVer)
					}
				}
			}

			var pkgLicense string
			if extractLicenses {
				if cached, ok := nuspecCache[pk]; ok {
					pkgLicense = cached
				} else {
					libPath := ""
					if lib, ok := parsed.Libraries[pk]; ok {
						libPath = lib.Path
					}
					pkgLicense = readNuGetNuspecLicense(pkgFolders, libPath, pkgName, resolvedVer)
					nuspecCache[pk] = pkgLicense
				}
			}

			res.Occurrences = append(res.Occurrences, model.PackageOccurrence{
				Ecosystem:         model.EcosystemNuGet,
				Name:              pkgName,
				ResolvedVersion:   resolvedVer,
				ProjectPath:       projectDisplayPath,
				Context:           displayContext,
				InventoryPath:     inventoryDisplayPath,
				DependencyContext: depCtx,
				DependencyPath:    depPath,
				Dependencies:      resolvedDeps,
				License:           pkgLicense,
			})
		}
	}

	return res, nil
}

type packagesLockFile struct {
	Version      int                                     `json:"version"`
	Dependencies map[string]map[string]packagesLockEntry `json:"dependencies"`
}

type packagesLockEntry struct {
	Type         string            `json:"type"`
	Requested    string            `json:"requested"`
	Resolved     string            `json:"resolved"`
	Dependencies map[string]string `json:"dependencies"`
}

// ParsePackagesLock parses a NuGet packages.lock.json file.
func ParsePackagesLock(lockPath, projectDisplayPath, inventoryDisplayPath string) (NuGetParseResult, error) {
	raw, hash, err := ReadFileWithHash(lockPath)
	if err != nil {
		return NuGetParseResult{}, fmt.Errorf("read %s: %w", lockPath, err)
	}

	var parsed packagesLockFile
	if err := json.Unmarshal(stripUTF8BOM(raw), &parsed); err != nil {
		return NuGetParseResult{}, fmt.Errorf("malformed packages.lock.json (%s): %w", inventoryDisplayPath, err)
	}
	if parsed.Dependencies == nil {
		return NuGetParseResult{}, fmt.Errorf("invalid packages.lock.json (%s): missing 'dependencies' section", inventoryDisplayPath)
	}

	res := NuGetParseResult{
		InventoryFile: model.InventoryFile{
			Path:      inventoryDisplayPath,
			SHA256:    hash,
			Kind:      "packages.lock.json",
			Ecosystem: model.EcosystemNuGet,
		},
		Occurrences: []model.PackageOccurrence{},
		Unresolved:  []model.UnresolvedItem{},
	}

	tfms := make([]string, 0, len(parsed.Dependencies))
	for tfm := range parsed.Dependencies {
		tfms = append(tfms, tfm)
	}
	sort.Strings(tfms)

	rootLabel := path.Base(strings.ReplaceAll(projectDisplayPath, "\\", "/"))
	if rootLabel == "" || rootLabel == "." || rootLabel == "/" {
		rootLabel = projectDisplayPath
	}

	for _, tfm := range tfms {
		pkgs := parsed.Dependencies[tfm]
		names := make([]string, 0, len(pkgs))
		for n := range pkgs {
			names = append(names, n)
		}
		sort.Strings(names)

		// Build per-TFM dependency graph for shortest-path BFS.
		type lockNode struct {
			lowerName   string
			name        string
			resolvedVer string
			isProject   bool
			isDirect    bool
			deps        []string
		}
		nodesByLower := make(map[string]lockNode, len(names))
		inDegree := make(map[string]int, len(names))
		for _, name := range names {
			entry := pkgs[name]
			lName := strings.ToLower(name)
			typ := strings.ToLower(strings.TrimSpace(entry.Type))
			depIDs := make([]string, 0, len(entry.Dependencies))
			for depName := range entry.Dependencies {
				dl := strings.ToLower(strings.TrimSpace(depName))
				if dl != "" {
					depIDs = append(depIDs, dl)
					inDegree[dl]++
				}
			}
			sort.Strings(depIDs)
			nodesByLower[lName] = lockNode{
				lowerName:   lName,
				name:        name,
				resolvedVer: NormalizeNuGetVersion(entry.Resolved),
				isProject:   typ == "project",
				isDirect:    typ == "direct",
				deps:        depIDs,
			}
		}

		nodeLabel := func(n lockNode) string {
			if n.isProject || n.resolvedVer == "" {
				return n.name
			}
			return n.name + "@" + n.resolvedVer
		}
		seedNames := make([]string, 0)
		for lName, n := range nodesByLower {
			if n.isDirect || (n.isProject && inDegree[lName] == 0) {
				seedNames = append(seedNames, lName)
			}
		}
		sort.Strings(seedNames)

		pathsByLower := make(map[string][]string, len(nodesByLower))
		queue := make([]string, 0, len(nodesByLower))
		for _, s := range seedNames {
			if _, seen := pathsByLower[s]; seen {
				continue
			}
			n := nodesByLower[s]
			pathsByLower[s] = []string{rootLabel, nodeLabel(n)}
			queue = append(queue, s)
		}
		for head := 0; head < len(queue); head++ {
			cur := queue[head]
			curNode := nodesByLower[cur]
			curPath := pathsByLower[cur]
			for _, depLower := range curNode.deps {
				child, exists := nodesByLower[depLower]
				if !exists {
					continue
				}
				if _, seen := pathsByLower[depLower]; seen {
					continue
				}
				nextPath := make([]string, len(curPath)+1)
				copy(nextPath, curPath)
				nextPath[len(curPath)] = nodeLabel(child)
				pathsByLower[depLower] = nextPath
				queue = append(queue, depLower)
			}
		}

		for _, name := range names {
			entry := pkgs[name]
			if strings.EqualFold(strings.TrimSpace(entry.Type), "project") {
				continue
			}

			resolvedVer := NormalizeNuGetVersion(entry.Resolved)
			if resolvedVer == "" {
				res.Unresolved = append(res.Unresolved, model.UnresolvedItem{
					ProjectPath:   projectDisplayPath,
					InventoryPath: inventoryDisplayPath,
					Ecosystem:     string(model.EcosystemNuGet),
					Name:          name,
					RawSpec:       entry.Requested,
					Reason:        "missing resolved version in packages.lock.json",
				})
				continue
			}

			depCtx := model.DepUnknown
			switch strings.ToLower(strings.TrimSpace(entry.Type)) {
			case "direct":
				depCtx = model.DepDirect
			case "transitive", "centraltransitive":
				depCtx = model.DepTransitive
			}

			lowerName := strings.ToLower(name)
			var depPath []string
			if depCtx == model.DepTransitive {
				if p, ok := pathsByLower[lowerName]; ok && len(p) > 0 {
					depPath = append([]string(nil), p...)
				}
			}
			var resolvedDeps []string
			if node, ok := nodesByLower[lowerName]; ok && len(node.deps) > 0 {
				for _, dLower := range node.deps {
					if child, ok := nodesByLower[dLower]; ok && !child.isProject && child.resolvedVer != "" {
						resolvedDeps = append(resolvedDeps, child.name+"@"+child.resolvedVer)
					}
				}
			}

			res.Occurrences = append(res.Occurrences, model.PackageOccurrence{
				Ecosystem:         model.EcosystemNuGet,
				Name:              name,
				ResolvedVersion:   resolvedVer,
				ProjectPath:       projectDisplayPath,
				Context:           tfm,
				InventoryPath:     inventoryDisplayPath,
				DependencyContext: depCtx,
				DependencyPath:    depPath,
				Dependencies:      resolvedDeps,
			})
		}
	}

	return res, nil
}

func extractDependencyGroupPackageName(entry string) string {
	trimmed := strings.TrimSpace(entry)
	if trimmed == "" {
		return ""
	}
	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

func normalizeTargetContext(targetKey string, aliases map[string]string) string {
	if slash := strings.IndexByte(targetKey, '/'); slash >= 0 {
		base := targetKey[:slash]
		rid := targetKey[slash+1:]
		if a, ok := aliases[base]; ok && a != "" {
			return a + "/" + rid
		}
		return targetKey
	}
	if a, ok := aliases[targetKey]; ok && a != "" {
		return a
	}
	return targetKey
}

func isDirectInMaps(directByTFM map[string]map[string]bool, lowerName string, keys ...string) bool {
	for _, k := range keys {
		if k == "" {
			continue
		}
		if m, ok := directByTFM[strings.ToLower(k)]; ok && m[lowerName] {
			return true
		}
	}
	// Also check empty TFM group ("") used by NuGet for TFM-agnostic dependencies
	if m, ok := directByTFM[""]; ok && m[lowerName] {
		return true
	}
	return false
}

func findNearestAncestorFile(startDir, boundaryDir, fileName string) string {
	absStart, err := filepath.Abs(startDir)
	if err != nil {
		return ""
	}
	absBound, err := filepath.Abs(boundaryDir)
	if err != nil {
		absBound = absStart
	}

	cur := absStart
	for depth := 0; depth < 16; depth++ {
		candidate := filepath.Join(cur, fileName)
		if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
			return candidate
		}
		if strings.EqualFold(cur, absBound) {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return ""
}

func stripUTF8BOM(b []byte) []byte {
	if len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		return b[3:]
	}
	return b
}

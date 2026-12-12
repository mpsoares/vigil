package discovery

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mpsoares/vigil/internal/glob"
	"github.com/mpsoares/vigil/internal/inventory"
	"github.com/mpsoares/vigil/internal/model"
)

// RestoreFunc is an optional callback invoked only when --allow-restore is explicitly enabled
// and a .csproj lacks project.assets.json (and packages.lock.json).
type RestoreFunc func(ctx context.Context, csprojPath string) error

// Options configures project discovery and inventory parsing.
type Options struct {
	Target          string
	Ecosystem       string // all | nuget | npm | container
	Images          []string
	ExcludePaths    []string
	AllowRestore    bool
	IncludeLicenses bool
	RestoreFn       RestoreFunc
	VerboseLog      func(format string, args ...any)
}

// Result contains all discovered inventory occurrences, coverage metadata, and operational errors.
type Result struct {
	RootDir           string
	Occurrences       []model.PackageOccurrence
	AssessedFiles     []model.InventoryFile
	Coverage          model.CoverageSummary
	OperationalErrors []model.OperationalError
}

var skipWalkDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"bin":          true,
	"obj":          true,
	".vs":          true,
	".idea":        true,
}

// DiscoverAndParse traverses the target path (directory or single manifest), parses supported
// NuGet and npm inventories, and isolates parse failures per project.
func DiscoverAndParse(ctx context.Context, opts Options) (Result, error) {
	res := Result{
		Occurrences:   []model.PackageOccurrence{},
		AssessedFiles: []model.InventoryFile{},
		Coverage: model.CoverageSummary{
			Items:            []model.CoverageItem{},
			UnresolvedItems:  []model.UnresolvedItem{},
			ExcludedPackages: []model.ExcludedPackageItem{},
		},
		OperationalErrors: []model.OperationalError{},
	}

	absTarget, err := filepath.Abs(opts.Target)
	if err != nil {
		return res, fmt.Errorf("resolve target path %q: %w", opts.Target, err)
	}
	st, err := os.Stat(absTarget)
	if err != nil {
		return res, fmt.Errorf("target path %q is not accessible: %w", opts.Target, err)
	}

	includeNuGet := opts.Ecosystem == "all" || opts.Ecosystem == "nuget"
	includeNPM := opts.Ecosystem == "all" || opts.Ecosystem == "npm"
	includeContainer := opts.Ecosystem == "container"

	var csprojFiles []string
	var pkgJSONFiles []string
	var packagesConfigFiles []string
	var yarnLockFiles []string
	var pnpmLockFiles []string
	var dockerFiles []string

	if !st.IsDir() {
		res.RootDir = filepath.Dir(absTarget)
		base := filepath.Base(absTarget)
		lowerBase := strings.ToLower(base)
		switch {
		case strings.HasSuffix(lowerBase, ".csproj"):
			if includeNuGet {
				csprojFiles = append(csprojFiles, absTarget)
			}
		case lowerBase == "package.json":
			if includeNPM {
				pkgJSONFiles = append(pkgJSONFiles, absTarget)
			}
		case lowerBase == "packages.config":
			if includeNuGet {
				packagesConfigFiles = append(packagesConfigFiles, absTarget)
			}
		case lowerBase == "yarn.lock":
			if includeNPM {
				yarnLockFiles = append(yarnLockFiles, absTarget)
			}
		case lowerBase == "pnpm-lock.yaml":
			if includeNPM {
				pnpmLockFiles = append(pnpmLockFiles, absTarget)
			}
		default:
			return res, fmt.Errorf("unsupported target file %q; expected a directory, *.csproj, or package.json", opts.Target)
		}
	} else {
		res.RootDir = absTarget
		err = filepath.WalkDir(absTarget, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				rel := inventory.DisplayPath(absTarget, path)
				res.OperationalErrors = append(res.OperationalErrors, model.OperationalError{
					Code:    "DISCOVERY_READ_ERROR",
					Scope:   rel,
					Message: walkErr.Error(),
				})
				return nil
			}
			if d.IsDir() {
				if path != absTarget && skipWalkDirs[strings.ToLower(d.Name())] {
					return filepath.SkipDir
				}
				return nil
			}

			lowerName := strings.ToLower(d.Name())
			switch {
			case strings.HasSuffix(lowerName, ".csproj"):
				if includeNuGet {
					csprojFiles = append(csprojFiles, path)
				}
			case lowerName == "package.json":
				if includeNPM {
					pkgJSONFiles = append(pkgJSONFiles, path)
				}
			case lowerName == "packages.config":
				if includeNuGet {
					packagesConfigFiles = append(packagesConfigFiles, path)
				}
			case lowerName == "yarn.lock":
				if includeNPM {
					yarnLockFiles = append(yarnLockFiles, path)
				}
			case lowerName == "pnpm-lock.yaml":
				if includeNPM {
					pnpmLockFiles = append(pnpmLockFiles, path)
				}
			case lowerName == "dockerfile" || strings.HasPrefix(lowerName, "dockerfile.") || lowerName == "containerfile":
				if includeContainer {
					dockerFiles = append(dockerFiles, path)
				}
			}
			return nil
		})
		if err != nil {
			return res, fmt.Errorf("walk directory %q: %w", opts.Target, err)
		}
	}

	sort.Strings(csprojFiles)
	sort.Strings(pkgJSONFiles)
	sort.Strings(packagesConfigFiles)
	sort.Strings(yarnLockFiles)
	sort.Strings(pnpmLockFiles)

	// Process legacy NuGet packages.config inventories (supported in v2.0)
	packagesConfigDirs := make(map[string]string)
	for _, p := range packagesConfigFiles {
		rel := inventory.DisplayPath(res.RootDir, p)
		if pat := matchExcludePath(opts.ExcludePaths, rel); pat != "" {
			addCoverage(&res.Coverage, model.CoverageItem{
				ProjectPath: rel,
				Ecosystem:   string(model.EcosystemNuGet),
				Status:      model.CoverageExcluded,
				Reason:      fmt.Sprintf("excluded by --exclude-path %q", pat),
			})
			continue
		}
		parsed, parseErr := inventory.ParsePackagesConfig(p, rel, rel)
		if parseErr != nil {
			addCoverage(&res.Coverage, model.CoverageItem{
				ProjectPath:   rel,
				InventoryPath: rel,
				Ecosystem:     string(model.EcosystemNuGet),
				Status:        model.CoverageFailed,
				Reason:        parseErr.Error(),
			})
			res.OperationalErrors = append(res.OperationalErrors, model.OperationalError{
				Code:    "NUGET_PACKAGES_CONFIG_PARSE_ERROR",
				Scope:   rel,
				Message: parseErr.Error(),
			})
			continue
		}
		packagesConfigDirs[filepath.Dir(p)] = p
		res.AssessedFiles = append(res.AssessedFiles, parsed.InventoryFile)
		res.Occurrences = append(res.Occurrences, parsed.Occurrences...)
		res.Coverage.UnresolvedItems = append(res.Coverage.UnresolvedItems, parsed.Unresolved...)
		addCoverage(&res.Coverage, model.CoverageItem{
			ProjectPath:   rel,
			InventoryPath: rel,
			Ecosystem:     string(model.EcosystemNuGet),
			Status:        model.CoverageAssessed,
			Reason:        "assessed via legacy NuGet packages.config",
		})
	}

	// Track standalone yarn.lock / pnpm-lock.yaml directories (paired with package.json when present)
	pkgJSONDirs := make(map[string]bool, len(pkgJSONFiles))
	for _, p := range pkgJSONFiles {
		pkgJSONDirs[filepath.Dir(p)] = true
	}
	for _, p := range yarnLockFiles {
		if pkgJSONDirs[filepath.Dir(p)] {
			continue
		}
		rel := inventory.DisplayPath(res.RootDir, p)
		if pat := matchExcludePath(opts.ExcludePaths, rel); pat != "" {
			addCoverage(&res.Coverage, model.CoverageItem{
				ProjectPath: rel,
				Ecosystem:   string(model.EcosystemNPM),
				Status:      model.CoverageExcluded,
				Reason:      fmt.Sprintf("excluded by --exclude-path %q", pat),
			})
			continue
		}
		parsed, parseErr := inventory.ParseYarnLock(p, "", rel, rel)
		if parseErr != nil {
			addCoverage(&res.Coverage, model.CoverageItem{
				ProjectPath:   rel,
				InventoryPath: rel,
				Ecosystem:     string(model.EcosystemNPM),
				Status:        model.CoverageFailed,
				Reason:        parseErr.Error(),
			})
			res.OperationalErrors = append(res.OperationalErrors, model.OperationalError{
				Code:    "YARN_LOCK_PARSE_ERROR",
				Scope:   rel,
				Message: parseErr.Error(),
			})
			continue
		}
		res.AssessedFiles = append(res.AssessedFiles, parsed.InventoryFile)
		res.Occurrences = append(res.Occurrences, parsed.Occurrences...)
		res.Coverage.UnresolvedItems = append(res.Coverage.UnresolvedItems, parsed.Unresolved...)
		addCoverage(&res.Coverage, model.CoverageItem{
			ProjectPath:   rel,
			InventoryPath: rel,
			Ecosystem:     string(model.EcosystemNPM),
			Status:        model.CoverageAssessed,
			Reason:        "assessed via yarn.lock",
		})
	}
	for _, p := range pnpmLockFiles {
		if pkgJSONDirs[filepath.Dir(p)] {
			continue
		}
		rel := inventory.DisplayPath(res.RootDir, p)
		if pat := matchExcludePath(opts.ExcludePaths, rel); pat != "" {
			addCoverage(&res.Coverage, model.CoverageItem{
				ProjectPath: rel,
				Ecosystem:   string(model.EcosystemNPM),
				Status:      model.CoverageExcluded,
				Reason:      fmt.Sprintf("excluded by --exclude-path %q", pat),
			})
			continue
		}
		parsed, parseErr := inventory.ParsePnpmLock(p, rel, rel)
		if parseErr != nil {
			addCoverage(&res.Coverage, model.CoverageItem{
				ProjectPath:   rel,
				InventoryPath: rel,
				Ecosystem:     string(model.EcosystemNPM),
				Status:        model.CoverageFailed,
				Reason:        parseErr.Error(),
			})
			res.OperationalErrors = append(res.OperationalErrors, model.OperationalError{
				Code:    "PNPM_LOCK_PARSE_ERROR",
				Scope:   rel,
				Message: parseErr.Error(),
			})
			continue
		}
		res.AssessedFiles = append(res.AssessedFiles, parsed.InventoryFile)
		res.Occurrences = append(res.Occurrences, parsed.Occurrences...)
		res.Coverage.UnresolvedItems = append(res.Coverage.UnresolvedItems, parsed.Unresolved...)
		addCoverage(&res.Coverage, model.CoverageItem{
			ProjectPath:   rel,
			InventoryPath: rel,
			Ecosystem:     string(model.EcosystemNPM),
			Status:        model.CoverageAssessed,
			Reason:        "assessed via pnpm-lock.yaml",
		})
	}

	// Process NuGet .csproj projects
	for _, csproj := range csprojFiles {
		relProj := inventory.DisplayPath(res.RootDir, csproj)
		if pat := matchExcludePath(opts.ExcludePaths, relProj); pat != "" {
			addCoverage(&res.Coverage, model.CoverageItem{
				ProjectPath: relProj,
				Ecosystem:   string(model.EcosystemNuGet),
				Status:      model.CoverageExcluded,
				Reason:      fmt.Sprintf("excluded by --exclude-path %q", pat),
			})
			continue
		}

		info, err := inventory.InspectNuGetProject(csproj, res.RootDir)
		if err != nil {
			addCoverage(&res.Coverage, model.CoverageItem{
				ProjectPath: relProj,
				Ecosystem:   string(model.EcosystemNuGet),
				Status:      model.CoverageFailed,
				Reason:      err.Error(),
			})
			res.OperationalErrors = append(res.OperationalErrors, model.OperationalError{
				Code:    "NUGET_PROJECT_PARSE_ERROR",
				Scope:   relProj,
				Message: err.Error(),
			})
			continue
		}

		// Legacy non-SDK project (e.g., .NET Framework MSBuild 2003 .csproj without PackageReference)
		if !info.IsSDKStyle && !info.HasPackageReferences {
			assetsPath := inventory.ResolveProjectAssetsPath(info)
			lockPath := inventory.ResolvePackagesLockPath(info)
			if !fileExists(assetsPath) && lockPath == "" {
				if _, hasPkgCfg := packagesConfigDirs[info.ProjectDir]; hasPkgCfg {
					// Already assessed via sibling packages.config
					continue
				}
				addCoverage(&res.Coverage, model.CoverageItem{
					ProjectPath: relProj,
					Ecosystem:   string(model.EcosystemNuGet),
					Status:      model.CoverageUnsupported,
					Reason:      "legacy non-SDK .csproj without PackageReference or packages.config is not supported",
				})
				continue
			}
		}

		assetsPath := inventory.ResolveProjectAssetsPath(info)
		lockPath := inventory.ResolvePackagesLockPath(info)
		assetsExists := fileExists(assetsPath)

		// Opt-in restore ONLY when --allow-restore is true and project.assets.json is missing (and no packages.lock.json).
		if !assetsExists && lockPath == "" && opts.AllowRestore && opts.RestoreFn != nil {
			if opts.VerboseLog != nil {
				opts.VerboseLog("project.assets.json missing for %s; invoking opt-in dotnet restore", relProj)
			}
			if restoreErr := opts.RestoreFn(ctx, csproj); restoreErr != nil {
				addCoverage(&res.Coverage, model.CoverageItem{
					ProjectPath: relProj,
					Ecosystem:   string(model.EcosystemNuGet),
					Status:      model.CoverageFailed,
					Reason:      fmt.Sprintf("dotnet restore failed: %v", restoreErr),
				})
				res.OperationalErrors = append(res.OperationalErrors, model.OperationalError{
					Code:    "DOTNET_RESTORE_FAILED",
					Scope:   relProj,
					Message: restoreErr.Error(),
				})
				continue
			}
			assetsExists = fileExists(assetsPath)
		}

		if assetsExists {
			relAssets := inventory.DisplayPath(res.RootDir, assetsPath)
			parsed, parseErr := inventory.ParseProjectAssetsWithOptions(assetsPath, relProj, relAssets, opts.IncludeLicenses)
			if parseErr != nil {
				addCoverage(&res.Coverage, model.CoverageItem{
					ProjectPath:   relProj,
					InventoryPath: relAssets,
					Ecosystem:     string(model.EcosystemNuGet),
					Status:        model.CoverageFailed,
					Reason:        parseErr.Error(),
				})
				res.OperationalErrors = append(res.OperationalErrors, model.OperationalError{
					Code:    "NUGET_ASSETS_PARSE_ERROR",
					Scope:   relAssets,
					Message: parseErr.Error(),
				})
				continue
			}
			if info.IsTestProject {
				for i := range parsed.Occurrences {
					parsed.Occurrences[i].IsTestProject = true
				}
			}
			res.AssessedFiles = append(res.AssessedFiles, parsed.InventoryFile)
			res.Occurrences = append(res.Occurrences, parsed.Occurrences...)
			res.Coverage.UnresolvedItems = append(res.Coverage.UnresolvedItems, parsed.Unresolved...)
			reason := ""
			if info.ManagePackageVersionsCentrally {
				reason = "assessed via project.assets.json (Central Package Management detected)"
			}
			addCoverage(&res.Coverage, model.CoverageItem{
				ProjectPath:   relProj,
				InventoryPath: relAssets,
				Ecosystem:     string(model.EcosystemNuGet),
				Status:        model.CoverageAssessed,
				Reason:        reason,
			})
			continue
		}

		if lockPath != "" {
			relLock := inventory.DisplayPath(res.RootDir, lockPath)
			parsed, parseErr := inventory.ParsePackagesLock(lockPath, relProj, relLock)
			if parseErr != nil {
				addCoverage(&res.Coverage, model.CoverageItem{
					ProjectPath:   relProj,
					InventoryPath: relLock,
					Ecosystem:     string(model.EcosystemNuGet),
					Status:        model.CoverageFailed,
					Reason:        parseErr.Error(),
				})
				res.OperationalErrors = append(res.OperationalErrors, model.OperationalError{
					Code:    "NUGET_LOCK_PARSE_ERROR",
					Scope:   relLock,
					Message: parseErr.Error(),
				})
				continue
			}
			if info.IsTestProject {
				for i := range parsed.Occurrences {
					parsed.Occurrences[i].IsTestProject = true
				}
			}
			res.AssessedFiles = append(res.AssessedFiles, parsed.InventoryFile)
			res.Occurrences = append(res.Occurrences, parsed.Occurrences...)
			res.Coverage.UnresolvedItems = append(res.Coverage.UnresolvedItems, parsed.Unresolved...)
			addCoverage(&res.Coverage, model.CoverageItem{
				ProjectPath:   relProj,
				InventoryPath: relLock,
				Ecosystem:     string(model.EcosystemNuGet),
				Status:        model.CoverageAssessed,
			})
			continue
		}

		// Missing inventory -> mark unassessed with actionable instructions
		addCoverage(&res.Coverage, model.CoverageItem{
			ProjectPath:  relProj,
			Ecosystem:    string(model.EcosystemNuGet),
			Status:       model.CoverageUnassessed,
			Reason:       "missing project.assets.json and packages.lock.json",
			Instructions: fmt.Sprintf("Run 'dotnet restore %q' (or re-run vigil with --allow-restore) to generate obj/project.assets.json, or enable packages.lock.json via <RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>.", relProj),
		})
	}

	// Process npm package.json files (sorted shallowest-first so root workspace lockfiles register workspace dirs first)
	sort.Slice(pkgJSONFiles, func(i, j int) bool {
		di := strings.Count(filepath.ToSlash(pkgJSONFiles[i]), "/")
		dj := strings.Count(filepath.ToSlash(pkgJSONFiles[j]), "/")
		if di != dj {
			return di < dj
		}
		return pkgJSONFiles[i] < pkgJSONFiles[j]
	})

	coveredWorkspaceDirs := make(map[string]bool)

	for _, pkgJSON := range pkgJSONFiles {
		relProj := inventory.DisplayPath(res.RootDir, pkgJSON)
		if pat := matchExcludePath(opts.ExcludePaths, relProj); pat != "" {
			addCoverage(&res.Coverage, model.CoverageItem{
				ProjectPath: relProj,
				Ecosystem:   string(model.EcosystemNPM),
				Status:      model.CoverageExcluded,
				Reason:      fmt.Sprintf("excluded by --exclude-path %q", pat),
			})
			continue
		}

		dir := filepath.Dir(pkgJSON)
		shrinkwrap := filepath.Join(dir, "npm-shrinkwrap.json")
		pkgLock := filepath.Join(dir, "package-lock.json")
		yarnLock := filepath.Join(dir, "yarn.lock")
		pnpmLock := filepath.Join(dir, "pnpm-lock.yaml")

		var lockPath, lockKind string
		switch {
		case fileExists(shrinkwrap):
			lockPath = shrinkwrap
			lockKind = "npm-shrinkwrap.json"
		case fileExists(pkgLock):
			lockPath = pkgLock
			lockKind = "package-lock.json"
		case fileExists(pnpmLock):
			lockPath = pnpmLock
			lockKind = "pnpm-lock.yaml"
		case fileExists(yarnLock):
			lockPath = yarnLock
			lockKind = "yarn.lock"
		}

		if lockPath == "" {
			// If covered by a parent workspace lockfile, do not falsely report as missing inventory.
			cleanDir := filepath.Clean(dir)
			if coveredWorkspaceDirs[cleanDir] {
				continue
			}
			addCoverage(&res.Coverage, model.CoverageItem{
				ProjectPath:  relProj,
				Ecosystem:    string(model.EcosystemNPM),
				Status:       model.CoverageUnassessed,
				Reason:       "missing package-lock.json, npm-shrinkwrap.json, yarn.lock, or pnpm-lock.yaml",
				Instructions: fmt.Sprintf("Run 'npm install --package-lock-only' (or yarn/pnpm install) in the directory containing %q to generate a supported lockfile.", relProj),
			})
			continue
		}

		relLock := inventory.DisplayPath(res.RootDir, lockPath)
		var parsed inventory.NPMParseResult
		var parseErr error
		switch lockKind {
		case "pnpm-lock.yaml":
			parsed, parseErr = inventory.ParsePnpmLock(lockPath, relProj, relLock)
		case "yarn.lock":
			parsed, parseErr = inventory.ParseYarnLock(lockPath, pkgJSON, relProj, relLock)
		default:
			parsed, parseErr = inventory.ParseNPMLockfileWithOptions(lockPath, pkgJSON, relProj, relLock, lockKind, opts.IncludeLicenses)
		}
		if parseErr != nil {
			if errors.Is(parseErr, inventory.ErrUnsupportedNPMLockfile) {
				addCoverage(&res.Coverage, model.CoverageItem{
					ProjectPath:   relProj,
					InventoryPath: relLock,
					Ecosystem:     string(model.EcosystemNPM),
					Status:        model.CoverageUnsupported,
					Reason:        parseErr.Error(),
				})
				continue
			}
			addCoverage(&res.Coverage, model.CoverageItem{
				ProjectPath:   relProj,
				InventoryPath: relLock,
				Ecosystem:     string(model.EcosystemNPM),
				Status:        model.CoverageFailed,
				Reason:        parseErr.Error(),
			})
			res.OperationalErrors = append(res.OperationalErrors, model.OperationalError{
				Code:    "NPM_LOCK_PARSE_ERROR",
				Scope:   relLock,
				Message: parseErr.Error(),
			})
			continue
		}

		for _, wsDir := range parsed.WorkspaceDirs {
			coveredWorkspaceDirs[filepath.Clean(wsDir)] = true
		}

		res.AssessedFiles = append(res.AssessedFiles, parsed.InventoryFile)
		res.Occurrences = append(res.Occurrences, parsed.Occurrences...)
		res.Coverage.UnresolvedItems = append(res.Coverage.UnresolvedItems, parsed.Unresolved...)
		addCoverage(&res.Coverage, model.CoverageItem{
			ProjectPath:   relProj,
			InventoryPath: relLock,
			Ecosystem:     string(model.EcosystemNPM),
			Status:        model.CoverageAssessed,
		})
	}

	// Process explicit container image tarballs / extracted rootfs paths (--image)
	for _, imgPath := range opts.Images {
		cRes, cErr := inventory.ParseContainerImage(imgPath)
		if cErr != nil {
			addCoverage(&res.Coverage, model.CoverageItem{
				ProjectPath: imgPath,
				Ecosystem:   "container",
				Status:      model.CoverageFailed,
				Reason:      cErr.Error(),
			})
			res.OperationalErrors = append(res.OperationalErrors, model.OperationalError{
				Code:    "CONTAINER_IMAGE_PARSE_ERROR",
				Scope:   imgPath,
				Message: cErr.Error(),
			})
			continue
		}
		res.AssessedFiles = append(res.AssessedFiles, cRes.InventoryFile)
		res.Occurrences = append(res.Occurrences, cRes.Occurrences...)
		addCoverage(&res.Coverage, model.CoverageItem{
			ProjectPath:   imgPath,
			InventoryPath: cRes.InventoryFile.Path,
			Ecosystem:     string(cRes.Ecosystem),
			Status:        model.CoverageAssessed,
			Reason:        fmt.Sprintf("assessed %d OS packages from %s", len(cRes.Occurrences), cRes.Distro),
		})
	}

	// Report Dockerfiles when explicitly scanning --ecosystem container
	for _, df := range dockerFiles {
		relDF := inventory.DisplayPath(res.RootDir, df)
		bases, _ := inventory.InspectDockerfileBaseImages(df)
		reason := "Dockerfile base image requires exported tarball/rootfs for OS package DB inspection"
		if len(bases) > 0 {
			reason = fmt.Sprintf("Dockerfile FROM %s requires exported image tarball for Debian/Alpine OS package DB inspection", strings.Join(bases, ", "))
		}
		addCoverage(&res.Coverage, model.CoverageItem{
			ProjectPath:  relDF,
			Ecosystem:    "container",
			Status:       model.CoverageUnassessed,
			Reason:       reason,
			Instructions: "Export the built image (`docker save <image> -o image.tar`) and run `vigil scan --image image.tar`.",
		})
	}

	eligible := res.Coverage.Discovered - res.Coverage.Excluded
	if eligible > 0 {
		res.Coverage.CoveragePercent = float64(int(float64(res.Coverage.Assessed)*1000/float64(eligible)+0.5)) / 10.0
	}
	sortDiscoveryResult(&res)
	return res, nil
}

func addCoverage(summary *model.CoverageSummary, item model.CoverageItem) {
	summary.Items = append(summary.Items, item)
	summary.Discovered++
	switch item.Status {
	case model.CoverageAssessed:
		summary.Assessed++
	case model.CoverageUnassessed:
		summary.Unassessed++
	case model.CoverageExcluded:
		summary.Excluded++
	case model.CoverageUnsupported:
		summary.Unsupported++
	case model.CoverageFailed:
		summary.Failed++
	}
}

func matchExcludePath(patterns []string, relPath string) string {
	norm := glob.NormalizePath(relPath)
	for _, pat := range patterns {
		if glob.MatchPath(pat, norm) {
			return pat
		}
		// Also check if any parent directory matches the pattern (e.g., --exclude-path legacy matching legacy/app.csproj)
		dir := norm
		for {
			idx := strings.LastIndexByte(dir, '/')
			if idx < 0 {
				break
			}
			dir = dir[:idx]
			if glob.MatchPath(pat, dir) {
				return pat
			}
		}
	}
	return ""
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func sortDiscoveryResult(res *Result) {
	sort.Slice(res.AssessedFiles, func(i, j int) bool {
		return res.AssessedFiles[i].Path < res.AssessedFiles[j].Path
	})
	sort.Slice(res.Coverage.Items, func(i, j int) bool {
		if res.Coverage.Items[i].ProjectPath != res.Coverage.Items[j].ProjectPath {
			return res.Coverage.Items[i].ProjectPath < res.Coverage.Items[j].ProjectPath
		}
		return res.Coverage.Items[i].InventoryPath < res.Coverage.Items[j].InventoryPath
	})
	sort.Slice(res.Coverage.UnresolvedItems, func(i, j int) bool {
		a, b := res.Coverage.UnresolvedItems[i], res.Coverage.UnresolvedItems[j]
		if a.ProjectPath != b.ProjectPath {
			return a.ProjectPath < b.ProjectPath
		}
		return a.Name < b.Name
	})
	sort.Slice(res.Occurrences, func(i, j int) bool {
		a, b := res.Occurrences[i], res.Occurrences[j]
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.ResolvedVersion != b.ResolvedVersion {
			return a.ResolvedVersion < b.ResolvedVersion
		}
		if a.ProjectPath != b.ProjectPath {
			return a.ProjectPath < b.ProjectPath
		}
		return a.Context < b.Context
	})
}

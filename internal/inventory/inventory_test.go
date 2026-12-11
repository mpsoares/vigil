package inventory

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/mpsoares/vigil/internal/model"
)

func TestNormalizeNuGetVersion(t *testing.T) {
	cases := map[string]string{
		"13.0.1.0":        "13.0.1",
		"1.2.3.0-beta.1":  "1.2.3-beta.1",
		"1.0.0.0":         "1.0.0",
		"1.2.3.4":         "1.2.3.4",
		"1.2.0":           "1.2.0",
		"4.3.0-rc1+build": "4.3.0-rc1",
		"2.0":             "2.0",
	}
	for in, want := range cases {
		if got := NormalizeNuGetVersion(in); got != want {
			t.Errorf("NormalizeNuGetVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNuGet_ProjectAssets_MultiTFM_And_ProjectRef(t *testing.T) {
	dir := t.TempDir()
	assetsPath := filepath.Join(dir, "project.assets.json")
	content := `{
  "version": 3,
  "targets": {
    "net8.0": {
      "Newtonsoft.Json/13.0.1.0": { "type": "package" },
      "System.Text.Encodings.Web/4.5.0": { "type": "package" },
      "SharedLib/1.0.0": { "type": "project" }
    },
    "net9.0": {
      "Newtonsoft.Json/13.0.1": { "type": "package" },
      "SharedLib/1.0.0": { "type": "project" }
    }
  },
  "projectFileDependencyGroups": {
    "net8.0": ["Newtonsoft.Json >= 13.0.1", "SharedLib >= 1.0.0"],
    "net9.0": ["Newtonsoft.Json >= 13.0.1"]
  },
  "project": {
    "frameworks": {
      "net8.0": { "targetAlias": "net8.0", "dependencies": { "Newtonsoft.Json": {} } },
      "net9.0": { "targetAlias": "net9.0", "dependencies": { "Newtonsoft.Json": {} } }
    }
  }
}`
	if err := os.WriteFile(assetsPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := ParseProjectAssets(assetsPath, "App/App.csproj", "App/obj/project.assets.json")
	if err != nil {
		t.Fatalf("ParseProjectAssets failed: %v", err)
	}
	if len(res.InventoryFile.SHA256) != 64 {
		t.Errorf("expected 64-char sha256, got %q", res.InventoryFile.SHA256)
	}
	if len(res.Occurrences) != 3 {
		t.Fatalf("expected 3 external occurrences (SharedLib skipped), got %d: %+v", len(res.Occurrences), res.Occurrences)
	}

	foundTransitive := false
	foundNet8Direct := false
	foundNet9Direct := false
	for _, occ := range res.Occurrences {
		if occ.Name == "SharedLib" {
			t.Errorf("ProjectReference SharedLib must not be emitted as external package")
		}
		if occ.Name == "Newtonsoft.Json" && occ.Context == "net8.0" {
			if occ.ResolvedVersion != "13.0.1" {
				t.Errorf("expected normalized version 13.0.1, got %q", occ.ResolvedVersion)
			}
			if occ.DependencyContext != model.DepDirect {
				t.Errorf("expected direct for Newtonsoft.Json net8.0, got %s", occ.DependencyContext)
			}
			foundNet8Direct = true
		}
		if occ.Name == "Newtonsoft.Json" && occ.Context == "net9.0" && occ.DependencyContext == model.DepDirect {
			foundNet9Direct = true
		}
		if occ.Name == "System.Text.Encodings.Web" && occ.Context == "net8.0" {
			if occ.DependencyContext != model.DepTransitive {
				t.Errorf("expected transitive for System.Text.Encodings.Web, got %s", occ.DependencyContext)
			}
			foundTransitive = true
		}
	}
	if !foundNet8Direct || !foundNet9Direct || !foundTransitive {
		t.Errorf("missing expected occurrences: net8=%v net9=%v trans=%v", foundNet8Direct, foundNet9Direct, foundTransitive)
	}
}

func TestNuGet_PackagesLock_And_CPM_And_CustomBaseIntermediate(t *testing.T) {
	root := t.TempDir()
	projDir := filepath.Join(root, "src", "Api")
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Directory.Packages.props at root
	dpp := `<Project>
  <PropertyGroup>
    <ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>
  </PropertyGroup>
  <ItemGroup>
    <PackageVersion Include="Serilog" Version="3.1.1" />
  </ItemGroup>
</Project>`
	if err := os.WriteFile(filepath.Join(root, "Directory.Packages.props"), []byte(dpp), 0o600); err != nil {
		t.Fatal(err)
	}

	// Directory.Build.props with custom BaseIntermediateOutputPath
	dbp := `<Project>
  <PropertyGroup>
    <BaseIntermediateOutputPath>$(MSBuildThisFileDirectory)artifacts/obj/$(MSBuildProjectName)</BaseIntermediateOutputPath>
  </PropertyGroup>
</Project>`
	if err := os.WriteFile(filepath.Join(root, "Directory.Build.props"), []byte(dbp), 0o600); err != nil {
		t.Fatal(err)
	}

	csproj := `<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>
  <ItemGroup><PackageReference Include="Serilog" /></ItemGroup>
</Project>`
	csprojPath := filepath.Join(projDir, "Api.csproj")
	if err := os.WriteFile(csprojPath, []byte(csproj), 0o600); err != nil {
		t.Fatal(err)
	}

	info, err := InspectNuGetProject(csprojPath, root)
	if err != nil {
		t.Fatalf("InspectNuGetProject failed: %v", err)
	}
	if !info.ManagePackageVersionsCentrally {
		t.Errorf("expected ManagePackageVersionsCentrally=true from Directory.Packages.props")
	}
	wantAssets := filepath.Join(root, "artifacts", "obj", "Api", "project.assets.json")
	gotAssets := ResolveProjectAssetsPath(info)
	if filepath.Clean(gotAssets) != filepath.Clean(wantAssets) {
		t.Errorf("ResolveProjectAssetsPath = %q, want %q", gotAssets, wantAssets)
	}

	// Test packages.lock.json parsing
	lockPath := filepath.Join(projDir, "packages.lock.json")
	lockContent := `{
  "version": 1,
  "dependencies": {
    "net8.0": {
      "Serilog": { "type": "Direct", "requested": "[3.1.1, )", "resolved": "3.1.1" },
      "TransPkg": { "type": "CentralTransitive", "requested": "[2.0.0, )", "resolved": "2.0.0.0" },
      "InternalProj": { "type": "Project" }
    }
  }
}`
	if err := os.WriteFile(lockPath, []byte(lockContent), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := ParsePackagesLock(lockPath, "src/Api/Api.csproj", "src/Api/packages.lock.json")
	if err != nil {
		t.Fatalf("ParsePackagesLock failed: %v", err)
	}
	if len(res.Occurrences) != 2 {
		t.Fatalf("expected 2 packages, got %d", len(res.Occurrences))
	}
	if res.Occurrences[0].Name != "Serilog" || res.Occurrences[0].DependencyContext != model.DepDirect {
		t.Errorf("unexpected first pkg: %+v", res.Occurrences[0])
	}
	if res.Occurrences[1].Name != "TransPkg" || res.Occurrences[1].ResolvedVersion != "2.0.0" || res.Occurrences[1].DependencyContext != model.DepTransitive {
		t.Errorf("unexpected second pkg: %+v", res.Occurrences[1])
	}
}

func TestNPM_LockfileV3_Workspaces_Aliases_DevOptional_Ambiguous(t *testing.T) {
	dir := t.TempDir()
	pkgJSON := `{
  "name": "mono-root",
  "workspaces": ["packages/*"],
  "dependencies": {
    "my-lodash": "npm:lodash@^4.17.20",
    "git-dep": "git+https://github.com/example/repo.git#abc123"
  },
  "devDependencies": {
    "jest": "^29.0.0"
  },
  "optionalDependencies": {
    "fsevents": "^2.3.2"
  }
}`
	lockJSON := `{
  "name": "mono-root",
  "lockfileVersion": 3,
  "packages": {
    "": {
      "name": "mono-root",
      "dependencies": {
        "my-lodash": "npm:lodash@^4.17.20",
        "git-dep": "git+https://github.com/example/repo.git#abc123"
      },
      "devDependencies": { "jest": "^29.0.0" },
      "optionalDependencies": { "fsevents": "^2.3.2" }
    },
    "packages/web": {
      "name": "@myorg/web",
      "dependencies": { "@scope/ui": "^1.0.0" }
    },
    "node_modules/@myorg/web": {
      "resolved": "packages/web",
      "link": true
    },
    "node_modules/my-lodash": {
      "name": "lodash",
      "version": "4.17.20",
      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"
    },
    "node_modules/@scope/ui": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/@scope/ui/-/ui-1.0.0.tgz"
    },
    "node_modules/jest": {
      "version": "29.7.0",
      "dev": true
    },
    "node_modules/fsevents": {
      "version": "2.3.3",
      "optional": true
    },
    "node_modules/jest/node_modules/minimist": {
      "version": "1.2.5",
      "dev": true
    },
    "node_modules/git-dep": {
      "version": "1.0.0",
      "resolved": "git+https://github.com/example/repo.git#abc123"
    }
  }
}`
	pkgPath := filepath.Join(dir, "package.json")
	lockPath := filepath.Join(dir, "package-lock.json")
	if err := os.WriteFile(pkgPath, []byte(pkgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lockPath, []byte(lockJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := ParseNPMLockfile(lockPath, pkgPath, "package.json", "package-lock.json", "package-lock.json")
	if err != nil {
		t.Fatalf("ParseNPMLockfile failed: %v", err)
	}

	if len(res.Unresolved) != 1 || res.Unresolved[0].Name != "git-dep" {
		t.Fatalf("expected 1 unresolved git-dep, got %+v", res.Unresolved)
	}

	byName := make(map[string]model.PackageOccurrence)
	for _, occ := range res.Occurrences {
		byName[occ.Name] = occ
	}

	// Workspace link must not be present
	if _, ok := byName["@myorg/web"]; ok {
		t.Errorf("workspace link @myorg/web must not be emitted as external package")
	}
	// Alias must resolve to canonical 'lodash' with localAlias 'my-lodash'
	lod, ok := byName["lodash"]
	if !ok || lod.LocalAlias != "my-lodash" || lod.ResolvedVersion != "4.17.20" || lod.DependencyContext != model.DepDirect {
		t.Errorf("unexpected alias resolution for lodash: %+v", lod)
	}
	// Workspace hoisted direct package
	ui, ok := byName["@scope/ui"]
	if !ok || ui.Context != "packages/web" || ui.DependencyContext != model.DepDirect {
		t.Errorf("unexpected workspace package @scope/ui: %+v", ui)
	}
	// Dev dependency
	jest, ok := byName["jest"]
	if !ok || jest.IsDev == nil || !*jest.IsDev || jest.DependencyContext != model.DepDirect {
		t.Errorf("unexpected jest devDep: %+v", jest)
	}
	// Optional dependency
	fsEv, ok := byName["fsevents"]
	if !ok || fsEv.IsOptional == nil || !*fsEv.IsOptional || fsEv.DependencyContext != model.DepDirect {
		t.Errorf("unexpected fsevents optDep: %+v", fsEv)
	}
	// Transitive nested dependency
	mini, ok := byName["minimist"]
	if !ok || mini.DependencyContext != model.DepTransitive || mini.IsDev == nil || !*mini.IsDev {
		t.Errorf("unexpected transitive minimist: %+v", mini)
	}
}

func TestNPM_LockfileV1_Unsupported(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "package-lock.json")
	if err := os.WriteFile(lockPath, []byte(`{"name":"old","lockfileVersion":1,"dependencies":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := ParseNPMLockfile(lockPath, "", "package.json", "package-lock.json", "package-lock.json")
	if !errors.Is(err, ErrUnsupportedNPMLockfile) {
		t.Fatalf("expected ErrUnsupportedNPMLockfile, got %v", err)
	}
}

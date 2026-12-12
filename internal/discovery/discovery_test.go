package discovery

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/mpsoares/vigil/internal/model"
)

func TestDiscoverAndParse_MixedRepo_Exclusions_And_FaultIsolation(t *testing.T) {
	root := t.TempDir()

	// 1. Valid NuGet project
	writeFile(t, filepath.Join(root, "dotnet-app", "App.csproj"), `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>`)
	writeFile(t, filepath.Join(root, "dotnet-app", "obj", "project.assets.json"), `{
  "version": 3,
  "targets": { "net8.0": { "Newtonsoft.Json/13.0.1": { "type": "package" } } },
  "projectFileDependencyGroups": { "net8.0": ["Newtonsoft.Json >= 13.0.1"] }
}`)

	// 2. Valid npm project with workspace member
	writeFile(t, filepath.Join(root, "web", "package.json"), `{"name":"web","workspaces":["packages/*"],"dependencies":{"lodash":"4.17.20"}}`)
	writeFile(t, filepath.Join(root, "web", "packages", "ui", "package.json"), `{"name":"ui"}`)
	writeFile(t, filepath.Join(root, "web", "package-lock.json"), `{
  "name": "web",
  "lockfileVersion": 3,
  "packages": {
    "": { "dependencies": { "lodash": "4.17.20" } },
    "packages/ui": { "name": "ui" },
    "node_modules/lodash": { "version": "4.17.20" }
  }
}`)

	// 3. Excluded project
	writeFile(t, filepath.Join(root, "samples", "demo", "package.json"), `{"name":"demo"}`)

	// 4. Unassessed NuGet (missing assets & lock)
	writeFile(t, filepath.Join(root, "unrestored", "Missing.csproj"), `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>`)

	// 5. Malformed npm lockfile (fault isolation)
	writeFile(t, filepath.Join(root, "broken-npm", "package.json"), `{"name":"broken"}`)
	writeFile(t, filepath.Join(root, "broken-npm", "package-lock.json"), `{not-valid-json`)

	// 6. Extended ecosystem inputs (packages.config, yarn.lock, pnpm-lock.yaml are now assessed) + unsupported lockfile v1
	writeFile(t, filepath.Join(root, "legacy-nuget", "packages.config"), `<packages><package id="Foo" version="1.0.0" /></packages>`)
	writeFile(t, filepath.Join(root, "yarn-app", "package.json"), `{"name":"yarn-app"}`)
	writeFile(t, filepath.Join(root, "yarn-app", "yarn.lock"), `# yarn lockfile v1`)
	writeFile(t, filepath.Join(root, "pnpm-app", "pnpm-lock.yaml"), `lockfileVersion: '9.0'`)
	writeFile(t, filepath.Join(root, "v1-npm", "package.json"), `{"name":"v1-npm"}`)
	writeFile(t, filepath.Join(root, "v1-npm", "package-lock.json"), `{"name":"v1-npm","lockfileVersion":1,"dependencies":{}}`)

	res, err := DiscoverAndParse(context.Background(), Options{
		Target:       root,
		Ecosystem:    "all",
		ExcludePaths: []string{"samples/**"},
	})
	if err != nil {
		t.Fatalf("DiscoverAndParse failed: %v", err)
	}

	if res.Coverage.Assessed != 5 {
		t.Errorf("expected 5 assessed projects (csproj, npm, packages.config, yarn, pnpm), got %d (items: %+v)", res.Coverage.Assessed, res.Coverage.Items)
	}
	if res.Coverage.Excluded != 1 {
		t.Errorf("expected 1 excluded project, got %d", res.Coverage.Excluded)
	}
	if res.Coverage.Unassessed != 1 {
		t.Errorf("expected 1 unassessed project (workspace child must not be unassessed), got %d (items: %+v)", res.Coverage.Unassessed, res.Coverage.Items)
	}
	if res.Coverage.Failed != 1 {
		t.Errorf("expected 1 failed project (broken-npm), got %d", res.Coverage.Failed)
	}
	if res.Coverage.Unsupported != 1 {
		t.Errorf("expected 1 unsupported input (lockfile v1), got %d (items: %+v)", res.Coverage.Unsupported, res.Coverage.Items)
	}
	if len(res.Occurrences) != 3 {
		t.Errorf("expected 3 occurrences (Newtonsoft.Json + lodash + Foo), got %d", len(res.Occurrences))
	}
	if len(res.AssessedFiles) != 5 {
		t.Errorf("expected 5 assessed files with SHA-256 hashes, got %d", len(res.AssessedFiles))
	}
	if len(res.OperationalErrors) != 1 {
		t.Errorf("expected 1 operational error for broken-npm, got %d", len(res.OperationalErrors))
	}

	// Verify instructions exist for unassessed item
	for _, item := range res.Coverage.Items {
		if item.Status == model.CoverageUnassessed && item.Instructions == "" {
			t.Errorf("expected non-empty instructions for unassessed item %+v", item)
		}
	}
}

func TestDiscoverAndParse_SingleFileTarget(t *testing.T) {
	root := t.TempDir()
	csproj := filepath.Join(root, "Solo.csproj")
	writeFile(t, csproj, `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>`)
	writeFile(t, filepath.Join(root, "obj", "project.assets.json"), `{
  "version": 3,
  "targets": { "net8.0": { "Serilog/3.1.1": { "type": "package" } } },
  "projectFileDependencyGroups": { "net8.0": ["Serilog >= 3.1.1"] }
}`)

	res, err := DiscoverAndParse(context.Background(), Options{
		Target:    csproj,
		Ecosystem: "nuget",
	})
	if err != nil {
		t.Fatalf("DiscoverAndParse single file failed: %v", err)
	}
	if res.Coverage.Assessed != 1 || len(res.Occurrences) != 1 || res.Occurrences[0].Name != "Serilog" {
		t.Errorf("unexpected single file result: %+v", res)
	}
}

func TestDiscoverAndParse_LegacyNonSDKCsprojWithoutPackagesConfigIsUnsupported(t *testing.T) {
	root := t.TempDir()
	legacy := filepath.Join(root, "OldWinForms", "Tool.csproj")
	writeFile(t, legacy, `<?xml version="1.0" encoding="utf-8"?>
<Project ToolsVersion="15.0" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <PropertyGroup><TargetFrameworkVersion>v4.8</TargetFrameworkVersion></PropertyGroup>
</Project>`)

	restoreCalled := false
	res, err := DiscoverAndParse(context.Background(), Options{
		Target:       root,
		Ecosystem:    "nuget",
		AllowRestore: true,
		RestoreFn: func(_ context.Context, _ string) error {
			restoreCalled = true
			return nil
		},
	})
	if err != nil {
		t.Fatalf("DiscoverAndParse failed: %v", err)
	}
	if restoreCalled {
		t.Errorf("must not invoke dotnet restore on legacy non-SDK .csproj without PackageReference")
	}
	if res.Coverage.Unsupported != 1 || res.Coverage.Unassessed != 0 {
		t.Errorf("expected 1 unsupported and 0 unassessed, got %+v", res.Coverage)
	}
}

func writeFile(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

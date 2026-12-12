package inventory

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/mpsoares/vigil/internal/model"
)

func TestNuGet_ProjectAssets_TransitiveChain_And_CycleSafety(t *testing.T) {
	dir := t.TempDir()
	assetsPath := filepath.Join(dir, "project.assets.json")
	// Includes:
	// - OrdersApi.csproj -> DirectPkg@1.2.3 -> MidPkg@2.0.0 -> VulnLeaf@0.4.1
	// - OrdersApi.csproj -> DirectPkg@1.2.3 -> VulnShort@0.9.0 (also reachable via longer path through MidPkg)
	// - OrdersApi.csproj -> SharedLib (ProjectReference) -> ViaProjPkg@3.0.0
	// - Cycle: CycleA@1.0.0 <-> CycleB@1.0.0
	content := `{
  "version": 3,
  "targets": {
    "net8.0": {
      "DirectPkg/1.2.3": {
        "type": "package",
        "dependencies": {
          "MidPkg": "2.0.0",
          "VulnShort": "0.9.0",
          "CycleA": "1.0.0"
        }
      },
      "MidPkg/2.0.0": {
        "type": "package",
        "dependencies": {
          "VulnLeaf": "0.4.1",
          "VulnShort": "0.9.0"
        }
      },
      "VulnLeaf/0.4.1": { "type": "package" },
      "VulnShort/0.9.0": { "type": "package" },
      "CycleA/1.0.0": {
        "type": "package",
        "dependencies": { "CycleB": "1.0.0" }
      },
      "CycleB/1.0.0": {
        "type": "package",
        "dependencies": { "CycleA": "1.0.0" }
      },
      "SharedLib/1.0.0": {
        "type": "project",
        "dependencies": { "ViaProjPkg": "3.0.0" }
      },
      "ViaProjPkg/3.0.0": { "type": "package" }
    }
  },
  "projectFileDependencyGroups": {
    "net8.0": ["DirectPkg >= 1.2.3", "SharedLib >= 1.0.0"]
  },
  "project": {
    "frameworks": {
      "net8.0": { "targetAlias": "net8.0", "dependencies": { "DirectPkg": {} } }
    }
  }
}`
	if err := os.WriteFile(assetsPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := ParseProjectAssets(assetsPath, "src/OrdersApi/OrdersApi.csproj", "src/OrdersApi/obj/project.assets.json")
	if err != nil {
		t.Fatalf("ParseProjectAssets failed: %v", err)
	}

	byName := make(map[string]model.PackageOccurrence)
	for _, o := range res.Occurrences {
		byName[o.Name] = o
	}

	// Direct package has no transitive dependencyPath
	if len(byName["DirectPkg"].DependencyPath) != 0 {
		t.Errorf("direct package should not have transitive DependencyPath, got %v", byName["DirectPkg"].DependencyPath)
	}
	if len(byName["DirectPkg"].Dependencies) != 3 {
		t.Errorf("expected 3 child deps on DirectPkg, got %v", byName["DirectPkg"].Dependencies)
	}

	wantLeaf := []string{"OrdersApi.csproj", "DirectPkg@1.2.3", "MidPkg@2.0.0", "VulnLeaf@0.4.1"}
	if !reflect.DeepEqual(byName["VulnLeaf"].DependencyPath, wantLeaf) {
		t.Errorf("VulnLeaf path = %v, want %v", byName["VulnLeaf"].DependencyPath, wantLeaf)
	}

	// Shortest path wins over longer path through MidPkg
	wantShort := []string{"OrdersApi.csproj", "DirectPkg@1.2.3", "VulnShort@0.9.0"}
	if !reflect.DeepEqual(byName["VulnShort"].DependencyPath, wantShort) {
		t.Errorf("VulnShort path = %v, want %v", byName["VulnShort"].DependencyPath, wantShort)
	}

	// Traverses internal ProjectReference without emitting SharedLib as external package
	if _, exists := byName["SharedLib"]; exists {
		t.Errorf("SharedLib must not be emitted as an external package")
	}
	wantViaProj := []string{"OrdersApi.csproj", "SharedLib", "ViaProjPkg@3.0.0"}
	if !reflect.DeepEqual(byName["ViaProjPkg"].DependencyPath, wantViaProj) {
		t.Errorf("ViaProjPkg path = %v, want %v", byName["ViaProjPkg"].DependencyPath, wantViaProj)
	}

	// Cyclic nodes resolve cleanly without infinite loop
	wantCycleB := []string{"OrdersApi.csproj", "DirectPkg@1.2.3", "CycleA@1.0.0", "CycleB@1.0.0"}
	if !reflect.DeepEqual(byName["CycleB"].DependencyPath, wantCycleB) {
		t.Errorf("CycleB path = %v, want %v", byName["CycleB"].DependencyPath, wantCycleB)
	}
}

func TestNuGet_PackagesLock_TransitiveChain_And_CycleSafety(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "packages.lock.json")
	content := `{
  "version": 1,
  "dependencies": {
    "net8.0": {
      "TopPkg": {
        "type": "Direct",
        "requested": "[1.0.0, )",
        "resolved": "1.0.0",
        "dependencies": { "CyclicA": "2.0.0" }
      },
      "CyclicA": {
        "type": "Transitive",
        "resolved": "2.0.0",
        "dependencies": { "CyclicB": "2.1.0" }
      },
      "CyclicB": {
        "type": "Transitive",
        "resolved": "2.1.0",
        "dependencies": { "CyclicA": "2.0.0" }
      }
    }
  }
}`
	if err := os.WriteFile(lockPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := ParsePackagesLock(lockPath, "App/App.csproj", "App/packages.lock.json")
	if err != nil {
		t.Fatalf("ParsePackagesLock failed: %v", err)
	}
	byName := make(map[string]model.PackageOccurrence)
	for _, o := range res.Occurrences {
		byName[o.Name] = o
	}
	want := []string{"App.csproj", "TopPkg@1.0.0", "CyclicA@2.0.0", "CyclicB@2.1.0"}
	if !reflect.DeepEqual(byName["CyclicB"].DependencyPath, want) {
		t.Errorf("CyclicB path = %v, want %v", byName["CyclicB"].DependencyPath, want)
	}
}

func TestNPM_LockfileV3_TransitiveChain_Nested_Workspace_Cycle(t *testing.T) {
	dir := t.TempDir()
	pkgJSON := `{
  "name": "web-app",
  "dependencies": {
    "express": "^4.18.0"
  }
}`
	lockJSON := `{
  "name": "web-app",
  "lockfileVersion": 3,
  "packages": {
    "": {
      "name": "web-app",
      "dependencies": { "express": "^4.18.0", "@org/ws": "*" }
    },
    "packages/ws": {
      "name": "@org/ws",
      "dependencies": { "ws-direct": "^1.0.0" }
    },
    "node_modules/@org/ws": {
      "resolved": "packages/ws",
      "link": true
    },
    "node_modules/express": {
      "version": "4.18.2",
      "dependencies": { "body-parser": "^1.20.0", "cyc-a": "^1.0.0" }
    },
    "node_modules/body-parser": {
      "version": "1.20.1",
      "dependencies": { "qs": "^6.11.0" }
    },
    "node_modules/body-parser/node_modules/qs": {
      "version": "6.11.0"
    },
    "node_modules/cyc-a": {
      "version": "1.0.0",
      "dependencies": { "cyc-b": "^1.0.0" }
    },
    "node_modules/cyc-b": {
      "version": "1.0.0",
      "dependencies": { "cyc-a": "^1.0.0" }
    },
    "node_modules/ws-direct": {
      "version": "1.0.0",
      "dependencies": { "ws-leaf": "^0.2.0" }
    },
    "node_modules/ws-leaf": {
      "version": "0.2.0"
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

	res, err := ParseNPMLockfile(lockPath, pkgPath, "frontend/package.json", "frontend/package-lock.json", "package-lock.json")
	if err != nil {
		t.Fatalf("ParseNPMLockfile failed: %v", err)
	}

	byName := make(map[string]model.PackageOccurrence)
	for _, o := range res.Occurrences {
		byName[o.Name] = o
	}

	// Nested transitive package qs under body-parser
	wantQS := []string{"package.json", "express@4.18.2", "body-parser@1.20.1", "qs@6.11.0"}
	if !reflect.DeepEqual(byName["qs"].DependencyPath, wantQS) {
		t.Errorf("qs path = %v, want %v", byName["qs"].DependencyPath, wantQS)
	}

	// Workspace transitive package ws-leaf
	wantWSLeaf := []string{"packages/ws", "ws-direct@1.0.0", "ws-leaf@0.2.0"}
	if !reflect.DeepEqual(byName["ws-leaf"].DependencyPath, wantWSLeaf) {
		t.Errorf("ws-leaf path = %v, want %v", byName["ws-leaf"].DependencyPath, wantWSLeaf)
	}

	// Cyclic npm dependency resolves cleanly
	wantCycB := []string{"package.json", "express@4.18.2", "cyc-a@1.0.0", "cyc-b@1.0.0"}
	if !reflect.DeepEqual(byName["cyc-b"].DependencyPath, wantCycB) {
		t.Errorf("cyc-b path = %v, want %v", byName["cyc-b"].DependencyPath, wantCycB)
	}
}

func TestInspectNuGetProject_DetectsTestProjectMetadata(t *testing.T) {
	dir := t.TempDir()

	// 1. Explicit <IsTestProject>true</IsTestProject> even without "Test" in name
	p1 := filepath.Join(dir, "QA.Harness.csproj")
	_ = os.WriteFile(p1, []byte(`<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><IsTestProject>true</IsTestProject></PropertyGroup></Project>`), 0o600)
	info1, err := InspectNuGetProject(p1, dir)
	if err != nil || !info1.IsTestProject {
		t.Fatalf("expected IsTestProject=true for explicit property, got %+v err=%v", info1, err)
	}

	// 2. Microsoft.NET.Test.Sdk PackageReference
	p2 := filepath.Join(dir, "Specs.csproj")
	_ = os.WriteFile(p2, []byte(`<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup><ItemGroup><PackageReference Include="Microsoft.NET.Test.Sdk" Version="17.10.0" /></ItemGroup></Project>`), 0o600)
	info2, err := InspectNuGetProject(p2, dir)
	if err != nil || !info2.IsTestProject {
		t.Fatalf("expected IsTestProject=true for Microsoft.NET.Test.Sdk reference, got %+v err=%v", info2, err)
	}

	// 3. Explicit <IsTestProject>false</IsTestProject> overrides SDK ref
	p3 := filepath.Join(dir, "SharedHelper.csproj")
	_ = os.WriteFile(p3, []byte(`<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><IsTestProject>false</IsTestProject></PropertyGroup><ItemGroup><PackageReference Include="xunit" Version="2.7.0" /></ItemGroup></Project>`), 0o600)
	info3, err := InspectNuGetProject(p3, dir)
	if err != nil || info3.IsTestProject {
		t.Fatalf("expected IsTestProject=false when explicitly disabled, got %+v err=%v", info3, err)
	}
}

func TestReadNuGetNuspecLicense_NormalizesBackslashes(t *testing.T) {
	cacheRoot := t.TempDir()
	pkgDir := filepath.Join(cacheRoot, "newtonsoft.json", "13.0.3")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	nuspec := `<?xml version="1.0" encoding="utf-8"?><package><metadata><license type="expression">MIT</license></metadata></package>`
	if err := os.WriteFile(filepath.Join(pkgDir, "newtonsoft.json.nuspec"), []byte(nuspec), 0o600); err != nil {
		t.Fatal(err)
	}

	got := readNuGetNuspecLicense([]string{cacheRoot}, `newtonsoft.json\13.0.3`, "Newtonsoft.Json", "13.0.3")
	if got != "MIT" {
		t.Fatalf("readNuGetNuspecLicense with Windows backslash path = %q, want MIT", got)
	}
}

package reachability

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mpsoares/vigil/internal/model"
)

func TestAnalyze_NPMImportGraphAndUnusedDirect(t *testing.T) {
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "src"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "package.json"), []byte(`{"name":"web"}`), 0o644)
	_ = os.WriteFile(filepath.Join(root, "src", "index.ts"), []byte(`
// import deadPkg from 'commented-out';
import _ from 'lodash/fp';
const express = require('express');
`), 0o644)

	findings := []model.Finding{
		{
			Package:           model.FindingPackage{Ecosystem: model.EcosystemNPM, Name: "lodash", ResolvedVersion: "4.17.20"},
			DependencyContext: model.FindingDependencyContext{Relationship: model.DepDirect},
			Locations:         []model.FindingLocation{{ProjectPath: "package.json", Context: "."}},
		},
		{
			Package:           model.FindingPackage{Ecosystem: model.EcosystemNPM, Name: "commented-out", ResolvedVersion: "1.0.0"},
			DependencyContext: model.FindingDependencyContext{Relationship: model.DepDirect},
			Locations:         []model.FindingLocation{{ProjectPath: "package.json", Context: "."}},
		},
		{
			Package:           model.FindingPackage{Ecosystem: model.EcosystemNPM, Name: "qs", ResolvedVersion: "6.5.0"},
			DependencyContext: model.FindingDependencyContext{Relationship: model.DepTransitive},
			Locations:         []model.FindingLocation{{ProjectPath: "package.json", Context: "."}},
		},
	}

	got := Analyze(root, findings)
	if got[0].Reachability == nil || got[0].Reachability.Status != StatusImported || len(got[0].Reachability.Evidence) == 0 {
		t.Fatalf("expected lodash to be imported, got %+v", got[0].Reachability)
	}
	if got[1].Reachability == nil || got[1].Reachability.Status != StatusUnusedDirect {
		t.Fatalf("expected commented-out direct dep to be unused-direct, got %+v", got[1].Reachability)
	}
	if got[2].Reachability == nil || got[2].Reachability.Status != StatusTransitiveOnly {
		t.Fatalf("expected qs to be transitive-only, got %+v", got[2].Reachability)
	}
}

func TestAnalyze_NuGetCSharpUsings(t *testing.T) {
	root := t.TempDir()
	appDir := filepath.Join(root, "Services", "Api")
	_ = os.MkdirAll(appDir, 0o755)
	_ = os.WriteFile(filepath.Join(appDir, "Api.csproj"), []byte(`<Project Sdk="Microsoft.NET.Sdk"/>`), 0o644)
	_ = os.WriteFile(filepath.Join(appDir, "Program.cs"), []byte(`
using Newtonsoft.Json.Linq;
/* using Dead.Package; */
namespace Api { class Program {} }
`), 0o644)

	findings := []model.Finding{
		{
			Package:           model.FindingPackage{Ecosystem: model.EcosystemNuGet, Name: "Newtonsoft.Json", ResolvedVersion: "12.0.3"},
			DependencyContext: model.FindingDependencyContext{Relationship: model.DepDirect},
			Locations:         []model.FindingLocation{{ProjectPath: "Services/Api/Api.csproj", Context: "net8.0"}},
		},
		{
			Package:           model.FindingPackage{Ecosystem: model.EcosystemNuGet, Name: "Dead.Package", ResolvedVersion: "1.0.0"},
			DependencyContext: model.FindingDependencyContext{Relationship: model.DepDirect},
			Locations:         []model.FindingLocation{{ProjectPath: "Services/Api/Api.csproj", Context: "net8.0"}},
		},
	}

	got := Analyze(root, findings)
	if got[0].Reachability == nil || got[0].Reachability.Status != StatusImported {
		t.Fatalf("expected Newtonsoft.Json to be imported, got %+v", got[0].Reachability)
	}
	if got[1].Reachability == nil || got[1].Reachability.Status != StatusUnusedDirect {
		t.Fatalf("expected Dead.Package to be unused-direct, got %+v", got[1].Reachability)
	}
}

package render

import (
	"encoding/json"
	"testing"

	"github.com/mpsoares/vigil/internal/model"
)

func TestBuildPURL(t *testing.T) {
	cases := []struct {
		eco  model.Ecosystem
		name string
		ver  string
		want string
	}{
		{model.EcosystemNuGet, "Newtonsoft.Json", "13.0.3", "pkg:nuget/Newtonsoft.Json@13.0.3"},
		{model.EcosystemNPM, "lodash", "4.17.21", "pkg:npm/lodash@4.17.21"},
		{model.EcosystemNPM, "@angular/core", "17.2.0", "pkg:npm/%40angular/core@17.2.0"},
	}
	for _, tc := range cases {
		if got := BuildPURL(tc.eco, tc.name, tc.ver); got != tc.want {
			t.Errorf("BuildPURL(%s, %q, %q) = %q, want %q", tc.eco, tc.name, tc.ver, got, tc.want)
		}
	}
}

func TestFormatCycloneDX_ComponentsAndGraph(t *testing.T) {
	report := model.AssessmentReport{
		Metadata: model.ReportMetadata{
			ToolVersion:   "1.4.0",
			ScanTimestamp: "2026-09-01T12:00:00Z",
			TargetPath:    "/workspace/demo-repo",
		},
	}
	occs := []model.PackageOccurrence{
		{
			Ecosystem:         model.EcosystemNuGet,
			Name:              "DirectPkg",
			ResolvedVersion:   "1.2.3",
			DependencyContext: model.DepDirect,
			Dependencies:      []string{"TransPkg@0.4.1"},
		},
		{
			Ecosystem:         model.EcosystemNuGet,
			Name:              "TransPkg",
			ResolvedVersion:   "0.4.1",
			DependencyContext: model.DepTransitive,
		},
		{
			Ecosystem:         model.EcosystemNPM,
			Name:              "@scope/opt-pkg",
			ResolvedVersion:   "2.0.0",
			DependencyContext: model.DepDirect,
			IsOptional:        model.BoolPtr(true),
			IsDev:             model.BoolPtr(true),
		},
	}

	raw, err := FormatCycloneDX(report, occs)
	if err != nil {
		t.Fatalf("FormatCycloneDX failed: %v", err)
	}

	var parsed struct {
		BOMFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Version     int    `json:"version"`
		Components  []struct {
			Type    string `json:"type"`
			BOMRef  string `json:"bom-ref"`
			Name    string `json:"name"`
			Version string `json:"version"`
			PURL    string `json:"purl"`
			Scope   string `json:"scope"`
		} `json:"components"`
		Dependencies []struct {
			Ref       string   `json:"ref"`
			DependsOn []string `json:"dependsOn"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("invalid CycloneDX JSON: %v", err)
	}
	if parsed.BOMFormat != "CycloneDX" || parsed.SpecVersion != "1.5" || parsed.Version != 1 {
		t.Fatalf("unexpected CycloneDX header: %+v", parsed)
	}
	if len(parsed.Components) != 3 {
		t.Fatalf("expected 3 components, got %d", len(parsed.Components))
	}

	// Verify scoped npm PURL & optional scope
	foundOpt := false
	for _, c := range parsed.Components {
		if c.PURL == "pkg:npm/%40scope/opt-pkg@2.0.0" {
			foundOpt = true
			if c.Scope != "optional" {
				t.Errorf("expected scope=optional for optional npm pkg, got %q", c.Scope)
			}
		}
	}
	if !foundOpt {
		t.Errorf("missing scoped npm component in CycloneDX BOM: %+v", parsed.Components)
	}

	// Verify dependency graph links DirectPkg -> TransPkg and root -> DirectPkg + @scope/opt-pkg
	depMap := make(map[string][]string)
	for _, d := range parsed.Dependencies {
		depMap[d.Ref] = d.DependsOn
	}
	if len(depMap["root"]) != 2 {
		t.Errorf("expected root to depend on 2 direct packages, got %v", depMap["root"])
	}
	if got := depMap["pkg:nuget/DirectPkg@1.2.3"]; len(got) != 1 || got[0] != "pkg:nuget/TransPkg@0.4.1" {
		t.Errorf("expected DirectPkg -> TransPkg dependency edge, got %v", got)
	}
}

package engine

import (
	"testing"

	"github.com/mpsoares/vigil/internal/model"
)

func TestFilterFindings_ExcludeTestProjects_StripsMixedLocations(t *testing.T) {
	sharedFinding := model.Finding{
		Package: model.FindingPackage{
			Ecosystem:       model.EcosystemNuGet,
			Name:            "Newtonsoft.Json",
			ResolvedVersion: "12.0.1",
		},
		Locations: []model.FindingLocation{
			{
				ProjectPath:       "src/OrdersApi/OrdersApi.csproj",
				Context:           "net8.0",
				DependencyContext: model.DepTransitive,
				DependencyPath:    []string{"OrdersApi.csproj", "DirectA@1.0.0", "Newtonsoft.Json@12.0.1"},
				IsTestProject:     false,
			},
			{
				ProjectPath:       "tests/OrdersApi.Tests/OrdersApi.Tests.csproj",
				Context:           "net8.0",
				DependencyContext: model.DepDirect,
				IsTestProject:     true,
			},
		},
		DependencyContext: model.FindingDependencyContext{Relationship: model.DepDirect},
		Advisory:          model.FindingAdvisory{ID: "GHSA-shared-1"},
		Severity:          model.SeverityInfo{Normalized: model.SeverityHigh},
		TestOnly:          false,
	}

	testOnlyFinding := model.Finding{
		Package: model.FindingPackage{
			Ecosystem:       model.EcosystemNuGet,
			Name:            "TestOnlyPkg",
			ResolvedVersion: "1.0.0",
		},
		Locations: []model.FindingLocation{
			{
				ProjectPath:       "src/QA.Harness/QA.Harness.csproj",
				Context:           "net8.0",
				DependencyContext: model.DepDirect,
				IsTestProject:     true, // e.g., flagged via <IsTestProject>true</IsTestProject> or Microsoft.NET.Test.Sdk
			},
		},
		DependencyContext: model.FindingDependencyContext{Relationship: model.DepDirect},
		Advisory:          model.FindingAdvisory{ID: "GHSA-testonly-1"},
		Severity:          model.SeverityInfo{Normalized: model.SeverityHigh},
		TestOnly:          true,
	}

	filtered := FilterFindings([]model.Finding{sharedFinding, testOnlyFinding}, FilterOptions{
		ExcludeTestProjects: true,
	})

	if len(filtered) != 1 {
		t.Fatalf("expected 1 finding after ExcludeTestProjects, got %d", len(filtered))
	}
	f := filtered[0]
	if len(f.Locations) != 1 || f.Locations[0].ProjectPath != "src/OrdersApi/OrdersApi.csproj" {
		t.Fatalf("expected test project location stripped from shared finding, got %+v", f.Locations)
	}
	if f.DependencyContext.Relationship != model.DepTransitive {
		t.Errorf("expected recomputed relationship=transitive after stripping direct test location, got %s", f.DependencyContext.Relationship)
	}
	if len(f.DependencyPath) != 3 {
		t.Errorf("expected preserved transitive DependencyPath from prod location, got %v", f.DependencyPath)
	}

	// Ensure original slice was not mutated (so toggling 't' off in TUI restores test locations)
	if len(sharedFinding.Locations) != 2 {
		t.Errorf("FilterFindings must not mutate original finding locations")
	}
}

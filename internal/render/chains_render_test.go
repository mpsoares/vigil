package render

import (
	"strings"
	"testing"

	"github.com/mpsoares/vigil/internal/model"
)

func TestRenderers_IncludeIntroducedByChain(t *testing.T) {
	chain := []string{"OrdersApi.csproj", "DirectPkg@1.2.3", "VulnTransitive@0.4.1"}
	score := 8.1
	report := model.AssessmentReport{
		AssessmentStatus: model.AssessmentComplete,
		PolicyStatus:     model.PolicyFail,
		Metadata: model.ReportMetadata{
			ToolVersion:    "1.4.0",
			ScanTimestamp:  "2026-01-01T00:00:00Z",
			TargetPath:     "repo",
			AdvisorySource: "OSV",
		},
		Coverage: model.CoverageSummary{
			Discovered: 1,
			Assessed:   1,
		},
		Metrics: model.Metrics{
			UniqueAdvisories:        1,
			AffectedPackageVersions: 1,
			AffectedOccurrences:     1,
			TotalFindings:           1,
			DisplayedFindings:       1,
			TransitiveFindings:      1,
		},
		Findings: []model.Finding{
			{
				Package: model.FindingPackage{
					Ecosystem:       model.EcosystemNuGet,
					Name:            "VulnTransitive",
					ResolvedVersion: "0.4.1",
				},
				Locations: []model.FindingLocation{
					{
						ProjectPath:       "src/OrdersApi/OrdersApi.csproj",
						Context:           "net8.0",
						InventoryPath:     "src/OrdersApi/obj/project.assets.json",
						DependencyContext: model.DepTransitive,
						DependencyPath:    chain,
					},
				},
				DependencyContext: model.FindingDependencyContext{
					Relationship: model.DepTransitive,
				},
				DependencyPath: chain,
				Advisory: model.FindingAdvisory{
					ID:      "GHSA-test-chain",
					Summary: "Test transitive vulnerability",
				},
				Severity: model.SeverityInfo{
					Normalized: model.SeverityHigh,
					RawScore:   &score,
				},
				RecommendedFix: "0.4.2",
				IsFixable:      true,
			},
		},
	}

	wantChain := "OrdersApi.csproj -> DirectPkg@1.2.3 -> VulnTransitive@0.4.1"

	// Table (compact + detailed)
	tblCompact := string(FormatTableWithOptions(report, DefaultRenderOptions(false)))
	if !strings.Contains(tblCompact, "Introduced By: "+wantChain) {
		t.Errorf("table compact missing Introduced By chain:\n%s", tblCompact)
	}
	detOpts := DefaultRenderOptions(false)
	detOpts.View = "detailed"
	tblDetailed := string(FormatTableWithOptions(report, detOpts))
	if !strings.Contains(tblDetailed, "Introduced By: "+wantChain) {
		t.Errorf("table detailed missing Introduced By chain:\n%s", tblDetailed)
	}

	// Markdown
	md := string(FormatMarkdown(report, DefaultRenderOptions(false)))
	if !strings.Contains(md, wantChain) {
		t.Errorf("markdown missing chain:\n%s", md)
	}

	// Action-MD
	actionMD := string(FormatActionMarkdown(report))
	if !strings.Contains(actionMD, "**Introduced By:** `"+wantChain+"`") {
		t.Errorf("action-md missing Introduced By chain:\n%s", actionMD)
	}

	// HTML
	htmlOut := string(FormatHTML(report))
	if !strings.Contains(htmlOut, "Introduced By:") || !strings.Contains(htmlOut, "OrdersApi.csproj -&gt; DirectPkg@1.2.3 -&gt; VulnTransitive@0.4.1") {
		t.Errorf("html missing escaped Introduced By chain:\n%s", htmlOut)
	}

	// JSON
	jsonBytes, err := FormatJSON(report)
	if err != nil {
		t.Fatalf("FormatJSON failed: %v", err)
	}
	if !strings.Contains(string(jsonBytes), `"dependencyPath"`) {
		t.Errorf("json missing dependencyPath field:\n%s", string(jsonBytes))
	}
}

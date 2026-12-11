package render

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/mpsoares/vigil/internal/model"
)

func TestRender_PackageGrouping_CollapsedCoverage_Markdown_SARIF_CSV(t *testing.T) {
	rep := sampleReport()
	rep.Findings[0].RecommendedFix = "4.17.21"
	rep.Findings[0].IsFixable = true

	// Add a second finding for the same package with higher recommended fix 4.17.22
	f2 := rep.Findings[0]
	f2.Advisory.ID = "GHSA-SECOND-2222"
	f2.Advisory.Aliases = []string{"CVE-2026-9999"}
	f2.Advisory.Summary = "Second lodash issue"
	f2.RecommendedFix = "4.17.22"
	rep.Findings = append(rep.Findings, f2)

	// Simulate 25 unassessed projects to verify collapsed coverage summary
	rep.Coverage.Discovered = 26
	rep.Coverage.Assessed = 1
	rep.Coverage.Unassessed = 25
	rep.Coverage.CoveragePercent = 3.8
	for i := 0; i < 25; i++ {
		rep.Coverage.Items = append(rep.Coverage.Items, model.CoverageItem{
			ProjectPath:  fmt.Sprintf("Services/Svc%02d/Svc%02d.csproj", i, i),
			Ecosystem:    "NuGet",
			Status:       model.CoverageUnassessed,
			Reason:       "missing project.assets.json and packages.lock.json",
			Instructions: "Run dotnet restore",
		})
	}
	rep.Metrics.UniqueAdvisories = 2
	rep.Metrics.AffectedPackageVersions = 1
	rep.Metrics.TotalFindings = 2
	rep.Metrics.DisplayedFindings = 2
	rep.Metrics.BySeverity.Critical = 2
	rep.Metrics.FixableFindings = 2
	rep.Metrics.ProdFindings = 2
	rep.Metrics.DirectFindings = 2

	// 1. Package grouping computes single highest target fix >= 4.17.22
	tbl := string(FormatTableWithOptions(rep, RenderOptions{
		UseColor:     false,
		GroupBy:      "package",
		View:         "compact",
		ShowCoverage: "summary",
		MaxWidth:     140,
	}))
	if !strings.Contains(tbl, ">= 4.17.22") {
		t.Errorf("expected package group target fix '>= 4.17.22', got:\n%s", tbl)
	}
	if !strings.Contains(tbl, "25 project(s): missing project.assets.json") {
		t.Errorf("expected collapsed coverage summary for 25 unassessed projects, got:\n%s", tbl)
	}
	if !strings.Contains(tbl, "WARNING: 25 of 26 eligible projects were NOT assessed") {
		t.Errorf("expected coverage warning banner, got:\n%s", tbl)
	}

	// 2. Markdown output
	md := string(FormatMarkdown(rep, RenderOptions{GroupBy: "package"}))
	if !strings.Contains(md, "# vigil Vulnerability Report") || !strings.Contains(md, "`>= 4.17.22`") || !strings.Contains(md, "<details>") {
		t.Errorf("unexpected markdown output:\n%s", md)
	}

	// 3. SARIF 2.1.0 output
	sarifBytes, err := FormatSARIF(rep)
	if err != nil {
		t.Fatalf("FormatSARIF failed: %v", err)
	}
	var sarif map[string]any
	if err := json.Unmarshal(sarifBytes, &sarif); err != nil {
		t.Fatalf("SARIF is not valid JSON: %v", err)
	}
	if sarif["version"] != "2.1.0" {
		t.Errorf("expected SARIF version 2.1.0, got %v", sarif["version"])
	}
	runs := sarif["runs"].([]any)
	run0 := runs[0].(map[string]any)
	results := run0["results"].([]any)
	if len(results) != 2 {
		t.Errorf("expected 2 SARIF results, got %d", len(results))
	}

	// 4. CSV output
	csvBytes, err := FormatCSV(rep)
	if err != nil {
		t.Fatalf("FormatCSV failed: %v", err)
	}
	rows, err := csv.NewReader(strings.NewReader(string(csvBytes))).ReadAll()
	if err != nil {
		t.Fatalf("CSV parse failed: %v", err)
	}
	if len(rows) != 3 { // header + 2 findings
		t.Errorf("expected 3 CSV rows, got %d", len(rows))
	}
}

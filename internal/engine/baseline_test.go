package engine

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mpsoares/vigil/internal/model"
)

func TestApplyBaseline_NewExistingResolved_And_NewlyKEV(t *testing.T) {
	baseline := model.AssessmentReport{
		Findings: []model.Finding{
			{
				Package:   model.FindingPackage{Ecosystem: model.EcosystemNPM, Name: "old-existing", ResolvedVersion: "1.0.0"},
				Locations: []model.FindingLocation{{ProjectPath: "web/package.json"}},
				Advisory:  model.FindingAdvisory{ID: "GHSA-EXIST-1"},
				Severity:  model.SeverityInfo{Normalized: model.SeverityHigh},
			},
			{
				Package:   model.FindingPackage{Ecosystem: model.EcosystemNPM, Name: "fixed-pkg", ResolvedVersion: "2.0.0"},
				Locations: []model.FindingLocation{{ProjectPath: "web/package.json"}},
				Advisory:  model.FindingAdvisory{ID: "GHSA-RESOLVED-1"},
				Severity:  model.SeverityInfo{Normalized: model.SeverityCritical},
			},
			{
				Package:   model.FindingPackage{Ecosystem: model.EcosystemNuGet, Name: "KevEscalated", ResolvedVersion: "3.0.0"},
				Locations: []model.FindingLocation{{ProjectPath: "api/Api.csproj"}},
				Advisory:  model.FindingAdvisory{ID: "GHSA-KEV-ESC"},
				Severity:  model.SeverityInfo{Normalized: model.SeverityMedium},
			},
		},
	}

	current := []model.Finding{
		{
			Package:   model.FindingPackage{Ecosystem: model.EcosystemNPM, Name: "old-existing", ResolvedVersion: "1.0.0"},
			Locations: []model.FindingLocation{{ProjectPath: "web/package.json"}},
			Advisory:  model.FindingAdvisory{ID: "GHSA-EXIST-1"},
			Severity:  model.SeverityInfo{Normalized: model.SeverityHigh},
		},
		{
			Package:   model.FindingPackage{Ecosystem: model.EcosystemNPM, Name: "brand-new", ResolvedVersion: "0.5.0"},
			Locations: []model.FindingLocation{{ProjectPath: "web/package.json"}},
			Advisory:  model.FindingAdvisory{ID: "GHSA-NEW-1"},
			Severity:  model.SeverityInfo{Normalized: model.SeverityHigh},
		},
		{
			Package:     model.FindingPackage{Ecosystem: model.EcosystemNuGet, Name: "KevEscalated", ResolvedVersion: "3.0.0"},
			Locations:   []model.FindingLocation{{ProjectPath: "api/Api.csproj"}},
			Advisory:    model.FindingAdvisory{ID: "GHSA-KEV-ESC"},
			Severity:    model.SeverityInfo{Normalized: model.SeverityMedium},
			ThreatIntel: &model.ThreatIntel{KnownExploited: true},
		},
	}

	classified, sum := ApplyBaseline(current, baseline, "prev.json")
	if sum.NewCount != 1 || sum.ExistingCount != 2 || sum.ResolvedCount != 1 || sum.NewlyKEVCount != 1 {
		t.Fatalf("unexpected baseline summary: %+v", sum)
	}
	if sum.ResolvedFindings[0].AdvisoryID != "GHSA-RESOLVED-1" {
		t.Errorf("expected GHSA-RESOLVED-1 in resolvedFindings, got %+v", sum.ResolvedFindings)
	}

	byID := make(map[string]model.Finding)
	for _, f := range classified {
		byID[f.Advisory.ID] = f
	}
	if byID["GHSA-EXIST-1"].BaselineStatus != "existing" || byID["GHSA-EXIST-1"].NewlyKEV {
		t.Errorf("unexpected GHSA-EXIST-1: %+v", byID["GHSA-EXIST-1"])
	}
	if byID["GHSA-NEW-1"].BaselineStatus != "new" {
		t.Errorf("expected GHSA-NEW-1 to be new, got %q", byID["GHSA-NEW-1"].BaselineStatus)
	}
	if byID["GHSA-KEV-ESC"].BaselineStatus != "existing" || !byID["GHSA-KEV-ESC"].NewlyKEV {
		t.Errorf("expected GHSA-KEV-ESC to be existing+NewlyKEV, got %+v", byID["GHSA-KEV-ESC"])
	}

	// Policy check with FailOnNewOnly:
	// 1) Only old-existing (no newly KEV) -> PASS
	p1 := EvaluatePolicyWithOptions(model.AssessmentComplete, []model.Finding{byID["GHSA-EXIST-1"]}, model.CoverageSummary{}, PolicyOptions{
		FailOn:        "high",
		FailOnNewOnly: true,
	})
	if p1 != model.PolicyPass {
		t.Errorf("expected PolicyPass when only non-KEV existing finding exists, got %s", p1)
	}

	// 2) Existing finding newly added to CISA KEV -> FAIL!
	p2 := EvaluatePolicyWithOptions(model.AssessmentComplete, []model.Finding{byID["GHSA-KEV-ESC"]}, model.CoverageSummary{}, PolicyOptions{
		FailOn:        "high",
		FailOnNewOnly: true,
	})
	if p2 != model.PolicyFail {
		t.Errorf("expected PolicyFail when existing finding is newly added to CISA KEV, got %s", p2)
	}

	// 3) New HIGH finding -> FAIL!
	p3 := EvaluatePolicyWithOptions(model.AssessmentComplete, []model.Finding{byID["GHSA-NEW-1"]}, model.CoverageSummary{}, PolicyOptions{
		FailOn:        "high",
		FailOnNewOnly: true,
	})
	if p3 != model.PolicyFail {
		t.Errorf("expected PolicyFail on new HIGH finding, got %s", p3)
	}
}

func TestLoadBaseline_InvalidFiles(t *testing.T) {
	dir := t.TempDir()
	// Missing file
	if _, err := LoadBaseline(filepath.Join(dir, "nope.json")); err == nil {
		t.Errorf("expected error for missing baseline file")
	}
	// Corrupt JSON
	corrupt := filepath.Join(dir, "corrupt.json")
	_ = os.WriteFile(corrupt, []byte("{bad json"), 0o600)
	if _, err := LoadBaseline(corrupt); err == nil {
		t.Errorf("expected error for corrupt baseline JSON")
	}
	// Arbitrary JSON object missing report structure
	notReport := filepath.Join(dir, "empty.json")
	_ = os.WriteFile(notReport, []byte(`{"hello":"world"}`), 0o600)
	if _, err := LoadBaseline(notReport); err == nil {
		t.Errorf("expected error for non-report JSON")
	}
}

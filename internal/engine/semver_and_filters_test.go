package engine

import (
	"testing"

	"github.com/mpsoares/vigil/internal/advisory"
	"github.com/mpsoares/vigil/internal/model"
)

func TestCompareVersions_And_ChooseRecommendedFix(t *testing.T) {
	if CompareVersions("3.1.3", "10.2.3") >= 0 {
		t.Errorf("expected SemVer 3.1.3 < 10.2.3")
	}
	if CompareVersions("1.0.0-alpha.1", "1.0.0") >= 0 {
		t.Errorf("expected prerelease 1.0.0-alpha.1 < 1.0.0")
	}
	if CompareVersions("4.3.5", "4.3.8") >= 0 {
		t.Errorf("expected 4.3.5 < 4.3.8")
	}

	// cross-spawn@7.0.3 with older-branch fix 6.0.7 must recommend 7.1.0, never downgrade to 6.0.7
	if got := ChooseRecommendedFix("7.0.3", []string{"6.0.7", "7.1.0"}); got != "7.1.0" {
		t.Errorf("ChooseRecommendedFix(7.0.3) = %q, want 7.1.0", got)
	}
	// immutable@4.3.5 prefers same-major 4.3.8 over 5.1.5 and skips 3.8.3
	if got := ChooseRecommendedFix("4.3.5", []string{"3.8.3", "4.3.8", "5.1.5"}); got != "4.3.8" {
		t.Errorf("ChooseRecommendedFix(4.3.5) = %q, want 4.3.8", got)
	}
	// If installed is already >= all fixed versions, returns empty
	if got := ChooseRecommendedFix("8.0.0", []string{"6.0.7", "7.1.0"}); got != "" {
		t.Errorf("expected empty fix when installed > all fixes, got %q", got)
	}
}

func TestBuildFindings_CVSSTieBreakSorting_And_DowngradeFiltering(t *testing.T) {
	c1 := model.PackageCoordinate{Ecosystem: model.EcosystemNPM, Name: "alpha", ResolvedVersion: "7.0.3"}
	c2 := model.PackageCoordinate{Ecosystem: model.EcosystemNPM, Name: "zeta", ResolvedVersion: "4.3.5"}

	occs := []model.PackageOccurrence{
		{Ecosystem: model.EcosystemNPM, Name: "alpha", ResolvedVersion: "7.0.3", ProjectPath: "package.json", Context: ".", InventoryPath: "package-lock.json", DependencyContext: model.DepDirect, IsDev: model.BoolPtr(false)},
		{Ecosystem: model.EcosystemNPM, Name: "zeta", ResolvedVersion: "4.3.5", ProjectPath: "package.json", Context: ".", InventoryPath: "package-lock.json", DependencyContext: model.DepTransitive, IsDev: model.BoolPtr(true)},
	}
	q := advisory.QueryResult{
		Matches: map[model.PackageCoordinate][]string{
			c1: {"GHSA-LOWCRIT"},
			c2: {"GHSA-HIGHCRIT"},
		},
		Advisories: map[string]advisory.Record{
			"GHSA-LOWCRIT": {
				ID:       "GHSA-LOWCRIT",
				Severity: []advisory.RawSeverity{{Type: "CVSS_V3", Score: "9.0"}},
				Affected: []advisory.RawAffected{{
					Ecosystem:   "npm",
					PackageName: "alpha",
					Ranges: []advisory.RawRange{{
						Type:   "SEMVER",
						Events: []advisory.RawRangeEvent{{Fixed: "6.0.7"}, {Fixed: "10.0.0"}, {Fixed: "7.1.0"}},
					}},
				}},
			},
			"GHSA-HIGHCRIT": {
				ID:       "GHSA-HIGHCRIT",
				Severity: []advisory.RawSeverity{{Type: "CVSS_V3", Score: "9.8"}},
				Affected: []advisory.RawAffected{{
					Ecosystem:   "npm",
					PackageName: "zeta",
					Ranges:      []advisory.RawRange{{Type: "SEMVER", Events: []advisory.RawRangeEvent{{LastAffected: "4.3.5"}}}},
				}},
			},
		},
	}

	findings, metrics := BuildFindings(occs, q)
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}
	// CVSS 9.8 (zeta) must sort BEFORE CVSS 9.0 (alpha)
	if findings[0].Package.Name != "zeta" || findings[1].Package.Name != "alpha" {
		t.Errorf("expected CVSS 9.8 zeta before CVSS 9.0 alpha, got %s then %s", findings[0].Package.Name, findings[1].Package.Name)
	}
	// alpha (7.0.3) must omit downgrade 6.0.7 and SemVer-sort 7.1.0 before 10.0.0
	alpha := findings[1]
	if !alpha.IsFixable || alpha.RecommendedFix != "7.1.0" {
		t.Errorf("expected recommended fix 7.1.0 for alpha, got fixable=%v rec=%q", alpha.IsFixable, alpha.RecommendedFix)
	}
	if len(alpha.Remediation) != 2 || alpha.Remediation[0].Version != "7.1.0" || alpha.Remediation[1].Version != "10.0.0" {
		t.Errorf("expected SemVer-sorted upgrade candidates [7.1.0, 10.0.0], got %+v", alpha.Remediation)
	}
	// zeta has only last_affected -> unfixable
	if findings[0].IsFixable {
		t.Errorf("expected zeta to be unfixable")
	}
	if metrics.BySeverity.Critical != 2 || metrics.FixableFindings != 1 || metrics.UnfixableFindings != 1 || metrics.ProdFindings != 1 || metrics.DevOnlyFindings != 1 {
		t.Errorf("unexpected rich metrics: %+v", metrics)
	}
}

func TestFilterFindings_ExcludeAdvisories_And_PolicyOptions(t *testing.T) {
	findings := []model.Finding{
		{
			Advisory:          model.FindingAdvisory{ID: "GHSA-1", Aliases: []string{"CVE-2026-0001"}},
			Severity:          model.SeverityInfo{Normalized: model.SeverityCritical},
			DependencyContext: model.FindingDependencyContext{Relationship: model.DepDirect, IsDev: model.BoolPtr(false), IsOptional: model.BoolPtr(false)},
			IsFixable:         true,
		},
		{
			Advisory:          model.FindingAdvisory{ID: "GHSA-2", Aliases: []string{"CVE-2026-0002"}},
			Severity:          model.SeverityInfo{Normalized: model.SeverityHigh},
			DependencyContext: model.FindingDependencyContext{Relationship: model.DepTransitive, IsDev: model.BoolPtr(true), IsOptional: model.BoolPtr(false)},
			IsFixable:         false,
		},
		{
			Advisory:          model.FindingAdvisory{ID: "GHSA-3"},
			Severity:          model.SeverityInfo{Normalized: model.SeverityMedium},
			DependencyContext: model.FindingDependencyContext{Relationship: model.DepTransitive, IsDev: model.BoolPtr(false), IsOptional: model.BoolPtr(true)},
			IsFixable:         true,
		},
	}

	// Exclude by alias CVE-2026-0001
	kept, excluded := ExcludeAdvisories(findings, []string{"cve-2026-0001"})
	if len(kept) != 2 || len(excluded) != 1 || excluded[0] != "GHSA-1" {
		t.Errorf("ExcludeAdvisories failed: kept=%d excluded=%v", len(kept), excluded)
	}

	// Filter: min-severity high + fixable-only + prod-only -> only GHSA-1
	filtered := FilterFindings(findings, FilterOptions{
		MinSeverity: model.SeverityHigh,
		FixableOnly: true,
		ProdOnly:    true,
	})
	if len(filtered) != 1 || filtered[0].Advisory.ID != "GHSA-1" {
		t.Errorf("expected only GHSA-1 after filters, got %+v", filtered)
	}

	// Filter: unfixable-only -> only GHSA-2
	unfix := FilterFindings(findings, FilterOptions{UnfixableOnly: true})
	if len(unfix) != 1 || unfix[0].Advisory.ID != "GHSA-2" {
		t.Errorf("expected only GHSA-2 for unfixable-only, got %+v", unfix)
	}

	// Policy: FailOnFixableOnly + IgnoreDevInPolicy on kept (GHSA-2 high dev unfixable + GHSA-3 medium prod fixable) under --fail-on high -> PASS
	if got := EvaluatePolicyWithOptions(model.AssessmentComplete, kept, model.CoverageSummary{Discovered: 10, Assessed: 1, Unassessed: 9, CoveragePercent: 10}, PolicyOptions{
		FailOn:            "high",
		FailOnFixableOnly: true,
		IgnoreDevInPolicy: true,
	}); got != model.PolicyPass {
		t.Errorf("expected pass when only high finding is dev+unfixable, got %s", got)
	}

	// Policy: MinCoverage 80 with 10% coverage -> FAIL
	if got := EvaluatePolicyWithOptions(model.AssessmentComplete, nil, model.CoverageSummary{Discovered: 10, Assessed: 1, Unassessed: 9, CoveragePercent: 10}, PolicyOptions{
		FailOn:      "high",
		MinCoverage: 80,
	}); got != model.PolicyFail {
		t.Errorf("expected fail under --min-coverage 80 with 10%% coverage, got %s", got)
	}

	// Policy: FailOnUnassessed with 1 unassessed -> FAIL
	if got := EvaluatePolicyWithOptions(model.AssessmentComplete, nil, model.CoverageSummary{Discovered: 2, Assessed: 1, Unassessed: 1, CoveragePercent: 50}, PolicyOptions{
		FailOn:           "none",
		FailOnUnassessed: true,
	}); got != model.PolicyFail {
		t.Errorf("expected fail under --fail-on-unassessed, got %s", got)
	}
}

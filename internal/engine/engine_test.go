package engine

import (
	"testing"

	"github.com/mpsoares/vigil/internal/advisory"
	"github.com/mpsoares/vigil/internal/model"
)

func TestSeverityNormalization_CVSS30_31_40_Qualitative_Unknown(t *testing.T) {
	// CVSS v3.1 Critical (9.8)
	s31 := ParseSeverityCandidate("CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "GHSA-1")
	if s31.Normalized != model.SeverityCritical || s31.RawScore == nil || *s31.RawScore != 9.8 {
		t.Errorf("expected critical 9.8, got %+v", s31)
	}

	// CVSS v3.0 High (7.5)
	s30 := ParseSeverityCandidate("CVSS_V3", "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "GHSA-2")
	if s30.Normalized != model.SeverityHigh || s30.RawScore == nil || *s30.RawScore != 7.5 {
		t.Errorf("expected high 7.5, got %+v", s30)
	}

	// CVSS v4.0 Critical
	s40 := ParseSeverityCandidate("CVSS_V4", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "GHSA-3")
	if s40.Normalized != model.SeverityCritical || s40.RawScore == nil || *s40.RawScore < 9.0 {
		t.Errorf("expected critical CVSS 4.0 >= 9.0, got %+v", s40)
	}

	// Qualitative MODERATE -> medium
	sMod := ParseSeverityCandidate("database_specific", "MODERATE", "GHSA-4")
	if sMod.Normalized != model.SeverityMedium {
		t.Errorf("expected medium for MODERATE, got %+v", sMod)
	}

	// Score 0.0 -> unknown
	sZero := ParseSeverityCandidate("CVSS_V3", "0.0", "GHSA-5")
	if sZero.Normalized != model.SeverityUnknown {
		t.Errorf("expected unknown for 0.0, got %+v", sZero)
	}

	// Unparseable vector -> unknown
	sBad := ParseSeverityCandidate("CVSS_V3", "CVSS:3.1/INVALID", "GHSA-6")
	if sBad.Normalized != model.SeverityUnknown {
		t.Errorf("expected unknown for invalid vector, got %+v", sBad)
	}
}

func TestBuildFindings_EquivalenceMerging_Metrics_Sorting_And_Remediation(t *testing.T) {
	cLodash := model.PackageCoordinate{Ecosystem: model.EcosystemNPM, Name: "lodash", ResolvedVersion: "4.17.20"}
	cNuGet := model.PackageCoordinate{Ecosystem: model.EcosystemNuGet, Name: "Newtonsoft.Json", ResolvedVersion: "12.0.1"}

	occs := []model.PackageOccurrence{
		{
			Ecosystem:         model.EcosystemNPM,
			Name:              "lodash",
			ResolvedVersion:   "4.17.20",
			LocalAlias:        "my-lodash",
			ProjectPath:       "web/package.json",
			Context:           ".",
			InventoryPath:     "web/package-lock.json",
			DependencyContext: model.DepDirect,
			IsDev:             model.BoolPtr(false),
			IsOptional:        model.BoolPtr(false),
		},
		{
			Ecosystem:         model.EcosystemNuGet,
			Name:              "Newtonsoft.Json",
			ResolvedVersion:   "12.0.1",
			ProjectPath:       "api/Api.csproj",
			Context:           "net8.0",
			InventoryPath:     "api/obj/project.assets.json",
			DependencyContext: model.DepDirect,
		},
		{
			Ecosystem:         model.EcosystemNuGet,
			Name:              "Newtonsoft.Json",
			ResolvedVersion:   "12.0.1",
			ProjectPath:       "api/Api.csproj",
			Context:           "net9.0",
			InventoryPath:     "api/obj/project.assets.json",
			DependencyContext: model.DepDirect,
		},
	}

	// GHSA-AAAA and OSV-AAAA share CVE-2021-23337 -> MUST merge into 1 finding with highest severity (HIGH from GHSA-AAAA).
	// GHSA-BBBB has the SAME summary text but NO shared alias -> MUST remain separate!
	queryRes := advisory.QueryResult{
		Matches: map[model.PackageCoordinate][]string{
			cLodash: {"GHSA-AAAA-1111", "OSV-AAAA-1111", "GHSA-BBBB-2222"},
			cNuGet:  {"GHSA-NUGET-9999"},
		},
		Advisories: map[string]advisory.Record{
			"GHSA-AAAA-1111": {
				ID:               "GHSA-AAAA-1111",
				Aliases:          []string{"CVE-2021-23337"},
				Summary:          "Command injection in lodash",
				DatabaseSeverity: "HIGH",
				Affected: []advisory.RawAffected{
					{
						Ecosystem:   "npm",
						PackageName: "lodash",
						Ranges: []advisory.RawRange{{
							Type:   "SEMVER",
							Events: []advisory.RawRangeEvent{{Introduced: "0"}, {Fixed: "4.17.21"}},
						}},
					},
				},
				RetrievedAt: "2026-01-01T00:00:00Z",
			},
			"OSV-AAAA-1111": {
				ID:               "OSV-AAAA-1111",
				Aliases:          []string{"CVE-2021-23337"},
				Summary:          "Command injection in lodash",
				DatabaseSeverity: "MODERATE",
				RetrievedAt:      "2026-01-01T00:00:00Z",
			},
			"GHSA-BBBB-2222": {
				ID:               "GHSA-BBBB-2222",
				Aliases:          []string{"CVE-2020-8203"},
				Summary:          "Command injection in lodash", // Identical summary, different CVE -> must NOT merge
				DatabaseSeverity: "LOW",
				RetrievedAt:      "2026-01-01T00:00:00Z",
			},
			"GHSA-NUGET-9999": {
				ID:      "GHSA-NUGET-9999",
				Aliases: []string{"CVE-2024-21907"},
				Summary: "Improper handling of exceptional conditions",
				Severity: []advisory.RawSeverity{
					{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}, // 9.8 critical
				},
				Affected: []advisory.RawAffected{
					{
						Ecosystem:   "NuGet",
						PackageName: "Newtonsoft.Json",
						Ranges: []advisory.RawRange{{
							Type:   "ECOSYSTEM",
							Events: []advisory.RawRangeEvent{{Introduced: "0"}, {Fixed: "13.0.1"}},
						}},
					},
				},
				RetrievedAt: "2026-01-01T00:00:00Z",
			},
		},
	}

	findings, metrics := BuildFindings(occs, queryRes)

	// Expect 3 findings:
	// 1. NuGet Newtonsoft.Json (critical)
	// 2. npm lodash GHSA-AAAA-1111 merged with OSV-AAAA-1111 (high)
	// 3. npm lodash GHSA-BBBB-2222 (low)
	if len(findings) != 3 {
		t.Fatalf("expected 3 findings, got %d: %+v", len(findings), findings)
	}
	if metrics.UniqueAdvisories != 3 {
		t.Errorf("UniqueAdvisories = %d, want 3", metrics.UniqueAdvisories)
	}
	if metrics.AffectedPackageVersions != 2 {
		t.Errorf("AffectedPackageVersions = %d, want 2", metrics.AffectedPackageVersions)
	}
	// 2 TFMs for Newtonsoft.Json + 1 location for lodash = 3 affected occurrences
	if metrics.AffectedOccurrences != 3 {
		t.Errorf("AffectedOccurrences = %d, want 3", metrics.AffectedOccurrences)
	}

	// Verify deterministic sorting (severity DESC)
	if findings[0].Severity.Normalized != model.SeverityCritical || findings[0].Package.Name != "Newtonsoft.Json" {
		t.Errorf("expected critical NuGet finding first, got %+v", findings[0])
	}
	if len(findings[0].Locations) != 2 {
		t.Errorf("expected 2 TFM locations for Newtonsoft.Json, got %d", len(findings[0].Locations))
	}
	if findings[1].Severity.Normalized != model.SeverityHigh || findings[1].Advisory.ID != "GHSA-AAAA-1111" {
		t.Errorf("expected merged high finding second, got %+v", findings[1])
	}
	if len(findings[1].Remediation) != 1 || findings[1].Remediation[0].Version != "4.17.21" {
		t.Errorf("expected remediation 4.17.21, got %+v", findings[1].Remediation)
	}
	if findings[2].Severity.Normalized != model.SeverityLow || findings[2].Advisory.ID != "GHSA-BBBB-2222" {
		t.Errorf("expected separate low finding third, got %+v", findings[2])
	}
}

func TestEvaluatePolicy(t *testing.T) {
	findings := []model.Finding{
		{Severity: model.SeverityInfo{Normalized: model.SeverityMedium}},
		{Severity: model.SeverityInfo{Normalized: model.SeverityUnknown}},
	}

	if got := EvaluatePolicy(model.AssessmentComplete, findings, "high", false); got != model.PolicyPass {
		t.Errorf("expected pass for medium+unknown under --fail-on high, got %s", got)
	}
	if got := EvaluatePolicy(model.AssessmentComplete, findings, "high", true); got != model.PolicyFail {
		t.Errorf("expected fail when --fail-on-unknown is true, got %s", got)
	}
	if got := EvaluatePolicy(model.AssessmentComplete, findings, "medium", false); got != model.PolicyFail {
		t.Errorf("expected fail for medium under --fail-on medium, got %s", got)
	}
	if got := EvaluatePolicy(model.AssessmentComplete, findings, "none", false); got != model.PolicyPass {
		t.Errorf("expected pass under --fail-on none, got %s", got)
	}
	if got := EvaluatePolicy(model.AssessmentPartial, findings, "medium", false); got != model.PolicyFail {
		t.Errorf("expected fail policy evaluation on partial scan, got %s", got)
	}
	if got := EvaluatePolicy(model.AssessmentFailed, findings, "low", true); got != model.PolicyNotEvaluated {
		t.Errorf("expected not-evaluated on failed scan, got %s", got)
	}
}

func TestFilterExcludedPackages(t *testing.T) {
	occs := []model.PackageOccurrence{
		{Ecosystem: model.EcosystemNPM, Name: "lodash", ResolvedVersion: "4.17.20", ProjectPath: "package.json", Context: "."},
		{Ecosystem: model.EcosystemNuGet, Name: "Newtonsoft.Json", ResolvedVersion: "12.0.1", ProjectPath: "App.csproj", Context: "net8.0"},
	}
	rules := []PackageExclusionRule{
		{Raw: "nuget:newtonsoft.*", Ecosystem: model.EcosystemNuGet, Pattern: "newtonsoft.*"},
	}
	inc, exc := FilterExcludedPackages(occs, rules)
	if len(inc) != 1 || inc[0].Name != "lodash" {
		t.Errorf("unexpected included: %+v", inc)
	}
	if len(exc) != 1 || exc[0].Name != "Newtonsoft.Json" {
		t.Errorf("unexpected excluded: %+v", exc)
	}
}

func TestBuildFindings_MaliciousAdvisoryAndPolicy(t *testing.T) {
	coord := model.PackageCoordinate{Ecosystem: model.EcosystemNPM, Name: "evil-pkg", ResolvedVersion: "1.0.0"}
	occs := []model.PackageOccurrence{{
		Ecosystem:         model.EcosystemNPM,
		Name:              "evil-pkg",
		ResolvedVersion:   "1.0.0",
		ProjectPath:       "package.json",
		Context:           ".",
		InventoryPath:     "package-lock.json",
		DependencyContext: model.DepDirect,
	}}
	qRes := advisory.QueryResult{
		Matches: map[model.PackageCoordinate][]string{coord: {"MAL-2026-0001"}},
		Advisories: map[string]advisory.Record{
			"MAL-2026-0001": {
				ID:      "MAL-2026-0001",
				Summary: "Malicious code in evil-pkg",
			},
		},
	}

	findings, metrics := BuildFindings(occs, qRes)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if !findings[0].IsMalicious {
		t.Fatalf("expected IsMalicious=true for MAL-2026-0001")
	}
	if findings[0].Severity.Normalized != model.SeverityCritical {
		t.Fatalf("expected MAL advisory without CVSS to elevate to critical, got %s", findings[0].Severity.Normalized)
	}
	if metrics.MaliciousFindings != 1 {
		t.Fatalf("expected MaliciousFindings=1, got %d", metrics.MaliciousFindings)
	}

	// Even with fail-on=none, FailOnMalicious=true must fail policy.
	pol := EvaluatePolicyWithOptions(model.AssessmentComplete, findings, model.CoverageSummary{}, PolicyOptions{
		FailOn:          "none",
		FailOnMalicious: true,
	})
	if pol != model.PolicyFail {
		t.Fatalf("expected PolicyFail when FailOnMalicious=true, got %s", pol)
	}
}

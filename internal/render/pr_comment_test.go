package render

import (
	"strings"
	"testing"

	"github.com/mpsoares/vigil/internal/model"
)

func TestFormatPRComment(t *testing.T) {
	rep := model.AssessmentReport{
		Metadata: model.ReportMetadata{
			ToolVersion:    "2.0.0",
			ScanTimestamp:  "2026-12-12T00:00:00Z",
			TargetPath:     "/repo",
			AdvisorySource: "OSV",
			EffectiveOptions: model.EffectiveOptions{
				FailOn: "high",
			},
		},
		AssessmentStatus: model.AssessmentComplete,
		PolicyStatus:     model.PolicyFail,
		Coverage:         model.CoverageSummary{Assessed: 2, Discovered: 2, CoveragePercent: 100},
		Metrics:          model.Metrics{BySeverity: model.SeverityCounts{Critical: 1}},
		BaselineSummary:  &model.BaselineSummary{NewCount: 1, ExistingCount: 0, ResolvedCount: 2},
		Findings: []model.Finding{
			{
				Package:           model.FindingPackage{Ecosystem: model.EcosystemNPM, Name: "lodash", ResolvedVersion: "4.17.20"},
				DependencyContext: model.FindingDependencyContext{Relationship: model.DepDirect},
				Severity:          model.SeverityInfo{Normalized: model.SeverityCritical},
				Advisory:          model.FindingAdvisory{ID: "GHSA-1234", Summary: "Prototype Pollution"},
				RecommendedFix:    "4.17.21",
				UpgradeType:       "patch",
				IsFixable:         true,
				Locations:         []model.FindingLocation{{ProjectPath: "package.json", Context: "."}},
			},
		},
		Licenses: &model.LicenseSummary{
			PolicyViolations: []model.LicenseViolation{
				{Ecosystem: model.EcosystemNPM, Package: "bad-lic", ResolvedVersion: "1.0.0", License: "AGPL-3.0", Tier: "strong-copyleft", Reason: "disallowed tier"},
			},
		},
		SupplyChainSignals: []model.SupplyChainSignal{
			{Kind: "typosquat", Severity: model.SeverityHigh, Ecosystem: model.EcosystemNPM, Package: "lodahs", ResolvedVersion: "1.0.0", Message: "possible typosquat of lodash"},
		},
	}

	out := string(FormatPRComment(rep))
	for _, want := range []string{
		PRCommentMarker,
		"vigil Security Assessment — `FAIL`",
		"+1 New",
		"Quick Wins (Direct Patch/Minor Upgrades)",
		"License Policy Violations (1)",
		"Supply-Chain &amp; Health Signals (1)",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected PR comment to contain %q, got:\n%s", want, out)
		}
	}
}

package engine

import (
	"testing"
	"time"

	"github.com/mpsoares/vigil/internal/config"
	"github.com/mpsoares/vigil/internal/model"
)

func TestApplySuppressions_ActiveAndExpired(t *testing.T) {
	findings := []model.Finding{
		{
			Package:  model.FindingPackage{Ecosystem: model.EcosystemNPM, Name: "lodash", ResolvedVersion: "4.17.20"},
			Advisory: model.FindingAdvisory{ID: "GHSA-active", Aliases: []string{"CVE-2026-1001"}},
			Severity: model.SeverityInfo{Normalized: model.SeverityHigh},
		},
		{
			Package:  model.FindingPackage{Ecosystem: model.EcosystemNuGet, Name: "Newtonsoft.Json", ResolvedVersion: "12.0.1"},
			Advisory: model.FindingAdvisory{ID: "GHSA-expired", Aliases: []string{"CVE-2025-2002"}},
			Severity: model.SeverityInfo{Normalized: model.SeverityCritical},
		},
		{
			Package:  model.FindingPackage{Ecosystem: model.EcosystemNPM, Name: "other-pkg", ResolvedVersion: "1.0.0"},
			Advisory: model.FindingAdvisory{ID: "GHSA-active", Aliases: []string{"CVE-2026-1001"}},
			Severity: model.SeverityInfo{Normalized: model.SeverityHigh},
		},
	}

	rules := []config.SuppressionRule{
		{
			ID:      "CVE-2026-1001",
			Package: "lodash",
			Reason:  "Mitigated by input validator",
			Author:  "sec@example.com",
			Expires: "2026-09-01",
		},
		{
			ID:      "CVE-2025-2002",
			Package: "Newtonsoft.Json",
			Reason:  "Temporary waiver",
			Author:  "dev@example.com",
			Expires: "2026-05-01",
		},
	}

	now := time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC)
	active, suppressed, expired := ApplySuppressions(findings, rules, now)

	// Active rule matches lodash (via alias CVE-2026-1001), NOT other-pkg because of Package filter.
	if len(suppressed) != 1 || suppressed[0].Finding.Package.Name != "lodash" {
		t.Fatalf("expected 1 suppressed finding (lodash), got %+v", suppressed)
	}
	// Expired rule does NOT suppress Newtonsoft.Json, so both Newtonsoft.Json and other-pkg remain active!
	if len(active) != 2 {
		t.Fatalf("expected 2 active findings (Newtonsoft.Json + other-pkg), got %d", len(active))
	}
	if len(expired) != 1 || expired[0].ID != "CVE-2025-2002" {
		t.Fatalf("expected 1 expired warning for CVE-2025-2002, got %+v", expired)
	}
}

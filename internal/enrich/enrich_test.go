package enrich

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mpsoares/vigil/internal/model"
)

func TestKEVAndEPSS_Enrichment(t *testing.T) {
	kevSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"catalogVersion": "2026.12.11",
			"vulnerabilities": []map[string]string{
				{
					"cveID":                      "CVE-2026-1001",
					"dateAdded":                  "2026-02-01",
					"dueDate":                    "2026-02-22",
					"knownRansomwareCampaignUse": "Known",
				},
			},
		})
	}))
	defer kevSrv.Close()

	epssSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "OK",
			"data": []map[string]string{
				{"cve": "CVE-2026-1001", "epss": "0.94250", "percentile": "0.99810", "date": "2026-12-11"},
				{"cve": "CVE-2026-2002", "epss": "0.01500", "percentile": "0.42000", "date": "2026-12-11"},
			},
		})
	}))
	defer epssSrv.Close()

	findings := []model.Finding{
		{Advisory: model.FindingAdvisory{ID: "GHSA-1", Aliases: []string{"CVE-2026-1001"}}},
		{Advisory: model.FindingAdvisory{ID: "GHSA-2", Aliases: []string{"CVE-2026-2002"}}},
	}

	kev := NewKEVEnricher(5*time.Second, nil)
	kev.FeedURL = kevSrv.URL
	enriched, errs := kev.Enrich(context.Background(), findings)
	if len(errs) != 0 {
		t.Fatalf("unexpected KEV errors: %+v", errs)
	}
	if enriched[0].ThreatIntel == nil || !enriched[0].ThreatIntel.KnownExploited || enriched[0].ThreatIntel.KEVRansomware != "Known" {
		t.Errorf("expected CVE-2026-1001 marked KEV Known, got %+v", enriched[0].ThreatIntel)
	}
	if enriched[1].ThreatIntel != nil && enriched[1].ThreatIntel.KnownExploited {
		t.Errorf("CVE-2026-2002 must not be marked KEV")
	}

	epss := NewEPSSEnricher(5*time.Second, nil)
	epss.BaseURL = epssSrv.URL
	enriched, errs = epss.Enrich(context.Background(), enriched)
	if len(errs) != 0 {
		t.Fatalf("unexpected EPSS errors: %+v", errs)
	}
	if enriched[0].ThreatIntel.EPSSScore == nil || *enriched[0].ThreatIntel.EPSSScore < 0.94 {
		t.Errorf("expected EPSS ~0.9425 for finding 0, got %+v", enriched[0].ThreatIntel)
	}
	if enriched[1].ThreatIntel == nil || enriched[1].ThreatIntel.EPSSScore == nil || *enriched[1].ThreatIntel.EPSSScore > 0.02 {
		t.Errorf("expected EPSS ~0.015 for finding 1, got %+v", enriched[1].ThreatIntel)
	}
}

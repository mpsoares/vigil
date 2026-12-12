package enrich

import (
	"context"
	"testing"
	"time"

	"github.com/mpsoares/vigil/internal/cache"
	"github.com/mpsoares/vigil/internal/model"
)

type countingEnricher struct {
	name  string
	calls int
}

func (c *countingEnricher) Name() string { return c.name }
func (c *countingEnricher) Enrich(ctx context.Context, findings []model.Finding) ([]model.Finding, []model.OperationalError) {
	c.calls++
	out := make([]model.Finding, len(findings))
	copy(out, findings)
	for i := range out {
		if out[i].ThreatIntel == nil {
			out[i].ThreatIntel = &model.ThreatIntel{}
		}
		if c.name == "CISA KEV" {
			out[i].ThreatIntel.KnownExploited = true
			out[i].ThreatIntel.KEVDateAdded = "2025-01-01"
		} else {
			sc := 0.88
			pc := 0.99
			out[i].ThreatIntel.EPSSScore = &sc
			out[i].ThreatIntel.EPSSPercentile = &pc
			out[i].ThreatIntel.EPSSDate = "2026-01-01"
		}
	}
	return out, nil
}

func TestCachedEnricher_PreservesKEVAndEPSS_AndSkipsRepeatCalls(t *testing.T) {
	st := cache.New(t.TempDir(), 2*time.Hour)
	kevRaw := &countingEnricher{name: "CISA KEV"}
	epssRaw := &countingEnricher{name: "FIRST EPSS"}
	kev := NewCachedEnricher(kevRaw, st, nil)
	epss := NewCachedEnricher(epssRaw, st, nil)

	base := []model.Finding{
		{
			Advisory: model.FindingAdvisory{
				ID:      "GHSA-1",
				Aliases: []string{"CVE-2025-1234"},
			},
		},
	}

	// Run 1: both enrichers called once
	f1, _ := kev.Enrich(context.Background(), base)
	f1, _ = epss.Enrich(context.Background(), f1)
	if kevRaw.calls != 1 || epssRaw.calls != 1 {
		t.Fatalf("expected 1 call each, got kev=%d epss=%d", kevRaw.calls, epssRaw.calls)
	}
	if f1[0].ThreatIntel == nil || !f1[0].ThreatIntel.KnownExploited || f1[0].ThreatIntel.EPSSScore == nil || *f1[0].ThreatIntel.EPSSScore != 0.88 {
		t.Fatalf("unexpected combined threat intel on run 1: %+v", f1[0].ThreatIntel)
	}

	// Run 2: 0 additional calls, both KEV and EPSS preserved
	f2, _ := kev.Enrich(context.Background(), base)
	f2, _ = epss.Enrich(context.Background(), f2)
	if kevRaw.calls != 1 || epssRaw.calls != 1 {
		t.Fatalf("expected cache hit (0 new calls), got kev=%d epss=%d", kevRaw.calls, epssRaw.calls)
	}
	if f2[0].ThreatIntel == nil || !f2[0].ThreatIntel.KnownExploited || f2[0].ThreatIntel.EPSSScore == nil || *f2[0].ThreatIntel.EPSSScore != 0.88 {
		t.Fatalf("unexpected combined threat intel on run 2: %+v", f2[0].ThreatIntel)
	}
}

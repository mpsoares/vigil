package enrich

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mpsoares/vigil/internal/cache"
	"github.com/mpsoares/vigil/internal/model"
)

func TestKEVEnricher_WholeCatalogDiskCache_ReusedAcrossDifferentCVEs(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
  "vulnerabilities": [
    {"cveID": "CVE-2026-1111", "dateAdded": "2026-01-01", "dueDate": "2026-01-21", "knownRansomwareCampaignUse": "Known"},
    {"cveID": "CVE-2026-2222", "dateAdded": "2026-02-01", "dueDate": "2026-02-21", "knownRansomwareCampaignUse": "Unknown"}
  ]
}`))
	}))
	defer srv.Close()

	st := cache.New(t.TempDir(), 6*time.Hour)
	kev := NewKEVEnricher(5*time.Second, nil)
	kev.FeedURL = srv.URL
	kev.CacheStore = st

	// Run 1 queries CVE-2026-1111 -> 1 HTTP fetch, caches whole catalog
	f1, errs1 := kev.Enrich(context.Background(), []model.Finding{{
		Advisory: model.FindingAdvisory{ID: "GHSA-1", Aliases: []string{"CVE-2026-1111"}},
	}})
	if len(errs1) != 0 || f1[0].ThreatIntel == nil || !f1[0].ThreatIntel.KnownExploited {
		t.Fatalf("unexpected run 1 KEV result: %+v errs=%v", f1, errs1)
	}

	// Run 2 queries a DIFFERENT CVE (CVE-2026-2222) -> 0 additional HTTP fetches!
	f2, errs2 := kev.Enrich(context.Background(), []model.Finding{{
		Advisory: model.FindingAdvisory{ID: "GHSA-2", Aliases: []string{"CVE-2026-2222"}},
	}})
	if len(errs2) != 0 || f2[0].ThreatIntel == nil || !f2[0].ThreatIntel.KnownExploited {
		t.Fatalf("unexpected run 2 KEV result: %+v errs=%v", f2, errs2)
	}
	if atomic.LoadInt32(&hits) != 1 {
		t.Fatalf("expected exactly 1 HTTP request for KEV catalog across different CVEs, got %d", atomic.LoadInt32(&hits))
	}
}

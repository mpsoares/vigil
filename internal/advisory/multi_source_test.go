package advisory

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mpsoares/vigil/internal/model"
)

func TestLocalOSVProvider_RangeAndExactMatching(t *testing.T) {
	dir := t.TempDir()
	advJSON := `[
  {
    "id": "LOCAL-2026-0001",
    "aliases": ["CVE-2026-9001"],
    "summary": "Internal package bug",
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
    "affected": [{
      "package": {"ecosystem": "NuGet", "name": "MyCorp.Auth"},
      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0"}, {"fixed": "1.5.0"}]}]
    }]
  },
  {
    "id": "LOCAL-WITHDRAWN",
    "withdrawn": "2026-01-01T00:00:00Z",
    "affected": [{"package": {"ecosystem": "NuGet", "name": "MyCorp.Auth"}, "versions": ["1.2.0"]}]
  }
]`
	file := filepath.Join(dir, "internal-advisories.json")
	if err := os.WriteFile(file, []byte(advJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	prov := NewLocalOSVProvider(dir, nil)
	coords := []model.PackageCoordinate{
		{Ecosystem: model.EcosystemNuGet, Name: "MyCorp.Auth", ResolvedVersion: "1.2.0"}, // vulnerable
		{Ecosystem: model.EcosystemNuGet, Name: "MyCorp.Auth", ResolvedVersion: "1.5.0"}, // fixed
	}
	res, err := prov.QueryAdvisories(context.Background(), coords)
	if err != nil {
		t.Fatalf("LocalOSVProvider failed: %v", err)
	}
	if res.WithdrawnFiltered != 1 {
		t.Errorf("expected 1 withdrawn filtered, got %d", res.WithdrawnFiltered)
	}
	if len(res.Matches[coords[0]]) != 1 || res.Matches[coords[0]][0] != "LOCAL-2026-0001" {
		t.Errorf("expected LOCAL-2026-0001 for 1.2.0, got %v", res.Matches[coords[0]])
	}
	if len(res.Matches[coords[1]]) != 0 {
		t.Errorf("expected 1.5.0 not affected, got %v", res.Matches[coords[1]])
	}
}

func TestGHSAProvider_MockedAPI_And_CompositeMerging(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/advisories" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		resp := []map[string]any{
			{
				"ghsa_id":      "GHSA-TEST-1111-2222",
				"cve_id":       "CVE-2026-4444",
				"html_url":     "https://github.com/advisories/GHSA-TEST-1111-2222",
				"summary":      "GHSA test advisory",
				"severity":     "high",
				"published_at": "2026-01-10T00:00:00Z",
				"updated_at":   "2026-01-11T00:00:00Z",
				"cvss":         map[string]any{"vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"},
				"vulnerabilities": []map[string]any{{
					"package":                  map[string]string{"ecosystem": "npm", "name": "demo-pkg"},
					"vulnerable_version_range": ">= 1.0.0, < 1.3.0",
					"first_patched_version":    "1.3.0",
				}},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	ghsa := NewGHSAProvider(5*time.Second, nil)
	ghsa.BaseURL = srv.URL
	ghsa.RetryBaseDelay = time.Millisecond

	// Combine GHSA with a failing local source -> CompositeProvider must succeed partially and retain GHSA findings
	badLocal := NewLocalOSVProvider(filepath.Join(t.TempDir(), "missing.json"), nil)
	comp := NewCompositeProvider(ghsa, badLocal)

	coord := model.PackageCoordinate{Ecosystem: model.EcosystemNPM, Name: "demo-pkg", ResolvedVersion: "1.2.0"}
	res, err := comp.QueryAdvisories(context.Background(), []model.PackageCoordinate{coord})
	if err != nil {
		t.Fatalf("CompositeProvider error: %v", err)
	}
	if !res.Partial || res.Failed {
		t.Errorf("expected Partial=true Failed=false when 1 of 2 providers fails, got partial=%v failed=%v", res.Partial, res.Failed)
	}
	if len(res.Matches[coord]) != 1 || res.Matches[coord][0] != "GHSA-TEST-1111-2222" {
		t.Errorf("expected GHSA match preserved, got %v", res.Matches[coord])
	}
	rec := res.Advisories["GHSA-TEST-1111-2222"]
	if len(rec.Aliases) != 1 || rec.Aliases[0] != "CVE-2026-4444" {
		t.Errorf("expected CVE alias preserved, got %v", rec.Aliases)
	}
}

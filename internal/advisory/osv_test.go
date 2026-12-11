package advisory

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mpsoares/vigil/internal/model"
)

func TestOSVProvider_Chunking_Deduplication_Pagination_Withdrawn_Concurrency(t *testing.T) {
	var batchCalls int32
	var queryPageCalls int32
	var activeHydrations int32
	var maxConcurrent int32
	var hydrateCalls int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
			atomic.AddInt32(&batchCalls, 1)
			var req osvQueryBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if len(req.Queries) > 500 {
				t.Errorf("batch size exceeded 500: got %d", len(req.Queries))
			}
			resp := osvQueryBatchResponse{Results: make([]osvQueryBatchEntry, len(req.Queries))}
			for i, q := range req.Queries {
				if q.Package.Name == "pkg-000" {
					resp.Results[i] = osvQueryBatchEntry{
						Vulns:         []osvVulnStub{{ID: "GHSA-0001-aaaa-bbbb"}},
						NextPageToken: "page-2-token",
					}
				} else if q.Package.Name == "pkg-001" {
					resp.Results[i] = osvQueryBatchEntry{
						Vulns: []osvVulnStub{{ID: "GHSA-WITHDRAWN-0001"}},
					}
				} else if i < 12 {
					// Add 12 distinct advisories to exercise concurrency bounding
					resp.Results[i] = osvQueryBatchEntry{
						Vulns: []osvVulnStub{{ID: fmt.Sprintf("GHSA-CONC-%04d", i)}},
					}
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)

		case r.Method == http.MethodPost && r.URL.Path == "/v1/query":
			atomic.AddInt32(&queryPageCalls, 1)
			var req osvQueryItem
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if req.PageToken != "page-2-token" {
				t.Errorf("unexpected page token %q", req.PageToken)
			}
			_ = json.NewEncoder(w).Encode(osvQueryResponse{
				Vulns: []osvVulnStub{{ID: "GHSA-0002-page-two"}},
			})

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/vulns/"):
			cur := atomic.AddInt32(&activeHydrations, 1)
			for {
				prev := atomic.LoadInt32(&maxConcurrent)
				if cur <= prev || atomic.CompareAndSwapInt32(&maxConcurrent, prev, cur) {
					break
				}
			}
			time.Sleep(5 * time.Millisecond)
			atomic.AddInt32(&activeHydrations, -1)
			atomic.AddInt32(&hydrateCalls, 1)

			id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
			rec := map[string]any{
				"id":        id,
				"summary":   "Advisory " + id,
				"published": "2025-01-01T00:00:00Z",
				"modified":  "2025-01-02T00:00:00Z",
				"severity":  []map[string]string{{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
			}
			if id == "GHSA-WITHDRAWN-0001" {
				rec["withdrawn"] = "2025-06-01T00:00:00Z"
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(rec)

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Build 550 unique packages + 50 duplicates = 600 input coordinates -> must send 2 chunks (500 + 50)
	coords := make([]model.PackageCoordinate, 0, 600)
	for i := 0; i < 550; i++ {
		coords = append(coords, model.PackageCoordinate{
			Ecosystem:       model.EcosystemNPM,
			Name:            fmt.Sprintf("pkg-%03d", i),
			ResolvedVersion: "1.0.0",
		})
	}
	for i := 0; i < 50; i++ {
		coords = append(coords, coords[i])
	}

	prov := NewOSVProvider(5*time.Second, nil)
	prov.BaseURL = srv.URL + "/v1"
	prov.RetryBaseDelay = time.Millisecond

	res, err := prov.QueryAdvisories(context.Background(), coords)
	if err != nil {
		t.Fatalf("QueryAdvisories failed: %v", err)
	}
	if res.Partial || res.Failed {
		t.Errorf("expected clean complete query, got partial=%v failed=%v errs=%+v", res.Partial, res.Failed, res.OperationalErrors)
	}
	if atomic.LoadInt32(&batchCalls) != 2 {
		t.Errorf("expected 2 querybatch chunks for 550 unique pkgs, got %d", batchCalls)
	}
	if atomic.LoadInt32(&queryPageCalls) != 1 {
		t.Errorf("expected 1 pagination call via /v1/query, got %d", queryPageCalls)
	}
	if atomic.LoadInt32(&maxConcurrent) > 8 {
		t.Errorf("concurrency cap violated: maxConcurrent=%d > 8", maxConcurrent)
	}
	if res.WithdrawnFiltered != 1 {
		t.Errorf("expected 1 withdrawn advisory filtered, got %d", res.WithdrawnFiltered)
	}
	if _, exists := res.Advisories["GHSA-WITHDRAWN-0001"]; exists {
		t.Errorf("withdrawn advisory must be excluded from active advisories")
	}

	// Verify pkg-000 got both page 1 and page 2 advisories
	c0 := model.PackageCoordinate{Ecosystem: model.EcosystemNPM, Name: "pkg-000", ResolvedVersion: "1.0.0"}
	if len(res.Matches[c0]) != 2 {
		t.Errorf("expected 2 advisories for paginated pkg-000, got %v", res.Matches[c0])
	}
}

func TestOSVProvider_Retry429_And_PartialHydrationFailure(t *testing.T) {
	var batchAttempts int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/querybatch":
			n := atomic.AddInt32(&batchAttempts, 1)
			if n <= 2 {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			_ = json.NewEncoder(w).Encode(osvQueryBatchResponse{
				Results: []osvQueryBatchEntry{
					{Vulns: []osvVulnStub{{ID: "GHSA-OK-1"}, {ID: "GHSA-FAIL-1"}}},
				},
			})

		case r.URL.Path == "/v1/vulns/GHSA-OK-1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "GHSA-OK-1",
				"summary": "Valid advisory",
			})

		case r.URL.Path == "/v1/vulns/GHSA-FAIL-1":
			w.WriteHeader(http.StatusInternalServerError)

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	prov := NewOSVProvider(5*time.Second, nil)
	prov.BaseURL = srv.URL + "/v1"
	prov.RetryBaseDelay = time.Millisecond

	coords := []model.PackageCoordinate{
		{Ecosystem: model.EcosystemNuGet, Name: "Newtonsoft.Json", ResolvedVersion: "12.0.1"},
	}
	res, err := prov.QueryAdvisories(context.Background(), coords)
	if err != nil {
		t.Fatalf("unexpected fatal error: %v", err)
	}
	if atomic.LoadInt32(&batchAttempts) != 3 {
		t.Errorf("expected 3 attempts (2 x 429 retries + 1 success), got %d", batchAttempts)
	}
	if !res.Partial || res.Failed {
		t.Errorf("expected Partial=true, Failed=false on single hydration failure; got partial=%v failed=%v", res.Partial, res.Failed)
	}
	if _, ok := res.Advisories["GHSA-OK-1"]; !ok {
		t.Errorf("expected GHSA-OK-1 to be preserved in partial results")
	}
	if len(res.OperationalErrors) != 1 || res.OperationalErrors[0].Code != "OSV_HYDRATION_ERROR" {
		t.Errorf("expected 1 OSV_HYDRATION_ERROR, got %+v", res.OperationalErrors)
	}
}

func TestOSVProvider_SanitizesCredentialsInURL(t *testing.T) {
	got := sanitizeURL("https://user:supersecret@api.osv.dev/v1/querybatch?token=xyz")
	if strings.Contains(got, "supersecret") || strings.Contains(got, "token=xyz") {
		t.Errorf("sanitizeURL leaked credentials: %q", got)
	}
	gotErr := sanitizeErrorText(`Post "https://admin:pw123@example.com/v1/querybatch": dial tcp refused`)
	if strings.Contains(gotErr, "pw123") {
		t.Errorf("sanitizeErrorText leaked password: %q", gotErr)
	}
}

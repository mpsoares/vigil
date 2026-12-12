package advisory

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mpsoares/vigil/internal/model"
)

func TestGHSAProvider_MultiPackageBatchAndPagination(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		t.Run(fmt.Sprintf("reverse=%v", reverse), func(t *testing.T) {
			coords := []model.PackageCoordinate{
				{Ecosystem: model.EcosystemNPM, Name: "cross-spawn", ResolvedVersion: "7.0.3"},
				{Ecosystem: model.EcosystemNPM, Name: "@example/scoped", ResolvedVersion: "1.0.0"},
			}
			if reverse {
				coords[0], coords[1] = coords[1], coords[0]
			}
			var srv *httptest.Server
			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				filters := q["affects[]"]
				if len(q["affects"]) != 0 || len(filters) != 2 {
					t.Errorf("expected two affects[] filters and no scalar affects, got %v", q)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if q.Get("ecosystem") != "npm" || q.Get("per_page") != "100" {
					t.Errorf("unexpected query: %v", q)
				}
				page := 0
				if q.Get("after") == "page-2" {
					page = 1
				} else {
					next := url.Values{}
					for k, v := range q {
						next[k] = v
					}
					next.Set("after", "page-2")
					w.Header().Set("Link", fmt.Sprintf("<%s/advisories?%s>; rel=\"next\"", srv.URL, next.Encode()))
				}
				filter := filters[page]
				name := filter[:strings.LastIndex(filter, "@")]
				_ = json.NewEncoder(w).Encode([]map[string]any{{
					"ghsa_id":  "GHSA-" + name,
					"severity": "high",
					"vulnerabilities": []map[string]any{{
						"package":                  map[string]string{"ecosystem": "npm", "name": name},
						"vulnerable_version_range": "< 8.0.0",
					}},
				}})
			}))
			defer srv.Close()
			provider := NewGHSAProvider(time.Second, nil)
			provider.BaseURL = srv.URL
			provider.MaxRetries = 0
			result, err := provider.QueryAdvisories(context.Background(), coords)
			if err != nil || result.Failed || result.Partial || len(result.OperationalErrors) != 0 {
				t.Fatalf("query failed: err=%v result=%+v", err, result)
			}
			for _, coord := range coords {
				if want := []string{"GHSA-" + coord.Name}; !reflect.DeepEqual(result.Matches[coord], want) {
					t.Errorf("%s: matches=%v, want %v", coord.Name, result.Matches[coord], want)
				}
			}
		})
	}
}

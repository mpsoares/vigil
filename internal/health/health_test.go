package health

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mpsoares/vigil/internal/cache"
	"github.com/mpsoares/vigil/internal/model"
)

func TestDetectTyposquats(t *testing.T) {
	occs := []model.PackageOccurrence{
		{Ecosystem: model.EcosystemNPM, Name: "lodash", ResolvedVersion: "4.17.21", ProjectPath: "package.json"},
		{Ecosystem: model.EcosystemNPM, Name: "lodahs", ResolvedVersion: "1.0.0", ProjectPath: "package.json"},
		{Ecosystem: model.EcosystemNPM, Name: "1odash", ResolvedVersion: "1.0.0", ProjectPath: "package.json"},
		{Ecosystem: model.EcosystemNPM, Name: "@evil/express", ResolvedVersion: "1.0.0", ProjectPath: "package.json"},
		{Ecosystem: model.EcosystemNuGet, Name: "Newtonsoft.Json", ResolvedVersion: "13.0.3", ProjectPath: "App.csproj"},
		{Ecosystem: model.EcosystemNuGet, Name: "Newtnsoft.Json", ResolvedVersion: "1.0.0", ProjectPath: "App.csproj"},
	}

	sigs := DetectTyposquats(occs)
	if len(sigs) != 4 {
		t.Fatalf("expected 4 typosquat signals, got %d: %+v", len(sigs), sigs)
	}
	found := make(map[string]string)
	for _, s := range sigs {
		found[s.Package] = s.SimilarTo
	}
	if found["lodahs"] != "lodash" || found["1odash"] != "lodash" || found["@evil/express"] != "express" || found["Newtnsoft.Json"] != "Newtonsoft.Json" {
		t.Fatalf("unexpected typosquat matches: %+v", found)
	}
}

func TestHealthChecker_NuGetAndNPMMocked(t *testing.T) {
	nugetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/legacy.pkg/index.json":
			listed := false
			resp := nugetRegIndex{
				Items: []nugetRegPage{{
					Items: []nugetRegLeafW{{
						CatalogEntry: nugetCatalogEntry{
							Version:   "1.0.0",
							Listed:    &listed,
							Published: "2020-01-15T00:00:00Z",
							Deprecation: &nugetDeprecation{
								Reasons: []string{"Legacy"},
								Message: "Use Modern.Pkg instead",
								AlternatePackage: &struct {
									ID string `json:"id"`
								}{ID: "Modern.Pkg"},
							},
						},
					}},
				}},
			}
			_ = json.NewEncoder(w).Encode(resp)
		default:
			http.NotFound(w, r)
		}
	}))
	defer nugetSrv.Close()

	npmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/old-lib" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"time": map[string]string{
					"1.2.0": "2019-06-01T00:00:00Z",
				},
				"versions": map[string]any{
					"1.2.0": map[string]any{
						"deprecated": "Package is no longer maintained",
					},
				},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer npmSrv.Close()

	st := cache.New(t.TempDir(), time.Hour)
	chk := NewChecker(5*time.Second, 36, st, nil)
	chk.NuGetBaseURL = nugetSrv.URL
	chk.NPMBaseURL = npmSrv.URL
	chk.Clock = func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) }

	occs := []model.PackageOccurrence{
		{Ecosystem: model.EcosystemNuGet, Name: "Legacy.Pkg", ResolvedVersion: "1.0.0", ProjectPath: "App.csproj"},
		{Ecosystem: model.EcosystemNPM, Name: "old-lib", ResolvedVersion: "1.2.0", ProjectPath: "package.json"},
	}

	sigs, errs := chk.Check(context.Background(), occs)
	if len(errs) != 0 {
		t.Fatalf("unexpected operational errors: %+v", errs)
	}
	kinds := make(map[string]int)
	for _, s := range sigs {
		kinds[s.Kind]++
	}
	if kinds["deprecated"] != 2 || kinds["unlisted"] != 1 || kinds["abandoned"] != 2 {
		t.Fatalf("expected 2 deprecated, 1 unlisted, 2 abandoned; got %+v (%+v)", kinds, sigs)
	}
}

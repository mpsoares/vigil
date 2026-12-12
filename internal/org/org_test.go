package org

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mpsoares/vigil/internal/model"
)

func TestOrgRun_LocalReposDashboardAndHistoryTrends(t *testing.T) {
	reposDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(reposDir, "payments-api"), 0o755)
	_ = os.MkdirAll(filepath.Join(reposDir, "web-portal"), 0o755)

	outDir := filepath.Join(t.TempDir(), "org-out")
	histDir := filepath.Join(t.TempDir(), "history")

	// Pre-seed a previous history snapshot to verify delta & SVG trend chart generation
	_ = saveHistoryPoint(histDir, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), TrendPoint{
		Timestamp:     "2026-12-01T00:00:00Z",
		TotalRepos:    2,
		FailingRepos:  2,
		Critical:      3,
		High:          4,
		TotalFindings: 7,
	})

	scanner := func(_ context.Context, localDir string) (model.AssessmentReport, error) {
		name := filepath.Base(localDir)
		if name == "payments-api" {
			return model.AssessmentReport{
				Metadata:         model.ReportMetadata{TargetPath: localDir, ScanTimestamp: "2026-12-12T00:00:00Z"},
				AssessmentStatus: model.AssessmentComplete,
				PolicyStatus:     model.PolicyFail,
				Coverage:         model.CoverageSummary{Assessed: 1, Discovered: 1, CoveragePercent: 100},
				Metrics:          model.Metrics{BySeverity: model.SeverityCounts{Critical: 1, High: 2}, KnownExploitedFindings: 1},
				Findings:         []model.Finding{{Advisory: model.FindingAdvisory{ID: "GHSA-1"}}},
			}, nil
		}
		return model.AssessmentReport{
			Metadata:         model.ReportMetadata{TargetPath: localDir, ScanTimestamp: "2026-12-12T00:00:00Z"},
			AssessmentStatus: model.AssessmentComplete,
			PolicyStatus:     model.PolicyPass,
			Coverage:         model.CoverageSummary{Assessed: 1, Discovered: 1, CoveragePercent: 100},
			Findings:         []model.Finding{},
		}, nil
	}

	rep, err := Run(context.Background(), Options{
		ReposDir:   reposDir,
		OutputDir:  outDir,
		HistoryDir: histDir,
		Scanner:    scanner,
		Clock:      func() time.Time { return time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("org.Run failed: %v", err)
	}
	if rep.TotalRepos != 2 || rep.FailingRepos != 1 || rep.PassingRepos != 1 {
		t.Fatalf("unexpected repo counts: %+v", rep)
	}
	if rep.Delta == nil || rep.Delta.DeltaCritical != -2 || rep.Delta.DeltaFailingRepos != -1 {
		t.Fatalf("unexpected trend delta: %+v", rep.Delta)
	}
	if len(rep.History) != 2 {
		t.Fatalf("expected 2 history points, got %d", len(rep.History))
	}

	htmlBytes, err := os.ReadFile(filepath.Join(outDir, "index.html"))
	if err != nil {
		t.Fatalf("index.html not written: %v", err)
	}
	htmlStr := string(htmlBytes)
	if !strings.Contains(htmlStr, "payments-api") || !strings.Contains(htmlStr, "<svg") || !strings.Contains(htmlStr, "Trend vs. Previous Run") {
		t.Fatalf("dashboard HTML missing expected sections")
	}
	if _, err := os.Stat(filepath.Join(outDir, "org-summary.json")); err != nil {
		t.Fatalf("org-summary.json missing: %v", err)
	}
}

func TestDiscoverTargets_GitHubAndADOMocked(t *testing.T) {
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"name": "svc-billing", "clone_url": "https://example/svc-billing.git", "html_url": "https://example/svc-billing", "archived": false},
			{"name": "old-archived", "clone_url": "https://example/old.git", "archived": true},
		})
	}))
	defer ghSrv.Close()

	adoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"value": []map[string]any{
				{"name": "orders-api", "remoteUrl": "https://ado/orders.git", "webUrl": "https://ado/orders", "project": map[string]string{"name": "Core"}},
				{"name": "disabled-repo", "isDisabled": true, "project": map[string]string{"name": "Core"}},
			},
		})
	}))
	defer adoSrv.Close()

	targets, _, err := DiscoverTargets(context.Background(), Options{
		GitHubOrg:     "acme",
		GitHubAPIBase: ghSrv.URL,
		ADOOrg:        "acme-ado",
		ADOAPIBase:    adoSrv.URL,
	})
	if err != nil {
		t.Fatalf("DiscoverTargets failed: %v", err)
	}
	if len(targets) != 2 {
		t.Fatalf("expected 2 active repos (archived & disabled skipped), got %+v", targets)
	}
}

package tui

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

	tea "github.com/charmbracelet/bubbletea"

	"github.com/mpsoares/vigil/internal/advisory"
	"github.com/mpsoares/vigil/internal/cli"
	"github.com/mpsoares/vigil/internal/model"
)

func setupMockTUIEnv(t *testing.T) (string, cli.ScanDependencies) {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "package.json"), []byte(`{
  "name": "demo-app",
  "dependencies": { "prod-lib": "1.0.0" },
  "devDependencies": { "dev-tool": "2.0.0" }
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "package-lock.json"), []byte(`{
  "name": "demo-app",
  "lockfileVersion": 3,
  "packages": {
    "": { "dependencies": { "prod-lib": "1.0.0" }, "devDependencies": { "dev-tool": "2.0.0" } },
    "node_modules/prod-lib": { "version": "1.0.0" },
    "node_modules/dev-tool": { "version": "2.0.0", "dev": true }
  }
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Also include an unassessed .csproj to test Coverage tab
	if err := os.WriteFile(filepath.Join(root, "Unrestored.csproj"), []byte(`<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>`), 0o600); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
			var req struct {
				Queries []struct {
					Package struct {
						Name string `json:"name"`
					} `json:"package"`
				} `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]map[string]any, len(req.Queries))
			for i, q := range req.Queries {
				switch q.Package.Name {
				case "prod-lib":
					results[i] = map[string]any{"vulns": []map[string]string{{"id": "GHSA-PROD-CRIT"}, {"id": "GHSA-PROD-LOW-UNFIX"}}}
				case "dev-tool":
					results[i] = map[string]any{"vulns": []map[string]string{{"id": "GHSA-DEV-HIGH"}}}
				default:
					results[i] = map[string]any{"vulns": []map[string]string{}}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/vulns/GHSA-PROD-CRIT":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "GHSA-PROD-CRIT",
				"aliases":  []string{"CVE-2026-1111"},
				"summary":  "Critical production flaw",
				"severity": []map[string]string{{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
				"affected": []map[string]any{{
					"package": map[string]string{"ecosystem": "npm", "name": "prod-lib"},
					"ranges":  []map[string]any{{"type": "SEMVER", "events": []map[string]string{{"fixed": "1.2.0"}}}},
				}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/vulns/GHSA-PROD-LOW-UNFIX":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                "GHSA-PROD-LOW-UNFIX",
				"summary":           "Low unfixable issue",
				"database_specific": map[string]string{"severity": "LOW"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/vulns/GHSA-DEV-HIGH":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                "GHSA-DEV-HIGH",
				"summary":           "High dev issue",
				"database_specific": map[string]string{"severity": "HIGH"},
				"affected": []map[string]any{{
					"package": map[string]string{"ecosystem": "npm", "name": "dev-tool"},
					"ranges":  []map[string]any{{"type": "SEMVER", "events": []map[string]string{{"fixed": "2.1.0"}}}},
				}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	deps := cli.ScanDependencies{
		ProviderFactory: func(opts cli.Options, verboseLog func(string, ...any)) advisory.AdvisoryProvider {
			p := advisory.NewOSVProvider(5*time.Second, verboseLog)
			p.BaseURL = srv.URL + "/v1"
			p.RetryBaseDelay = time.Millisecond
			return p
		},
	}
	return root, deps
}

func sendKey(m Model, k tea.KeyMsg) (Model, tea.Cmd) {
	nm, cmd := m.Update(k)
	return nm.(Model), cmd
}

func TestTUI_Config_Scan_Filters_Detail_Coverage_And_Export(t *testing.T) {
	t.Setenv("VIGIL_NO_CACHE", "1")
	root, deps := setupMockTUIEnv(t)

	opts, err := cli.ParseArgs([]string{"tui", root, "--no-color"})
	if err != nil {
		t.Fatalf("ParseArgs tui failed: %v", err)
	}
	if !opts.RunTUI || opts.AutoRunTUI {
		t.Fatalf("expected RunTUI=true AutoRunTUI=false for 'tui' command, got %+v", opts)
	}

	m := NewModel(context.Background(), opts, deps)
	if m.screen != screenConfig {
		t.Fatalf("expected initial screenConfig, got %v", m.screen)
	}
	if !strings.Contains(m.View(), "Interactive Scan Configuration") {
		t.Errorf("expected config screen title in View()")
	}

	// Move down to Ecosystem field and cycle to npm, then back to all
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyDown})
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeySpace})
	if m.ecosystem != "nuget" {
		t.Errorf("expected ecosystem cycled to nuget, got %q", m.ecosystem)
	}
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyLeft})
	if m.ecosystem != "all" {
		t.Errorf("expected ecosystem cycled back to all, got %q", m.ecosystem)
	}

	// Trigger scan via Ctrl+S
	m, cmd := sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlS})
	if m.screen != screenScanning || cmd == nil {
		t.Fatalf("expected screenScanning and non-nil cmd, got screen=%v", m.screen)
	}

	// Execute scan synchronously by running ExecuteScan via buildOptions (simulating Bubble Tea async msg)
	scanOpts, err := m.buildOptions()
	if err != nil {
		t.Fatal(err)
	}
	outcome := cli.ExecuteScan(context.Background(), scanOpts, deps, nil)
	nm, _ := m.Update(scanCompletedMsg{outcome: outcome, elapsed: 25 * time.Millisecond})
	m = nm.(Model)

	if m.screen != screenResults {
		t.Fatalf("expected screenResults after scan completion, got %v", m.screen)
	}
	if len(m.filteredFindings) != 3 || len(m.packageGroups) != 2 {
		t.Fatalf("expected 3 findings and 2 package groups, got findings=%d pkgs=%d", len(m.filteredFindings), len(m.packageGroups))
	}

	// Verify package view renders both packages and coverage warning
	view := m.View()
	if !strings.Contains(view, "prod-lib") || !strings.Contains(view, "dev-tool") || !strings.Contains(view, "WARNING: 1/2") {
		t.Errorf("unexpected results view:\n%s", view)
	}

	// Press '4' (HIGH+) + 'p' (Prod-Only) + 'f' (Fixable-Only) -> only GHSA-PROD-CRIT remains!
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'4'}})
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'f'}})
	if len(m.filteredFindings) != 1 || m.filteredFindings[0].Advisory.ID != "GHSA-PROD-CRIT" {
		t.Fatalf("expected only GHSA-PROD-CRIT after HIGH+ & Prod & Fixable filters, got %+v", m.filteredFindings)
	}

	// Open Detail Inspector via Enter
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyEnter})
	if m.screen != screenDetail {
		t.Fatalf("expected screenDetail on Enter")
	}
	detailView := m.View()
	if !strings.Contains(detailView, "GHSA-PROD-CRIT") || !strings.Contains(detailView, "CVE-2026-1111") || !strings.Contains(detailView, ">= 1.2.0") {
		t.Errorf("detail view missing expected advisory metadata:\n%s", detailView)
	}
	// Back to results
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyEsc})
	if m.screen != screenResults {
		t.Fatalf("expected return to screenResults")
	}

	// Switch to Coverage tab ('v') and verify Unrestored.csproj appears
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'v'}})
	if m.tab != tabCoverage || !strings.Contains(m.View(), "Unrestored.csproj") {
		t.Errorf("expected Coverage tab listing Unrestored.csproj:\n%s", m.View())
	}
	// Toggle back to Findings tab
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'v'}})

	// Open Export modal ('e'), pick JSON format, set path to temp dir, export JSON atomically
	outFile := filepath.Join(t.TempDir(), "tui-export.json")
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'e'}})
	if m.screen != screenExport {
		t.Fatalf("expected screenExport")
	}
	m.exportFmtIdx = 2 // json
	m.exportPath = outFile
	m.exportFocus = 2
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyEnter})
	if m.screen != screenResults || m.exportErr != "" {
		t.Fatalf("export failed: screen=%v err=%q", m.screen, m.exportErr)
	}
	rawExport, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("exported file not written: %v", err)
	}
	var exportedReport model.AssessmentReport
	if err := json.Unmarshal(rawExport, &exportedReport); err != nil {
		t.Fatalf("exported JSON invalid: %v", err)
	}
	if len(exportedReport.Findings) != 1 || exportedReport.Findings[0].Advisory.ID != "GHSA-PROD-CRIT" {
		t.Errorf("exported report should reflect current filtered view (1 finding), got %d", len(exportedReport.Findings))
	}

	// Toggle Help overlay ('?') and dismiss ('?')
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
	if !m.showHelp || !strings.Contains(m.View(), "Interactive TUI Keybindings") {
		t.Errorf("expected help overlay")
	}
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
	if m.showHelp {
		t.Errorf("expected help overlay closed")
	}
}

func TestTUI_DetailView_ShowsIntroducedByChain(t *testing.T) {
	opts := cli.Options{Target: ".", Ecosystem: "all", Format: "table", FailOn: "high"}
	m := NewModel(context.Background(), opts, cli.ScanDependencies{})
	m.screen = screenDetail
	m.groupBy = "finding"
	m.width = 120
	m.height = 40
	m.filteredFindings = []model.Finding{
		{
			Package: model.FindingPackage{
				Ecosystem:       model.EcosystemNuGet,
				Name:            "VulnLeaf",
				ResolvedVersion: "0.4.1",
			},
			DependencyContext: model.FindingDependencyContext{Relationship: model.DepTransitive},
			DependencyPath:    []string{"OrdersApi.csproj", "DirectPkg@1.2.3", "VulnLeaf@0.4.1"},
			Locations: []model.FindingLocation{
				{
					ProjectPath:       "src/OrdersApi/OrdersApi.csproj",
					Context:           "net8.0",
					InventoryPath:     "src/OrdersApi/obj/project.assets.json",
					DependencyContext: model.DepTransitive,
					DependencyPath:    []string{"OrdersApi.csproj", "DirectPkg@1.2.3", "VulnLeaf@0.4.1"},
				},
			},
			Advisory: model.FindingAdvisory{ID: "GHSA-chain-1", Summary: "Transitive vuln"},
			Severity: model.SeverityInfo{Normalized: model.SeverityHigh},
		},
	}
	view := m.View()
	if !strings.Contains(view, "Introduced By: OrdersApi.csproj -> DirectPkg@1.2.3 -> VulnLeaf@0.4.1") {
		t.Errorf("expected detail view to display Introduced By chain, got:\n%s", view)
	}
}

func TestTUI_LicensesTab_And_DetailLicenseLine(t *testing.T) {
	opts := cli.Options{Target: ".", Ecosystem: "all", Format: "table", FailOn: "high", Licenses: true}
	m := NewModel(context.Background(), opts, cli.ScanDependencies{})
	m.screen = screenResults
	m.groupBy = "finding"
	m.width = 120
	m.height = 40
	m.outcome = cli.ScanOutcome{
		Report: model.AssessmentReport{
			AssessmentStatus: model.AssessmentComplete,
			PolicyStatus:     model.PolicyFail,
			Coverage:         model.CoverageSummary{Discovered: 1, Assessed: 1, CoveragePercent: 100},
			Licenses: &model.LicenseSummary{
				TotalPackages: 2,
				ByTier:        model.LicenseTierCounts{Permissive: 1, StrongCopyleft: 1},
				Packages: []model.LicenseInventoryItem{
					{Ecosystem: model.EcosystemNPM, Name: "gpl-pkg", ResolvedVersion: "1.0.0", License: "GPL-3.0", Tier: "strong-copyleft", Relationship: model.DepDirect, Projects: []string{"package.json"}},
					{Ecosystem: model.EcosystemNPM, Name: "mit-pkg", ResolvedVersion: "2.0.0", License: "MIT", Tier: "permissive", Relationship: model.DepTransitive, Projects: []string{"package.json"}},
				},
			},
		},
		AllActiveFindings: []model.Finding{
			{
				Package:           model.FindingPackage{Ecosystem: model.EcosystemNPM, Name: "gpl-pkg", ResolvedVersion: "1.0.0", License: "GPL-3.0", LicenseTier: "strong-copyleft"},
				DependencyContext: model.FindingDependencyContext{Relationship: model.DepDirect},
				Advisory:          model.FindingAdvisory{ID: "GHSA-lic-1", Summary: "Vuln in gpl-pkg"},
				Severity:          model.SeverityInfo{Normalized: model.SeverityHigh},
			},
		},
	}
	m.recomputeResultsView()

	// Check discrete License line in Finding Detail view
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyEnter})
	detail := m.View()
	if !strings.Contains(detail, "License:       GPL-3.0 (strong-copyleft)") {
		t.Errorf("expected Finding Detail to show discrete License line, got:\n%s", detail)
	}
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyEsc})

	// Press 'v' twice: Findings -> Coverage -> Licenses
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'v'}})
	if m.tab != tabCoverage {
		t.Fatalf("expected tabCoverage, got %v", m.tab)
	}
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'v'}})
	if m.tab != tabLicenses {
		t.Fatalf("expected tabLicenses, got %v", m.tab)
	}
	licView := m.View()
	if !strings.Contains(licView, "gpl-pkg") || !strings.Contains(licView, "mit-pkg") {
		t.Errorf("expected Licenses tab to show both packages:\n%s", licView)
	}

	// Press '2' to filter to Strong-Copyleft only -> only gpl-pkg remains
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'2'}})
	if len(m.visibleLicenseItems()) != 1 || m.visibleLicenseItems()[0].Name != "gpl-pkg" {
		t.Fatalf("expected only gpl-pkg after pressing '2' on Licenses tab, got %+v", m.visibleLicenseItems())
	}
}

func TestTUI_AllConfigOptions_RoundTrip_Scroll_And_LiveFilters(t *testing.T) {
	opts, err := cli.ParseArgs([]string{
		"tui", ".",
		"--config", "custom.yaml",
		"--cache-dir", "/tmp/vigil-cache",
		"--cache-ttl", "12h",
		"--baseline", "prev.json",
		"--fail-on-new-only",
		"--exclude-test-projects",
		"--quick-wins-only",
		"--filter-affects-policy",
		"--fail-on-license", "strong-copyleft,unknown",
		"--fail-on-unknown",
		"--fail-on-epss", "0.75",
		"--fail-on-unassessed",
		"--min-coverage", "95",
		"--min-epss", "0.2",
		"--timeout", "45",
		"--no-color",
	})
	if err != nil {
		t.Fatalf("ParseArgs failed: %v", err)
	}

	m := NewModel(context.Background(), opts, cli.ScanDependencies{})
	built, err := m.buildOptions()
	if err != nil {
		t.Fatalf("buildOptions failed: %v", err)
	}

	if built.ConfigPath != "custom.yaml" ||
		built.CacheDir != "/tmp/vigil-cache" ||
		built.CacheTTL != 12*time.Hour ||
		built.Baseline != "prev.json" ||
		!built.FailOnNewOnly ||
		!built.ExcludeTestProjects ||
		!built.QuickWinsOnly ||
		!built.FilterAffectsPolicy ||
		!built.Licenses ||
		len(built.FailOnLicense) != 2 ||
		!built.FailOnUnknown ||
		built.FailOnEPSS != 0.75 ||
		!built.FailOnUnassessed ||
		built.MinCoverage != 95 ||
		built.MinEPSS != 0.2 ||
		built.TimeoutSeconds != 45 {
		t.Fatalf("buildOptions did not preserve all CLI options: %+v", built)
	}

	// Verify scrollable config viewport on a compact 24-row terminal
	m.height = 24
	topView := m.View()
	if !strings.Contains(topView, "Scope & Discovery") || !strings.Contains(topView, "more option(s) below") {
		t.Errorf("expected section header and scroll-down indicator on 24-row terminal:\n%s", topView)
	}
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyPgDown})
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyPgDown})
	if m.cfgScroll == 0 {
		t.Errorf("expected cfgScroll to advance after PgDn")
	}

	// Verify validation catches invalid cache TTL and --fail-on-new-only without baseline
	m.cacheTTLInput = "notaduration"
	if _, err := m.buildOptions(); err == nil {
		t.Errorf("expected error for invalid cache TTL")
	}
	m.cacheTTLInput = "6h"
	m.baseline = ""
	if _, err := m.buildOptions(); err == nil {
		t.Errorf("expected error for Fail on New Only without Baseline Report")
	}

	// Verify live Results hotkeys 't' (Exclude Test Projects) and 'w' (Quick Wins Only)
	m2 := NewModel(context.Background(), cli.Options{Target: ".", Ecosystem: "all", Format: "table", FailOn: "high"}, cli.ScanDependencies{})
	m2.screen = screenResults
	m2.groupBy = "finding"
	m2.outcome = cli.ScanOutcome{
		AllActiveFindings: []model.Finding{
			{
				Package:     model.FindingPackage{Ecosystem: model.EcosystemNuGet, Name: "ProdPatch", ResolvedVersion: "1.0.0"},
				Advisory:    model.FindingAdvisory{ID: "GHSA-1"},
				Severity:    model.SeverityInfo{Normalized: model.SeverityHigh},
				IsFixable:   true,
				UpgradeType: "patch",
				TestOnly:    false,
			},
			{
				Package:     model.FindingPackage{Ecosystem: model.EcosystemNuGet, Name: "ProdMajor", ResolvedVersion: "1.0.0"},
				Advisory:    model.FindingAdvisory{ID: "GHSA-2"},
				Severity:    model.SeverityInfo{Normalized: model.SeverityHigh},
				IsFixable:   true,
				UpgradeType: "major",
				TestOnly:    false,
			},
			{
				Package:     model.FindingPackage{Ecosystem: model.EcosystemNuGet, Name: "TestOnlyPatch", ResolvedVersion: "1.0.0"},
				Advisory:    model.FindingAdvisory{ID: "GHSA-3"},
				Severity:    model.SeverityInfo{Normalized: model.SeverityHigh},
				IsFixable:   true,
				UpgradeType: "patch",
				TestOnly:    true,
			},
		},
	}
	m2.recomputeResultsView()
	if len(m2.filteredFindings) != 3 {
		t.Fatalf("expected 3 findings initially, got %d", len(m2.filteredFindings))
	}
	m2, _ = sendKey(m2, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'t'}})
	if len(m2.filteredFindings) != 2 {
		t.Fatalf("expected 2 findings after pressing 't' (exclude test projects), got %d", len(m2.filteredFindings))
	}
	m2, _ = sendKey(m2, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'w'}})
	if len(m2.filteredFindings) != 1 || m2.filteredFindings[0].Package.Name != "ProdPatch" {
		t.Fatalf("expected only ProdPatch after pressing 'w' (quick wins only), got %+v", m2.filteredFindings)
	}
}

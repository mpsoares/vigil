package tui

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/mpsoares/vigil/internal/cli"
	"github.com/mpsoares/vigil/internal/config"
	"github.com/mpsoares/vigil/internal/model"
)

func TestTUI_PreloadsVigilYAML_HandlesTargetError_And_SavesComments(t *testing.T) {
	repo := t.TempDir()
	cfgPath := filepath.Join(repo, ".vigil.yaml")
	initial := `# Keep this repository header
ecosystem: nuget
filters:
  exclude_test_projects: true
policy:
  fail_on: critical
`
	if err := os.WriteFile(cfgPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	opts, err := cli.ParseArgs([]string{"tui", repo, "--no-color", "--no-cache"})
	if err != nil {
		t.Fatal(err)
	}
	m := NewModel(context.Background(), opts, cli.ScanDependencies{})
	if m.ecosystem != "nuget" || m.failOn != "critical" || !m.excludeTestProjects {
		t.Fatalf("expected NewModel to preload .vigil.yaml, got eco=%q failOn=%q exclTest=%v", m.ecosystem, m.failOn, m.excludeTestProjects)
	}
	if !strings.Contains(m.View(), "Loaded config:") {
		t.Errorf("expected config screen to display loaded config path:\n%s", m.View())
	}

	// TargetError in scanCompletedMsg must return to screenConfig with configErr (NOT green results toast)
	nm, _ := m.Update(scanCompletedMsg{
		outcome: cli.ScanOutcome{TargetError: errors.New("corrupt baseline file")},
		elapsed: 5 * time.Millisecond,
	})
	m = nm.(Model)
	if m.screen != screenConfig || !strings.Contains(m.configErr, "corrupt baseline file") {
		t.Fatalf("expected TargetError to return to screenConfig with error, got screen=%v err=%q", m.screen, m.configErr)
	}

	// Ctrl+W -> y saves config while preserving YAML comments
	m.failOn = "medium"
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlW})
	if !m.confirmSaveCfg {
		t.Fatalf("expected save confirmation prompt on Ctrl+W")
	}
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "# Keep this repository header") {
		t.Errorf("expected comment preserved after Ctrl+W save:\n%s", string(raw))
	}
	loaded, err := config.LoadFile(cfgPath)
	if err != nil || loaded.Policy.FailOn != "medium" {
		t.Fatalf("expected fail_on=medium persisted, got cfg=%+v err=%v", loaded, err)
	}
}

func TestTUI_SuppressModal_AppendsRuleAndUpdatesResults(t *testing.T) {
	repo := t.TempDir()
	cfgPath := filepath.Join(repo, ".vigil.yaml")
	_ = os.WriteFile(cfgPath, []byte("# Preserve me\necosystem: npm\n"), 0o600)

	opts := cli.Options{Target: repo, Ecosystem: "npm", Format: "table", FailOn: "high", NoCache: true}
	m := NewModel(context.Background(), opts, cli.ScanDependencies{})
	m.screen = screenDetail
	m.groupBy = "finding"
	m.outcome = cli.ScanOutcome{
		AllActiveFindings: []model.Finding{{
			Package:  model.FindingPackage{Ecosystem: model.EcosystemNPM, Name: "lodash", ResolvedVersion: "4.17.20"},
			Advisory: model.FindingAdvisory{ID: "GHSA-sup-1", Aliases: []string{"CVE-2026-7777"}, Summary: "Test vuln"},
			Severity: model.SeverityInfo{Normalized: model.SeverityHigh},
		}},
	}
	m.recomputeResultsView()

	// Press 's' in Detail Inspector -> opens Suppress modal pre-populated with CVE-2026-7777
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'s'}})
	if m.screen != screenSuppress || m.suppressID != "CVE-2026-7777" || m.suppressPackage != "npm:lodash" {
		t.Fatalf("unexpected suppress modal state: screen=%v id=%q pkg=%q", m.screen, m.suppressID, m.suppressPackage)
	}

	// Fill reason and save
	m.suppressReason = "Mitigated in proxy"
	m.suppressAuthor = "dev@example.com"
	m.suppressFocus = 3
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyEnter})

	if m.screen != screenResults || len(m.filteredFindings) != 0 {
		t.Fatalf("expected finding suppressed immediately in results, screen=%v remaining=%d err=%q", m.screen, len(m.filteredFindings), m.suppressErr)
	}
	raw, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(raw), "# Preserve me") || !strings.Contains(string(raw), "CVE-2026-7777") {
		t.Errorf("expected comment preserved and CVE-2026-7777 written to .vigil.yaml:\n%s", string(raw))
	}
}

func TestTUI_ConfigTextField_IgnoresNullAndControlRunesOnCtrlS(t *testing.T) {
	opts := cli.Options{Target: ".", Ecosystem: "all", Format: "table", FailOn: "high", NoCache: true}
	m := NewModel(context.Background(), opts, cli.ScanDependencies{})
	m.screen = screenConfig
	m.cfgCursor = cfgMinCoverage

	// Simulate Windows console delivering bare modifier NUL ('\x00') or control rune before Ctrl+S
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'\x00'}})
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'\x13', '\x1b', '\x7f'}})
	if m.minCoverageInput != "" {
		t.Fatalf("expected control/NUL runes ignored in text field, got %q", m.minCoverageInput)
	}

	// Pressing Ctrl+S from writable Min Coverage field launches scan cleanly without parse error
	m, cmd := sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlS})
	if m.screen != screenScanning || cmd == nil || m.configErr != "" {
		t.Fatalf("expected clean transition to screenScanning on Ctrl+S, got screen=%v err=%q", m.screen, m.configErr)
	}

	// Verify printable runes still work normally
	var buf string
	if !appendPrintableRunes(&buf, []rune{'\x00', '8', '5', '\x07'}) || buf != "85" {
		t.Fatalf("expected appendPrintableRunes to keep only '85', got %q", buf)
	}
}

package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/mpsoares/vigil/internal/config"
	"github.com/mpsoares/vigil/internal/engine"
	"github.com/mpsoares/vigil/internal/model"
	"github.com/mpsoares/vigil/internal/render"
)

func (m *Model) resolveSaveConfigPath() string {
	if p := strings.TrimSpace(m.configPath); p != "" {
		return p
	}
	if p := strings.TrimSpace(m.loadedConfigPath); p != "" {
		return p
	}
	root := strings.TrimSpace(m.target)
	if root == "" {
		root = "."
	}
	if abs, err := filepath.Abs(root); err == nil {
		root = abs
	}
	if st, err := os.Stat(root); err == nil && !st.IsDir() {
		root = filepath.Dir(root)
	}
	return filepath.Join(root, ".vigil.yaml")
}

func (m *Model) saveConfigToFile() {
	opts, err := m.buildOptions()
	if err != nil {
		m.configErr = err.Error()
		return
	}
	exPkgs := make([]string, len(opts.ExcludePackages))
	for i, pe := range opts.ExcludePackages {
		exPkgs[i] = pe.Raw
	}
	timeout := opts.TimeoutSeconds
	cfg := config.File{
		Ecosystem:         opts.Ecosystem,
		Sources:           opts.Sources,
		Enrich:            opts.Enrichments,
		ExcludePaths:      opts.ExcludePaths,
		ExcludePackages:   exPkgs,
		ExcludeAdvisories: opts.ExcludeAdvisories,
		AllowRestore:      model.BoolPtr(opts.AllowRestore),
		Timeout:           &timeout,
		Baseline:          opts.Baseline,
		Filters: config.FilterConfig{
			MinSeverity:         string(opts.MinSeverity),
			ProdOnly:            model.BoolPtr(opts.ProdOnly),
			ExcludeTestProjects: model.BoolPtr(opts.ExcludeTestProjects),
			QuickWinsOnly:       model.BoolPtr(opts.QuickWinsOnly),
			DirectOnly:          model.BoolPtr(opts.DirectOnly),
			ExcludeOptional:     model.BoolPtr(opts.ExcludeOptional),
			FixableOnly:         model.BoolPtr(opts.FixableOnly),
			UnfixableOnly:       model.BoolPtr(opts.UnfixableOnly),
			KEVOnly:             model.BoolPtr(opts.KEVOnly),
			GroupBy:             opts.GroupBy,
			Sort:                opts.Sort,
		},
		Policy: config.PolicyConfig{
			FailOn:              opts.FailOn,
			FailOnUnknown:       model.BoolPtr(opts.FailOnUnknown),
			FailOnFixableOnly:   model.BoolPtr(opts.FailOnFixableOnly),
			FailOnKEV:           model.BoolPtr(opts.FailOnKEV),
			IgnoreDevInPolicy:   model.BoolPtr(opts.IgnoreDevInPolicy),
			FailOnUnassessed:    model.BoolPtr(opts.FailOnUnassessed),
			FilterAffectsPolicy: model.BoolPtr(opts.FilterAffectsPolicy),
			FailOnNewOnly:       model.BoolPtr(opts.FailOnNewOnly),
		},
		Licenses: config.LicenseConfig{
			Enabled: model.BoolPtr(opts.Licenses),
			FailOn:  opts.FailOnLicense,
		},
	}
	if opts.MinEPSS > 0 {
		v := opts.MinEPSS
		cfg.Filters.MinEPSS = &v
	}
	if opts.FailOnEPSS > 0 {
		v := opts.FailOnEPSS
		cfg.Policy.FailOnEPSS = &v
	}
	if opts.MinCoverage > 0 {
		v := opts.MinCoverage
		cfg.Policy.MinCoverage = &v
	}

	dest := m.resolveSaveConfigPath()
	if err := config.SaveConfigPreservingComments(dest, cfg); err != nil {
		m.configErr = err.Error()
		return
	}
	m.loadedConfigPath = dest
	m.configErr = ""
	m.saveCfgNotice = fmt.Sprintf("Saved configuration to %s (comments preserved)", dest)
}

func (m *Model) openSuppressModal() bool {
	var targetFinding *model.Finding
	switch m.groupBy {
	case "package":
		if m.cursor < len(m.packageGroups) && len(m.packageGroups[m.cursor].Findings) > 0 {
			f := m.packageGroups[m.cursor].Findings[0]
			targetFinding = &f
		}
	case "finding":
		if m.cursor < len(m.filteredFindings) {
			f := m.filteredFindings[m.cursor]
			targetFinding = &f
		}
	}
	if targetFinding == nil {
		return false
	}
	id := targetFinding.Advisory.ID
	for _, al := range targetFinding.Advisory.Aliases {
		if strings.HasPrefix(strings.ToUpper(al), "CVE-") {
			id = al
			break
		}
	}
	m.suppressID = id
	m.suppressPackage = fmt.Sprintf("%s:%s", strings.ToLower(string(targetFinding.Package.Ecosystem)), targetFinding.Package.Name)
	m.suppressReason = ""
	m.suppressAuthor = ""
	m.suppressExpires = time.Now().UTC().AddDate(0, 1, 0).Format("2006-01-02")
	m.suppressFocus = 0
	m.suppressErr = ""
	return true
}

func (m Model) updateSuppress(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	textPtr := func(idx int) *string {
		switch idx {
		case 0:
			return &m.suppressReason
		case 1:
			return &m.suppressAuthor
		case 2:
			return &m.suppressExpires
		default:
			return nil
		}
	}

	if ptr := textPtr(m.suppressFocus); ptr != nil {
		switch msg.Type {
		case tea.KeyEsc:
			m.screen = screenDetail
			return m, nil
		case tea.KeyUp, tea.KeyShiftTab:
			m.suppressFocus = (m.suppressFocus + 3) % 4
			return m, nil
		case tea.KeyDown, tea.KeyTab, tea.KeyEnter:
			m.suppressFocus = (m.suppressFocus + 1) % 4
			return m, nil
		case tea.KeyBackspace:
			r := []rune(*ptr)
			if len(r) > 0 {
				*ptr = string(r[:len(r)-1])
			}
			return m, nil
		case tea.KeyCtrlU:
			*ptr = ""
			return m, nil
		case tea.KeySpace:
			*ptr += " "
			return m, nil
		case tea.KeyRunes:
			if !msg.Alt {
				appendPrintableRunes(ptr, msg.Runes)
			}
			return m, nil
		}
		return m, nil
	}

	// Focus == 3 (Save button)
	switch msg.String() {
	case "esc", "q":
		m.screen = screenDetail
	case "up", "k", "shift+tab":
		m.suppressFocus = 2
	case "down", "j", "tab":
		m.suppressFocus = 0
	case "enter", " ":
		m.performSuppress()
	}
	return m, nil
}

func (m *Model) performSuppress() {
	rule := config.SuppressionRule{
		ID:      strings.TrimSpace(m.suppressID),
		Package: strings.TrimSpace(m.suppressPackage),
		Reason:  strings.TrimSpace(m.suppressReason),
		Author:  strings.TrimSpace(m.suppressAuthor),
		Expires: strings.TrimSpace(m.suppressExpires),
	}
	dest := m.resolveSaveConfigPath()
	if err := config.AppendSuppression(dest, rule); err != nil {
		m.suppressErr = err.Error()
		return
	}
	m.loadedConfigPath = dest

	// Immediately reflect the new suppression in-memory so the finding moves out of active list.
	active, suppressed, _ := engine.ApplySuppressions(m.outcome.AllActiveFindings, []config.SuppressionRule{rule}, time.Now().UTC())
	m.outcome.AllActiveFindings = active
	m.outcome.Report.SuppressedFindings = append(m.outcome.Report.SuppressedFindings, suppressed...)
	m.recomputeResultsView()

	m.suppressErr = ""
	m.statusToast = fmt.Sprintf("Suppressed %s (%s) until %s in %s", rule.ID, rule.Package, rule.Expires, dest)
	m.statusToastIsErr = false
	m.screen = screenResults
}

func (m Model) viewSuppress() string {
	var form strings.Builder
	dest := m.resolveSaveConfigPath()
	form.WriteString(m.theme.title.Render("Suppress Finding in .vigil.yaml") + "\n")
	form.WriteString(m.theme.dim.Render("Target file: "+render.SanitizeTerminalText(dest)+" (existing comments preserved)") + "\n\n")
	form.WriteString(fmt.Sprintf("  %-14s %s\n", "Advisory ID:", m.theme.accent.Render(m.suppressID)))
	form.WriteString(fmt.Sprintf("  %-14s %s\n\n", "Package:", render.SanitizeTerminalText(m.suppressPackage)))

	fields := []struct {
		idx   int
		label string
		val   string
		hint  string
	}{
		{0, "Reason:", m.suppressReason, "required (e.g. Mitigated by WAF; JIRA-123)"},
		{1, "Author:", m.suppressAuthor, "optional (e.g. alice@example.com)"},
		{2, "Expires:", m.suppressExpires, "required YYYY-MM-DD"},
	}
	for _, f := range fields {
		v := f.val
		if m.suppressFocus == f.idx {
			v = "[" + f.val + "█]"
		} else if v == "" {
			v = m.theme.dim.Render("(empty)")
		}
		line := fmt.Sprintf("%-14s %-34s  %s", f.label, v, m.theme.dim.Render(f.hint))
		if m.suppressFocus == f.idx {
			form.WriteString(m.theme.activeRow.Render("▶ "+line) + "\n")
		} else {
			form.WriteString("  " + line + "\n")
		}
	}

	form.WriteString("\n")
	btn := m.theme.button.Render("Save Suppression to .vigil.yaml")
	if m.suppressFocus == 3 {
		btn = m.theme.buttonFocus.Render("Save Suppression to .vigil.yaml (Enter)")
	}
	form.WriteString("  " + btn + "\n")

	if m.suppressErr != "" {
		form.WriteString("\n" + m.theme.err.Render("Error: "+m.suppressErr) + "\n")
	}
	return m.theme.box.Render(form.String()) + "\n" + m.theme.dim.Render("↑/↓/Tab move • Enter confirm • Esc cancel") + "\n"
}

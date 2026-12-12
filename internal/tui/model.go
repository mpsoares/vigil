package tui

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/mpsoares/vigil/internal/cli"
	"github.com/mpsoares/vigil/internal/engine"
	"github.com/mpsoares/vigil/internal/model"
	"github.com/mpsoares/vigil/internal/render"
	"github.com/mpsoares/vigil/internal/version"
)

type screen int

const (
	screenConfig screen = iota
	screenScanning
	screenResults
	screenDetail
	screenExport
)

type resultsTab int

const (
	tabFindings resultsTab = iota
	tabCoverage
	tabLicenses
)

// Config field indices
const (
	cfgTarget = iota
	cfgEcosystem
	cfgSources
	cfgEnrich
	cfgMinSeverity
	cfgFixableOnly
	cfgProdOnly
	cfgDirectOnly
	cfgExcludeOptional
	cfgAllowRestore
	cfgLicenses
	cfgGroupBy
	cfgFailOn
	cfgFailOnKEV
	cfgIgnoreDevPolicy
	cfgFailOnFixable
	cfgExcludePaths
	cfgExcludePackages
	cfgExcludeAdvisories
	cfgRunButton
	cfgFieldCount
)

type scanCompletedMsg struct {
	outcome cli.ScanOutcome
	elapsed time.Duration
}

type tickSpinnerMsg time.Time

var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// Model implements tea.Model for the interactive vigil TUI.
type Model struct {
	ctx        context.Context
	deps       cli.ScanDependencies
	theme      theme
	screen     screen
	width      int
	height     int
	showHelp   bool
	hasScanned bool

	// Config form state
	cfgCursor      int
	target         string
	ecosystem      string
	sources        string
	enrich         string
	minSeverity    model.SeverityLevel
	fixableOnly    bool
	unfixableOnly  bool
	kevOnly        bool
	minEPSS        float64
	prodOnly       bool
	directOnly     bool
	excludeOpt     bool
	allowRestore   bool
	licenses       bool
	failOnLicense  []string
	groupBy        string
	sortMode       string
	failOn         string
	failOnUnknown  bool
	failOnKEV      bool
	failOnEPSS     float64
	ignoreDevPol   bool
	failOnFixable  bool
	failOnUnass    bool
	minCoverage    float64
	timeoutSeconds int
	excludePaths   string
	excludePkgs    string
	excludeAdvs    string
	configErr      string

	// Scanning state
	spinnerIdx  int
	scanCancel  context.CancelFunc
	scanStarted time.Time

	// Scan results & live interactive view state
	outcome           cli.ScanOutcome
	filteredFindings  []model.Finding
	filteredMetrics   model.Metrics
	packageGroups     []render.PackageGroup
	projectGroups     []render.ProjectGroup
	tab               resultsTab
	coverageGapsOnly  bool
	licenseTierFilter string // "" | strong-copyleft | weak-copyleft | unknown | permissive
	searchActive      bool
	searchQuery       string
	cursor            int
	scroll            int
	detailScroll      int
	statusToast       string
	statusToastIsErr  bool

	// Export modal state
	exportFormats []string
	exportFmtIdx  int
	exportPath    string
	exportFocus   int // 0 = format, 1 = path, 2 = save button
	exportErr     string
}

// NewModel constructs an interactive TUI model pre-populated from CLI options.
func NewModel(ctx context.Context, opts cli.Options, deps cli.ScanDependencies) Model {
	if ctx == nil {
		ctx = context.Background()
	}
	groupBy := opts.GroupBy
	if groupBy == "" {
		groupBy = "package"
	}
	sortMode := opts.Sort
	if sortMode == "" {
		sortMode = "cvss"
	}
	exPkgs := make([]string, len(opts.ExcludePackages))
	for i, pe := range opts.ExcludePackages {
		exPkgs[i] = pe.Raw
	}

	sourcesStr := "osv"
	if len(opts.Sources) > 0 {
		sourcesStr = strings.Join(opts.Sources, ",")
	}
	enrichStr := "none"
	if len(opts.Enrichments) > 0 {
		enrichStr = strings.Join(opts.Enrichments, ",")
	}

	target := opts.Target
	if abs, err := filepath.Abs(target); err == nil {
		target = abs
	}

	m := Model{
		ctx:            ctx,
		deps:           deps,
		theme:          newTheme(opts.NoColor),
		screen:         screenConfig,
		width:          120,
		height:         34,
		target:         target,
		ecosystem:      opts.Ecosystem,
		sources:        sourcesStr,
		enrich:         enrichStr,
		minSeverity:    opts.MinSeverity,
		fixableOnly:    opts.FixableOnly,
		unfixableOnly:  opts.UnfixableOnly,
		kevOnly:        opts.KEVOnly,
		minEPSS:        opts.MinEPSS,
		prodOnly:       opts.ProdOnly,
		directOnly:     opts.DirectOnly,
		excludeOpt:     opts.ExcludeOptional,
		allowRestore:   opts.AllowRestore,
		licenses:       opts.Licenses,
		failOnLicense:  append([]string(nil), opts.FailOnLicense...),
		groupBy:        groupBy,
		sortMode:       sortMode,
		failOn:         opts.FailOn,
		failOnUnknown:  opts.FailOnUnknown,
		failOnKEV:      opts.FailOnKEV,
		failOnEPSS:     opts.FailOnEPSS,
		ignoreDevPol:   opts.IgnoreDevInPolicy,
		failOnFixable:  opts.FailOnFixableOnly,
		failOnUnass:    opts.FailOnUnassessed,
		minCoverage:    opts.MinCoverage,
		timeoutSeconds: opts.TimeoutSeconds,
		excludePaths:   strings.Join(opts.ExcludePaths, ","),
		excludePkgs:    strings.Join(exPkgs, ","),
		excludeAdvs:    strings.Join(opts.ExcludeAdvisories, ","),
		exportFormats:  []string{"action-md", "html", "json", "markdown", "sarif", "csv", "cyclonedx-json", "table"},
		exportPath:     "vigil-report.md",
	}
	if opts.AutoRunTUI {
		m.screen = screenScanning
	}
	return m
}

// NewHandler returns a cli.ScanHandler that launches the interactive Bubble Tea TUI.
func NewHandler(deps cli.ScanDependencies) cli.ScanHandler {
	return func(ctx context.Context, opts cli.Options, _ io.Writer, stderr io.Writer) int {
		m := NewModel(ctx, opts, deps)
		p := tea.NewProgram(m, tea.WithAltScreen())
		finalModel, err := p.Run()
		if err != nil {
			fmt.Fprintf(stderr, "error: TUI exited with error: %v\n", err)
			return model.ExitOperationalError
		}
		fm, ok := finalModel.(Model)
		if !ok || !fm.hasScanned {
			return model.ExitOK
		}
		return model.ComputeExitCode(fm.outcome.Report.AssessmentStatus, fm.outcome.Report.PolicyStatus)
	}
}

func (m Model) Init() tea.Cmd {
	if m.screen == screenScanning {
		return tea.Batch(m.startScanCmd(), tickSpinnerCmd())
	}
	return nil
}

func tickSpinnerCmd() tea.Cmd {
	return tea.Tick(90*time.Millisecond, func(t time.Time) tea.Msg {
		return tickSpinnerMsg(t)
	})
}

func (m *Model) buildOptions() (cli.Options, error) {
	target := strings.TrimSpace(m.target)
	if target == "" {
		return cli.Options{}, fmt.Errorf("target path cannot be empty")
	}

	var exPaths []string
	for _, p := range strings.Split(m.excludePaths, ",") {
		if t := strings.TrimSpace(p); t != "" {
			exPaths = append(exPaths, t)
		}
	}

	var exPkgs []cli.PackageExclusion
	for _, raw := range strings.Split(m.excludePkgs, ",") {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		idx := strings.IndexByte(t, ':')
		if idx <= 0 || idx == len(t)-1 {
			return cli.Options{}, fmt.Errorf("invalid exclude-package %q (use npm:pkg or nuget:Pkg*)", t)
		}
		ecoRaw := strings.ToLower(strings.TrimSpace(t[:idx]))
		pat := strings.TrimSpace(t[idx+1:])
		var eco model.Ecosystem
		switch ecoRaw {
		case "npm":
			eco = model.EcosystemNPM
		case "nuget":
			eco = model.EcosystemNuGet
		default:
			return cli.Options{}, fmt.Errorf("invalid exclude-package ecosystem %q (use npm or nuget)", ecoRaw)
		}
		exPkgs = append(exPkgs, cli.PackageExclusion{Raw: t, Ecosystem: eco, Pattern: pat})
	}

	var exAdvs []string
	for _, a := range strings.Split(m.excludeAdvs, ",") {
		if t := strings.TrimSpace(a); t != "" {
			exAdvs = append(exAdvs, t)
		}
	}

	timeout := m.timeoutSeconds
	if timeout <= 0 {
		timeout = 30
	}

	var sources []string
	for _, s := range strings.Split(m.sources, ",") {
		if t := strings.TrimSpace(s); t != "" {
			sources = append(sources, t)
		}
	}
	if len(sources) == 0 {
		sources = []string{"osv"}
	}

	var enrichments []string
	if strings.ToLower(strings.TrimSpace(m.enrich)) != "none" && strings.TrimSpace(m.enrich) != "" {
		for _, e := range strings.Split(m.enrich, ",") {
			t := strings.ToLower(strings.TrimSpace(e))
			if t == "kev" || t == "epss" {
				enrichments = append(enrichments, t)
			} else if t == "all" {
				enrichments = []string{"kev", "epss"}
				break
			}
		}
	}
	if m.kevOnly || m.failOnKEV {
		if !containsStr(enrichments, "kev") {
			enrichments = append(enrichments, "kev")
		}
	}
	if m.minEPSS > 0 || m.failOnEPSS > 0 || m.sortMode == "epss" {
		if !containsStr(enrichments, "epss") {
			enrichments = append(enrichments, "epss")
		}
	}

	return cli.Options{
		Target:            target,
		Ecosystem:         m.ecosystem,
		Sources:           sources,
		Enrichments:       enrichments,
		Format:            "table",
		FailOn:            m.failOn,
		FailOnUnknown:     m.failOnUnknown,
		FailOnFixableOnly: m.failOnFixable,
		FailOnKEV:         m.failOnKEV,
		FailOnEPSS:        m.failOnEPSS,
		IgnoreDevInPolicy: m.ignoreDevPol,
		FailOnUnassessed:  m.failOnUnass,
		MinCoverage:       m.minCoverage,
		MinSeverity:       m.minSeverity,
		FixableOnly:       m.fixableOnly,
		UnfixableOnly:     m.unfixableOnly,
		KEVOnly:           m.kevOnly,
		MinEPSS:           m.minEPSS,
		ProdOnly:          m.prodOnly,
		ExcludeOptional:   m.excludeOpt,
		DirectOnly:        m.directOnly,
		ExcludeAdvisories: exAdvs,
		GroupBy:           m.groupBy,
		Sort:              m.sortMode,
		ExcludePaths:      exPaths,
		ExcludePackages:   exPkgs,
		AllowRestore:      m.allowRestore,
		Licenses:          m.licenses,
		FailOnLicense:     append([]string(nil), m.failOnLicense...),
		TimeoutSeconds:    timeout,
		NoColor:           m.theme.noColor,
	}, nil
}

func (m *Model) startScanCmd() tea.Cmd {
	opts, err := m.buildOptions()
	if err != nil {
		m.configErr = err.Error()
		m.screen = screenConfig
		return nil
	}
	m.configErr = ""
	m.scanStarted = time.Now()

	scanCtx, cancel := context.WithCancel(m.ctx)
	m.scanCancel = cancel
	deps := m.deps

	return func() tea.Msg {
		defer cancel()
		start := time.Now()
		outcome := cli.ExecuteScan(scanCtx, opts, deps, nil)
		return scanCompletedMsg{outcome: outcome, elapsed: time.Since(start)}
	}
}

func (m *Model) recomputeResultsView() {
	filtered := engine.FilterFindings(m.outcome.AllActiveFindings, engine.FilterOptions{
		MinSeverity:     m.minSeverity,
		FixableOnly:     m.fixableOnly,
		UnfixableOnly:   m.unfixableOnly,
		KEVOnly:         m.kevOnly,
		MinEPSS:         m.minEPSS,
		ProdOnly:        m.prodOnly,
		ExcludeOptional: m.excludeOpt,
		DirectOnly:      m.directOnly,
	})

	q := strings.ToLower(strings.TrimSpace(m.searchQuery))
	if q != "" {
		matched := make([]model.Finding, 0, len(filtered))
		for _, f := range filtered {
			if findingMatchesSearch(f, q) {
				matched = append(matched, f)
			}
		}
		filtered = matched
	}

	engine.SortFindings(filtered, m.sortMode)
	m.filteredFindings = filtered
	m.filteredMetrics = engine.ComputeMetrics(filtered, len(m.outcome.AllActiveFindings))
	m.packageGroups = render.GroupFindingsByPackage(filtered, m.sortMode)
	m.projectGroups = render.GroupFindingsByProject(filtered, m.sortMode)

	// Keep report findings/metrics synced for export
	m.outcome.Report.Findings = filtered
	m.outcome.Report.Metrics = m.filteredMetrics

	m.clampCursor()
}

func findingMatchesSearch(f model.Finding, q string) bool {
	if strings.Contains(strings.ToLower(f.Package.Name), q) ||
		strings.Contains(strings.ToLower(f.Package.ResolvedVersion), q) ||
		strings.Contains(strings.ToLower(f.Package.LocalAlias), q) ||
		strings.Contains(strings.ToLower(f.Advisory.ID), q) ||
		strings.Contains(strings.ToLower(f.Advisory.Summary), q) {
		return true
	}
	for _, al := range f.Advisory.Aliases {
		if strings.Contains(strings.ToLower(al), q) {
			return true
		}
	}
	for _, loc := range f.Locations {
		if strings.Contains(strings.ToLower(loc.ProjectPath), q) || strings.Contains(strings.ToLower(loc.Context), q) {
			return true
		}
	}
	return false
}

func (m *Model) activeRowCount() int {
	if m.tab == tabCoverage {
		return len(m.visibleCoverageItems())
	}
	if m.tab == tabLicenses {
		return len(m.visibleLicenseItems())
	}
	switch m.groupBy {
	case "package":
		return len(m.packageGroups)
	case "project":
		return len(m.projectGroups)
	default:
		return len(m.filteredFindings)
	}
}

func (m *Model) visibleLicenseItems() []model.LicenseInventoryItem {
	if m.outcome.Report.Licenses == nil {
		return nil
	}
	items := m.outcome.Report.Licenses.Packages
	q := strings.ToLower(strings.TrimSpace(m.searchQuery))
	out := make([]model.LicenseInventoryItem, 0, len(items))
	for _, it := range items {
		if m.licenseTierFilter != "" && it.Tier != m.licenseTierFilter {
			continue
		}
		if m.prodOnly && it.IsDev != nil && *it.IsDev {
			continue
		}
		if m.directOnly && it.Relationship != model.DepDirect {
			continue
		}
		if q != "" &&
			!strings.Contains(strings.ToLower(it.Name), q) &&
			!strings.Contains(strings.ToLower(it.ResolvedVersion), q) &&
			!strings.Contains(strings.ToLower(it.License), q) &&
			!strings.Contains(strings.ToLower(it.Tier), q) {
			continue
		}
		out = append(out, it)
	}
	return out
}

func (m *Model) visibleCoverageItems() []model.CoverageItem {
	items := m.outcome.Report.Coverage.Items
	q := strings.ToLower(strings.TrimSpace(m.searchQuery))
	out := make([]model.CoverageItem, 0, len(items))
	for _, it := range items {
		if m.coverageGapsOnly && it.Status == model.CoverageAssessed {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(it.ProjectPath), q) &&
			!strings.Contains(strings.ToLower(string(it.Status)), q) &&
			!strings.Contains(strings.ToLower(it.Reason), q) {
			continue
		}
		out = append(out, it)
	}
	return out
}

func (m *Model) viewportRows() int {
	rows := m.height - 14
	if rows < 5 {
		rows = 5
	}
	return rows
}

func (m *Model) clampCursor() {
	n := m.activeRowCount()
	if n == 0 {
		m.cursor = 0
		m.scroll = 0
		return
	}
	if m.cursor >= n {
		m.cursor = n - 1
	}
	if m.cursor < 0 {
		m.cursor = 0
	}
	vp := m.viewportRows()
	if m.cursor < m.scroll {
		m.scroll = m.cursor
	} else if m.cursor >= m.scroll+vp {
		m.scroll = m.cursor - vp + 1
	}
	if m.scroll < 0 {
		m.scroll = 0
	}
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		m.clampCursor()
		return m, nil

	case tickSpinnerMsg:
		if m.screen == screenScanning {
			m.spinnerIdx = (m.spinnerIdx + 1) % len(spinnerFrames)
			return m, tickSpinnerCmd()
		}
		return m, nil

	case scanCompletedMsg:
		m.outcome = msg.outcome
		m.hasScanned = true
		m.scanCancel = nil
		m.screen = screenResults
		m.tab = tabFindings
		m.cursor = 0
		m.scroll = 0
		m.statusToast = fmt.Sprintf("Scan finished in %s (%d findings across %d packages)",
			msg.elapsed.Round(time.Millisecond), len(msg.outcome.AllActiveFindings), msg.outcome.Report.Metrics.AffectedPackageVersions)
		m.statusToastIsErr = false
		m.recomputeResultsView()
		return m, nil

	case tea.KeyMsg:
		if msg.String() == "ctrl+c" {
			if m.scanCancel != nil {
				m.scanCancel()
			}
			return m, tea.Quit
		}
		if m.showHelp {
			if msg.String() == "?" || msg.String() == "esc" || msg.String() == "q" || msg.String() == "enter" {
				m.showHelp = false
			}
			return m, nil
		}

		switch m.screen {
		case screenConfig:
			return m.updateConfig(msg)
		case screenScanning:
			if msg.String() == "esc" || msg.String() == "q" {
				if m.scanCancel != nil {
					m.scanCancel()
				}
				m.screen = screenConfig
				m.configErr = "Scan cancelled by user."
			}
			return m, nil
		case screenResults:
			return m.updateResults(msg)
		case screenDetail:
			return m.updateDetail(msg)
		case screenExport:
			return m.updateExport(msg)
		}
	}

	return m, nil
}

func (m Model) isConfigTextField(idx int) bool {
	return idx == cfgTarget || idx == cfgSources || idx == cfgExcludePaths || idx == cfgExcludePackages || idx == cfgExcludeAdvisories
}

func (m *Model) configTextFieldPtr(idx int) *string {
	switch idx {
	case cfgTarget:
		return &m.target
	case cfgSources:
		return &m.sources
	case cfgExcludePaths:
		return &m.excludePaths
	case cfgExcludePackages:
		return &m.excludePkgs
	case cfgExcludeAdvisories:
		return &m.excludeAdvs
	default:
		return nil
	}
}

func (m Model) updateConfig(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()

	// Ctrl+S launches scan from any config field
	if key == "ctrl+s" || key == "ctrl+r" {
		m.screen = screenScanning
		cmd := m.startScanCmd()
		if m.screen == screenScanning {
			return m, tea.Batch(cmd, tickSpinnerCmd())
		}
		return m, nil
	}

	if m.isConfigTextField(m.cfgCursor) {
		ptr := m.configTextFieldPtr(m.cfgCursor)
		switch msg.Type {
		case tea.KeyUp:
			m.cfgCursor = (m.cfgCursor - 1 + cfgFieldCount) % cfgFieldCount
			return m, nil
		case tea.KeyDown, tea.KeyTab:
			m.cfgCursor = (m.cfgCursor + 1) % cfgFieldCount
			return m, nil
		case tea.KeyShiftTab:
			m.cfgCursor = (m.cfgCursor - 1 + cfgFieldCount) % cfgFieldCount
			return m, nil
		case tea.KeyEnter:
			m.cfgCursor = (m.cfgCursor + 1) % cfgFieldCount
			return m, nil
		case tea.KeyBackspace:
			runes := []rune(*ptr)
			if len(runes) > 0 {
				*ptr = string(runes[:len(runes)-1])
			}
			return m, nil
		case tea.KeyCtrlU:
			*ptr = ""
			return m, nil
		case tea.KeyEsc:
			if m.hasScanned {
				m.screen = screenResults
				return m, nil
			}
			return m, tea.Quit
		case tea.KeyRunes, tea.KeySpace:
			*ptr += string(msg.Runes)
			if msg.Type == tea.KeySpace {
				*ptr += " "
			}
			return m, nil
		}
		return m, nil
	}

	// Non-text fields
	switch key {
	case "q":
		return m, tea.Quit
	case "esc":
		if m.hasScanned {
			m.screen = screenResults
			return m, nil
		}
		return m, tea.Quit
	case "?":
		m.showHelp = true
		return m, nil
	case "up", "k", "shift+tab":
		m.cfgCursor = (m.cfgCursor - 1 + cfgFieldCount) % cfgFieldCount
	case "down", "j", "tab":
		m.cfgCursor = (m.cfgCursor + 1) % cfgFieldCount
	case "s":
		m.screen = screenScanning
		cmd := m.startScanCmd()
		if m.screen == screenScanning {
			return m, tea.Batch(cmd, tickSpinnerCmd())
		}
	case " ", "right", "l", "enter":
		if m.cfgCursor == cfgRunButton {
			m.screen = screenScanning
			cmd := m.startScanCmd()
			if m.screen == screenScanning {
				return m, tea.Batch(cmd, tickSpinnerCmd())
			}
			return m, nil
		}
		m.cycleConfigField(1)
	case "left", "h":
		m.cycleConfigField(-1)
	}
	return m, nil
}

func (m *Model) cycleConfigField(dir int) {
	switch m.cfgCursor {
	case cfgEcosystem:
		m.ecosystem = cycleString(m.ecosystem, []string{"all", "nuget", "npm"}, dir)
	case cfgEnrich:
		m.enrich = cycleString(m.enrich, []string{"none", "kev", "epss", "kev,epss"}, dir)
	case cfgMinSeverity:
		vals := []string{"", "low", "medium", "high", "critical"}
		m.minSeverity = model.SeverityLevel(cycleString(string(m.minSeverity), vals, dir))
	case cfgFixableOnly:
		m.fixableOnly = !m.fixableOnly
		if m.fixableOnly {
			m.unfixableOnly = false
		}
	case cfgProdOnly:
		m.prodOnly = !m.prodOnly
	case cfgDirectOnly:
		m.directOnly = !m.directOnly
	case cfgExcludeOptional:
		m.excludeOpt = !m.excludeOpt
	case cfgAllowRestore:
		m.allowRestore = !m.allowRestore
	case cfgLicenses:
		m.licenses = !m.licenses
	case cfgGroupBy:
		m.groupBy = cycleString(m.groupBy, []string{"package", "finding", "project"}, dir)
	case cfgFailOn:
		m.failOn = cycleString(m.failOn, []string{"high", "critical", "medium", "low", "none"}, dir)
	case cfgFailOnKEV:
		m.failOnKEV = !m.failOnKEV
	case cfgIgnoreDevPolicy:
		m.ignoreDevPol = !m.ignoreDevPol
	case cfgFailOnFixable:
		m.failOnFixable = !m.failOnFixable
	}
}

func (m Model) updateResults(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.searchActive {
		switch msg.Type {
		case tea.KeyEsc, tea.KeyEnter:
			m.searchActive = false
			return m, nil
		case tea.KeyBackspace:
			runes := []rune(m.searchQuery)
			if len(runes) > 0 {
				m.searchQuery = string(runes[:len(runes)-1])
				m.recomputeResultsView()
			}
			return m, nil
		case tea.KeyCtrlU:
			m.searchQuery = ""
			m.recomputeResultsView()
			return m, nil
		case tea.KeyRunes, tea.KeySpace:
			if msg.Type == tea.KeySpace {
				m.searchQuery += " "
			} else {
				m.searchQuery += string(msg.Runes)
			}
			m.recomputeResultsView()
			return m, nil
		}
		return m, nil
	}

	m.statusToast = ""

	switch msg.String() {
	case "q":
		return m, tea.Quit
	case "?":
		m.showHelp = true
	case "up", "k":
		m.cursor--
		m.clampCursor()
	case "down", "j":
		m.cursor++
		m.clampCursor()
	case "pgup":
		m.cursor -= m.viewportRows()
		m.clampCursor()
	case "pgdown":
		m.cursor += m.viewportRows()
		m.clampCursor()
	case "home":
		m.cursor = 0
		m.clampCursor()
	case "end":
		m.cursor = m.activeRowCount() - 1
		m.clampCursor()
	case "/":
		m.searchActive = true
	case "esc":
		if m.searchQuery != "" {
			m.searchQuery = ""
			m.recomputeResultsView()
		}
	case "1":
		if m.tab == tabLicenses {
			m.licenseTierFilter = ""
			m.clampCursor()
		} else {
			m.minSeverity = ""
			m.recomputeResultsView()
		}
	case "2":
		if m.tab == tabLicenses {
			m.licenseTierFilter = "strong-copyleft"
			m.clampCursor()
		} else {
			m.minSeverity = model.SeverityLow
			m.recomputeResultsView()
		}
	case "3":
		if m.tab == tabLicenses {
			m.licenseTierFilter = "weak-copyleft"
			m.clampCursor()
		} else {
			m.minSeverity = model.SeverityMedium
			m.recomputeResultsView()
		}
	case "4":
		if m.tab == tabLicenses {
			m.licenseTierFilter = "unknown"
			m.clampCursor()
		} else {
			m.minSeverity = model.SeverityHigh
			m.recomputeResultsView()
		}
	case "5":
		if m.tab == tabLicenses {
			m.licenseTierFilter = "permissive"
			m.clampCursor()
		} else {
			m.minSeverity = model.SeverityCritical
			m.recomputeResultsView()
		}
	case "f":
		m.fixableOnly = !m.fixableOnly
		if m.fixableOnly {
			m.unfixableOnly = false
		}
		m.recomputeResultsView()
	case "u":
		m.unfixableOnly = !m.unfixableOnly
		if m.unfixableOnly {
			m.fixableOnly = false
		}
		m.recomputeResultsView()
	case "p":
		m.prodOnly = !m.prodOnly
		m.recomputeResultsView()
	case "d":
		m.directOnly = !m.directOnly
		m.recomputeResultsView()
	case "x":
		m.kevOnly = !m.kevOnly
		m.recomputeResultsView()
	case "g":
		m.groupBy = cycleString(m.groupBy, []string{"package", "finding", "project"}, 1)
		m.cursor = 0
		m.scroll = 0
		m.recomputeResultsView()
	case "o":
		m.sortMode = cycleString(m.sortMode, []string{"cvss", "epss", "count", "package"}, 1)
		m.recomputeResultsView()
	case "v":
		hasLic := m.outcome.Report.Licenses != nil
		switch m.tab {
		case tabFindings:
			m.tab = tabCoverage
		case tabCoverage:
			if hasLic {
				m.tab = tabLicenses
			} else {
				m.tab = tabFindings
			}
		default:
			m.tab = tabFindings
		}
		m.cursor = 0
		m.scroll = 0
		m.clampCursor()
	case "a":
		if m.tab == tabCoverage {
			m.coverageGapsOnly = !m.coverageGapsOnly
			m.cursor = 0
			m.scroll = 0
			m.clampCursor()
		}
	case "enter":
		if (m.tab == tabFindings || m.tab == tabLicenses) && m.activeRowCount() > 0 {
			m.detailScroll = 0
			m.screen = screenDetail
		}
	case "e":
		m.exportErr = ""
		m.exportFocus = 0
		m.updateDefaultExportFilename()
		m.screen = screenExport
	case "c":
		m.screen = screenConfig
	case "r":
		m.screen = screenScanning
		cmd := m.startScanCmd()
		if m.screen == screenScanning {
			return m, tea.Batch(cmd, tickSpinnerCmd())
		}
	}
	return m, nil
}

func (m Model) updateDetail(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc", "backspace", "q", "enter":
		m.screen = screenResults
	case "up", "k":
		if m.detailScroll > 0 {
			m.detailScroll--
		}
	case "down", "j":
		m.detailScroll++
	case "pgup":
		m.detailScroll -= 10
		if m.detailScroll < 0 {
			m.detailScroll = 0
		}
	case "pgdown":
		m.detailScroll += 10
	}
	return m, nil
}

func (m *Model) updateDefaultExportFilename() {
	ext := map[string]string{
		"action-md":      ".md",
		"html":           ".html",
		"json":           ".json",
		"markdown":       ".md",
		"sarif":          ".sarif",
		"csv":            ".csv",
		"cyclonedx-json": ".cdx.json",
		"table":          ".txt",
	}[m.exportFormats[m.exportFmtIdx]]
	if strings.HasPrefix(m.exportPath, "vigil-report.") || strings.TrimSpace(m.exportPath) == "" {
		m.exportPath = "vigil-report" + ext
	}
}

func (m Model) updateExport(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.exportFocus == 1 {
		switch msg.Type {
		case tea.KeyEsc:
			m.screen = screenResults
			return m, nil
		case tea.KeyUp, tea.KeyShiftTab:
			m.exportFocus = 0
			return m, nil
		case tea.KeyDown, tea.KeyTab, tea.KeyEnter:
			m.exportFocus = 2
			return m, nil
		case tea.KeyBackspace:
			r := []rune(m.exportPath)
			if len(r) > 0 {
				m.exportPath = string(r[:len(r)-1])
			}
			return m, nil
		case tea.KeyCtrlU:
			m.exportPath = ""
			return m, nil
		case tea.KeyRunes:
			m.exportPath += string(msg.Runes)
			return m, nil
		}
		return m, nil
	}

	switch msg.String() {
	case "esc", "q":
		m.screen = screenResults
	case "up", "k", "shift+tab":
		m.exportFocus = (m.exportFocus + 2) % 3
	case "down", "j", "tab":
		m.exportFocus = (m.exportFocus + 1) % 3
	case "left", "h":
		if m.exportFocus == 0 {
			m.exportFmtIdx = (m.exportFmtIdx - 1 + len(m.exportFormats)) % len(m.exportFormats)
			m.updateDefaultExportFilename()
		}
	case "right", "l", " ":
		if m.exportFocus == 0 {
			m.exportFmtIdx = (m.exportFmtIdx + 1) % len(m.exportFormats)
			m.updateDefaultExportFilename()
		} else if m.exportFocus == 2 {
			m.performExport()
		}
	case "enter":
		if m.exportFocus == 0 {
			m.exportFocus = 1
		} else {
			m.performExport()
		}
	}
	return m, nil
}

func (m *Model) performExport() {
	outPath := strings.TrimSpace(m.exportPath)
	if outPath == "" {
		m.exportErr = "Output file path cannot be empty."
		return
	}
	format := m.exportFormats[m.exportFmtIdx]
	rOpts := render.RenderOptions{
		UseColor:     false,
		GroupBy:      m.groupBy,
		View:         "compact",
		Sort:         m.sortMode,
		ShowCoverage: "summary",
		MaxWidth:     140,
	}

	var data []byte
	var err error
	switch format {
	case "json":
		data, err = render.FormatJSON(m.outcome.Report)
	case "action-md":
		data = render.FormatActionMarkdown(m.outcome.Report)
	case "html":
		data = render.FormatHTML(m.outcome.Report)
	case "markdown":
		data = render.FormatMarkdown(m.outcome.Report, rOpts)
	case "sarif":
		data, err = render.FormatSARIF(m.outcome.Report)
	case "csv":
		data, err = render.FormatCSV(m.outcome.Report)
	case "cyclonedx-json":
		data, err = render.FormatCycloneDX(m.outcome.Report, m.outcome.Occurrences)
	default:
		data = render.FormatTableWithOptions(m.outcome.Report, rOpts)
	}
	if err != nil {
		m.exportErr = err.Error()
		return
	}
	if err := render.WriteFileAtomic(outPath, data); err != nil {
		m.exportErr = err.Error()
		return
	}

	m.exportErr = ""
	m.statusToast = fmt.Sprintf("Exported %s report atomically to %s (%d bytes)", format, outPath, len(data))
	m.statusToastIsErr = false
	m.screen = screenResults
}

func (m Model) View() string {
	if m.showHelp {
		return m.viewHelpOverlay()
	}
	switch m.screen {
	case screenConfig:
		return m.viewConfig()
	case screenScanning:
		return m.viewScanning()
	case screenDetail:
		return m.viewDetail()
	case screenExport:
		return m.viewExport()
	default:
		return m.viewResults()
	}
}

func (m Model) viewConfig() string {
	var b strings.Builder
	b.WriteString(m.theme.title.Render("vigil v"+version.Version+" — Interactive Scan Configuration") + "\n")
	b.WriteString(m.theme.subtitle.Render("Configure scan parameters below. ↑/↓ navigate  •  Space/←/→ toggle or cycle  •  Ctrl+S or [Run Scan] starts scan  •  q quit") + "\n\n")

	minSevLabel := "all"
	if m.minSeverity != "" {
		minSevLabel = string(m.minSeverity) + "+"
	}

	fields := []struct {
		idx   int
		label string
		val   string
		hint  string
	}{
		{cfgTarget, "Target Path", m.target, "directory, *.csproj, or package.json"},
		{cfgEcosystem, "Ecosystem", "< " + m.ecosystem + " >", "all | nuget | npm"},
		{cfgSources, "Advisory Sources", m.sources, "osv, ghsa, local:<path> (comma-separated)"},
		{cfgEnrich, "Threat Intel Enrich", "< " + m.enrich + " >", "none | kev | epss | kev,epss (CISA KEV & FIRST EPSS)"},
		{cfgMinSeverity, "Min Severity", "< " + minSevLabel + " >", "all | low+ | medium+ | high+ | critical+"},
		{cfgFixableOnly, "Fixable Only", checkbox(m.fixableOnly), "only show findings with published upgrade version"},
		{cfgProdOnly, "Prod Only (exclude dev)", checkbox(m.prodOnly), "hide devDependencies"},
		{cfgDirectOnly, "Direct Dependencies Only", checkbox(m.directOnly), "hide transitive dependencies"},
		{cfgExcludeOptional, "Exclude Optional", checkbox(m.excludeOpt), "hide optionalDependencies"},
		{cfgAllowRestore, "Allow dotnet restore", checkbox(m.allowRestore), "run 'dotnet restore' if project.assets.json missing"},
		{cfgLicenses, "Collect Package Licenses", checkbox(m.licenses), "zero-network SPDX license inventory (npm + local .nuspec)"},
		{cfgGroupBy, "Group Results By", "< " + m.groupBy + " >", "package | finding | project"},
		{cfgFailOn, "Policy Fail-On Threshold", "< " + m.failOn + " >", "high | critical | medium | low | none"},
		{cfgFailOnKEV, "Fail on CISA KEV", checkbox(m.failOnKEV), "fail policy if any finding is known-exploited"},
		{cfgIgnoreDevPolicy, "Ignore Dev in Policy", checkbox(m.ignoreDevPol), "dev-only findings won't fail CI policy"},
		{cfgFailOnFixable, "Fail on Fixable Only", checkbox(m.failOnFixable), "only fixable findings trigger policy failure"},
		{cfgExcludePaths, "Exclude Path Globs", m.excludePaths, "comma-separated, e.g. **/tests/**,samples/**"},
		{cfgExcludePackages, "Exclude Packages", m.excludePkgs, "comma-separated, e.g. npm:lodash,nuget:Foo.*"},
		{cfgExcludeAdvisories, "Exclude Advisories", m.excludeAdvs, "comma-separated IDs/CVEs, e.g. CVE-2026-1234"},
	}

	var form strings.Builder
	for _, f := range fields {
		prefix := "  "
		valDisplay := f.val
		if m.isConfigTextField(f.idx) {
			if m.cfgCursor == f.idx {
				valDisplay = "[" + f.val + "█]"
			} else if f.val == "" {
				valDisplay = m.theme.dim.Render("(empty)")
			}
		}
		line := fmt.Sprintf("%-26s %-32s  %s", f.label+":", valDisplay, m.theme.dim.Render(f.hint))
		if m.cfgCursor == f.idx {
			prefix = "▶ "
			line = m.theme.activeRow.Render(prefix + line)
		} else {
			line = prefix + line
		}
		form.WriteString(line + "\n")
	}

	form.WriteString("\n")
	btn := m.theme.button.Render("▶ Run Scan")
	if m.cfgCursor == cfgRunButton {
		btn = m.theme.buttonFocus.Render("▶ Run Scan (Enter)")
	}
	form.WriteString("  " + btn + "\n")

	b.WriteString(m.theme.box.Render(form.String()) + "\n")

	if m.configErr != "" {
		b.WriteString("\n" + m.theme.err.Render("Error: "+m.configErr) + "\n")
	}
	if m.hasScanned {
		b.WriteString(m.theme.dim.Render("Press Esc to return to previous scan results.") + "\n")
	}
	return b.String()
}

func (m Model) viewScanning() string {
	frame := spinnerFrames[m.spinnerIdx]
	elapsed := time.Since(m.scanStarted).Round(100 * time.Millisecond)
	content := fmt.Sprintf(
		"%s  Scanning %s\n\nEcosystem: %s  |  Allow Restore: %t  |  Elapsed: %s\n\n%s",
		m.theme.accent.Render(frame),
		render.SanitizeTerminalText(m.target),
		m.ecosystem,
		m.allowRestore,
		elapsed,
		m.theme.dim.Render("Discovering inventories and querying OSV (https://api.osv.dev/v1)... Press Esc to cancel."),
	)
	return m.theme.title.Render("vigil v"+version.Version) + "\n\n" + m.theme.box.Render(content) + "\n"
}

func (m Model) viewResults() string {
	var b strings.Builder
	rep := m.outcome.Report
	met := m.filteredMetrics

	// Header bar
	eligible := rep.Coverage.Discovered - rep.Coverage.Excluded
	header := fmt.Sprintf(
		"%s  |  Target: %s  |  Status: %s  |  Policy: %s  |  Coverage: %d/%d (%.1f%%)",
		m.theme.title.Render("vigil v"+version.Version),
		render.SanitizeTerminalText(rep.Metadata.TargetPath),
		m.theme.styleStatus(string(rep.AssessmentStatus)),
		m.theme.styleStatus(string(rep.PolicyStatus)),
		rep.Coverage.Assessed, eligible, rep.Coverage.CoveragePercent,
	)
	b.WriteString(header + "\n")

	if eligible > 0 && rep.Coverage.Assessed < eligible {
		var gapParts []string
		if rep.Coverage.Failed > 0 {
			gapParts = append(gapParts, fmt.Sprintf("%d failed", rep.Coverage.Failed))
		}
		if rep.Coverage.Unassessed > 0 {
			gapParts = append(gapParts, fmt.Sprintf("%d unassessed", rep.Coverage.Unassessed))
		}
		if rep.Coverage.Unsupported > 0 {
			gapParts = append(gapParts, fmt.Sprintf("%d unsupported", rep.Coverage.Unsupported))
		}
		b.WriteString(m.theme.warn.Render(fmt.Sprintf("⚠ WARNING: %d/%d eligible projects assessed (%s) — press 'v' for Coverage tab",
			rep.Coverage.Assessed, eligible, strings.Join(gapParts, ", "))) + "\n")
	}

	// Severity & scope summary line
	sevSummary := fmt.Sprintf(
		"%s %d  %s %d  %s %d  %s %d  %s %d   │   Prod: %d  Dev: %d  Direct: %d  Fixable: %d  KEV: %d   │   Showing %d/%d (%d pkgs)",
		m.theme.sevCrit.Render("CRIT"), met.BySeverity.Critical,
		m.theme.sevHigh.Render("HIGH"), met.BySeverity.High,
		m.theme.sevMed.Render("MED"), met.BySeverity.Medium,
		m.theme.sevLow.Render("LOW"), met.BySeverity.Low,
		m.theme.sevUnk.Render("UNK"), met.BySeverity.Unknown,
		met.ProdFindings, met.DevOnlyFindings, met.DirectFindings, met.FixableFindings, met.KnownExploitedFindings,
		met.DisplayedFindings, met.TotalFindings, met.AffectedPackageVersions,
	)
	b.WriteString(sevSummary + "\n")

	// Interactive Filter & Tab Bar
	b.WriteString(m.renderFilterChips() + "\n")

	if m.searchActive {
		b.WriteString(m.theme.accent.Render("Search: ") + m.searchQuery + "█  " + m.theme.dim.Render("(Enter/Esc done, Ctrl+U clear)") + "\n")
	} else if m.searchQuery != "" {
		b.WriteString(m.theme.accent.Render("Filter: ") + m.searchQuery + "  " + m.theme.dim.Render("('/' edit, Esc clear)") + "\n")
	}
	b.WriteString(strings.Repeat("─", maxInt(60, minInt(m.width, 140))) + "\n")

	// Main list viewport
	switch m.tab {
	case tabCoverage:
		b.WriteString(m.renderCoverageTable())
	case tabLicenses:
		b.WriteString(m.renderLicensesTable())
	default:
		b.WriteString(m.renderFindingsTable())
	}

	// Footer status & hotkeys
	b.WriteString(strings.Repeat("─", maxInt(60, minInt(m.width, 140))) + "\n")
	if m.statusToast != "" {
		if m.statusToastIsErr {
			b.WriteString(m.theme.err.Render(m.statusToast) + "\n")
		} else {
			b.WriteString(m.theme.ok.Render(m.statusToast) + "\n")
		}
	}
	switch m.tab {
	case tabCoverage:
		b.WriteString(m.theme.dim.Render("↑/↓ scroll • a toggle gaps-only • / search • v cycle tabs • e export • c config • ? help • q quit") + "\n")
	case tabLicenses:
		b.WriteString(m.theme.dim.Render("↑/↓ select • Enter details • 1-5 tier (1:ALL 2:Strong 3:Weak 4:Unk 5:Perm) • p prod • d direct • / search • v tabs • e export • q quit") + "\n")
	default:
		b.WriteString(m.theme.dim.Render("↑/↓ select • Enter details • 1-5 sev • f fix • p prod • d direct • x KEV • g group • o sort • / search • v tabs • e export • c cfg • ? help • q quit") + "\n")
	}

	return b.String()
}

func (m Model) renderFilterChips() string {
	chip := func(label string, active bool) string {
		if active {
			return m.theme.chipActive.Render(label)
		}
		return m.theme.chipOff.Render(label)
	}
	tabFindingsLabel := "Findings"
	tabCoverageLabel := fmt.Sprintf("Coverage (%d)", m.outcome.Report.Coverage.Discovered)

	minSev := "ALL"
	if m.minSeverity != "" {
		minSev = strings.ToUpper(string(m.minSeverity)) + "+"
	}

	parts := []string{
		chip(tabFindingsLabel, m.tab == tabFindings),
		chip(tabCoverageLabel, m.tab == tabCoverage),
	}
	if m.outcome.Report.Licenses != nil {
		parts = append(parts, chip(fmt.Sprintf("Licenses (%d)", m.outcome.Report.Licenses.TotalPackages), m.tab == tabLicenses))
	}
	parts = append(parts,
		" ",
		chip("Sev:"+minSev, m.minSeverity != ""),
		chip("Fixable", m.fixableOnly),
		chip("Unfixable", m.unfixableOnly),
		chip("Prod-Only", m.prodOnly),
		chip("Direct", m.directOnly),
		chip("KEV", m.kevOnly),
		chip("Group:"+m.groupBy, true),
		chip("Sort:"+m.sortMode, false),
	)
	if m.tab == tabLicenses && m.licenseTierFilter != "" {
		parts = append(parts, chip("Tier:"+m.licenseTierFilter, true))
	}
	return strings.Join(parts, " ")
}

func (m Model) renderFindingsTable() string {
	vp := m.viewportRows()
	var b strings.Builder

	if m.activeRowCount() == 0 {
		if len(m.outcome.Report.OperationalErrors) > 0 && m.outcome.Report.Coverage.Assessed == 0 {
			b.WriteString(m.theme.err.Render("No assessable projects found:") + "\n")
			for _, oe := range m.outcome.Report.OperationalErrors {
				b.WriteString("  - " + render.SanitizeTerminalText(oe.Message) + "\n")
			}
		} else if len(m.outcome.AllActiveFindings) > 0 {
			b.WriteString(m.theme.dim.Render(fmt.Sprintf("No findings match current filters (%d total findings hidden). Press '1' or clear filters.", len(m.outcome.AllActiveFindings))) + "\n")
		} else {
			b.WriteString(m.theme.ok.Render("No known vulnerabilities found within scanned scope.") + "\n")
		}
		return b.String()
	}

	end := m.scroll + vp
	if end > m.activeRowCount() {
		end = m.activeRowCount()
	}

	switch m.groupBy {
	case "package":
		b.WriteString(m.theme.headerRow.Render(fmt.Sprintf("  %-14s %-6s %-30s %-10s %-14s %-15s %-14s %s",
			"MAX SEV", "ECO", "PACKAGE", "VERSION", "CONTEXT", "ADVISORIES", "TARGET FIX", "PROJECTS")) + "\n")
		for i := m.scroll; i < end; i++ {
			g := m.packageGroups[i]
			sevText := strings.ToUpper(string(g.MaxSeverity))
			if g.MaxRawScore != nil {
				sevText = fmt.Sprintf("%s (%.1f)", sevText, *g.MaxRawScore)
			}
			if g.HasKEV {
				sevText += " KEV"
			}
			if g.BaselineStatus != "" {
				sevText += " [" + strings.ToUpper(g.BaselineStatus) + "]"
			}
			fix := "none"
			if g.TargetFix != "" {
				fix = ">= " + render.SanitizeTerminalText(g.TargetFix)
			}
			ctx := formatCtxShort(g.Relationship, g.IsDev, g.IsOptional)
			adv := fmt.Sprintf("%d (%s)", g.AdvisoryCount, formatSevChips(g.Counts))
			proj := fmt.Sprintf("%d proj", len(g.Projects))
			if len(g.Projects) == 1 {
				proj = trunc(render.SanitizeTerminalText(g.Projects[0]), 28)
			}
			rawLine := fmt.Sprintf("%-14s %-6s %-30s %-10s %-14s %-15s %-14s %s",
				sevText, g.Ecosystem, trunc(render.SanitizeTerminalText(g.Name), 30), trunc(g.ResolvedVersion, 10),
				ctx, adv, trunc(fix, 14), proj)
			if i == m.cursor {
				b.WriteString(m.theme.activeRow.Render("▶ "+rawLine) + "\n")
			} else {
				sevColored := m.theme.styleSeverity(g.MaxSeverity, fmt.Sprintf("%-14s", sevText))
				rest := fmt.Sprintf(" %-6s %-30s %-10s %-14s %-15s %-14s %s",
					g.Ecosystem, trunc(render.SanitizeTerminalText(g.Name), 30), trunc(g.ResolvedVersion, 10),
					ctx, adv, trunc(fix, 14), proj)
				b.WriteString("  " + sevColored + rest + "\n")
			}
		}

	case "project":
		b.WriteString(m.theme.headerRow.Render(fmt.Sprintf("  %-14s %-10s %-10s %-18s %s",
			"MAX SEV", "FINDINGS", "PACKAGES", "BREAKDOWN", "PROJECT PATH")) + "\n")
		for i := m.scroll; i < end; i++ {
			pg := m.projectGroups[i]
			sevText := strings.ToUpper(string(pg.MaxSeverity))
			if pg.MaxRawScore != nil {
				sevText = fmt.Sprintf("%s (%.1f)", sevText, *pg.MaxRawScore)
			}
			rawLine := fmt.Sprintf("%-14s %-10d %-10d %-18s %s",
				sevText, pg.FindingCount, pg.PackageCount, formatSevChips(pg.Counts), trunc(render.SanitizeTerminalText(pg.ProjectPath), 60))
			if i == m.cursor {
				b.WriteString(m.theme.activeRow.Render("▶ "+rawLine) + "\n")
			} else {
				sevColored := m.theme.styleSeverity(pg.MaxSeverity, fmt.Sprintf("%-14s", sevText))
				rest := fmt.Sprintf(" %-10d %-10d %-18s %s",
					pg.FindingCount, pg.PackageCount, formatSevChips(pg.Counts), trunc(render.SanitizeTerminalText(pg.ProjectPath), 60))
				b.WriteString("  " + sevColored + rest + "\n")
			}
		}

	default: // "finding"
		b.WriteString(m.theme.headerRow.Render(fmt.Sprintf("  %-14s %-6s %-24s %-10s %-14s %-20s %-14s %s",
			"SEVERITY", "ECO", "PACKAGE", "VERSION", "CONTEXT", "ADVISORY", "FIX", "SUMMARY")) + "\n")
		for i := m.scroll; i < end; i++ {
			f := m.filteredFindings[i]
			sevText := strings.ToUpper(string(f.Severity.Normalized))
			if f.Severity.RawScore != nil {
				sevText = fmt.Sprintf("%s (%.1f)", sevText, *f.Severity.RawScore)
			}
			if f.ThreatIntel != nil && f.ThreatIntel.KnownExploited {
				sevText += " KEV"
			}
			if f.BaselineStatus != "" {
				sevText += " [" + strings.ToUpper(f.BaselineStatus) + "]"
			}
			fix := "none"
			if f.RecommendedFix != "" {
				fix = ">= " + render.SanitizeTerminalText(f.RecommendedFix)
			}
			ctx := formatCtxShort(f.DependencyContext.Relationship, f.DependencyContext.IsDev, f.DependencyContext.IsOptional)
			summary := trunc(render.SanitizeTerminalText(f.Advisory.Summary), 36)
			rawLine := fmt.Sprintf("%-14s %-6s %-24s %-10s %-14s %-20s %-14s %s",
				sevText, f.Package.Ecosystem, trunc(render.SanitizeTerminalText(f.Package.Name), 24), trunc(f.Package.ResolvedVersion, 10),
				ctx, trunc(f.Advisory.ID, 20), trunc(fix, 14), summary)
			if i == m.cursor {
				b.WriteString(m.theme.activeRow.Render("▶ "+rawLine) + "\n")
			} else {
				sevColored := m.theme.styleSeverity(f.Severity.Normalized, fmt.Sprintf("%-14s", sevText))
				rest := fmt.Sprintf(" %-6s %-24s %-10s %-14s %-20s %-14s %s",
					f.Package.Ecosystem, trunc(render.SanitizeTerminalText(f.Package.Name), 24), trunc(f.Package.ResolvedVersion, 10),
					ctx, trunc(f.Advisory.ID, 20), trunc(fix, 14), summary)
				b.WriteString("  " + sevColored + rest + "\n")
			}
		}
	}

	if m.activeRowCount() > vp {
		b.WriteString(m.theme.dim.Render(fmt.Sprintf("  [%d–%d of %d rows]", m.scroll+1, end, m.activeRowCount())) + "\n")
	}
	return b.String()
}

func (m Model) renderCoverageTable() string {
	items := m.visibleCoverageItems()
	vp := m.viewportRows()
	var b strings.Builder

	modeLabel := "all items"
	if m.coverageGapsOnly {
		modeLabel = "gaps only"
	}
	b.WriteString(m.theme.headerRow.Render(fmt.Sprintf("  %-12s %-7s %-58s %s  (%s)",
		"STATUS", "ECO", "PROJECT PATH", "REASON", modeLabel)) + "\n")

	if len(items) == 0 {
		b.WriteString(m.theme.dim.Render("  No coverage items match current filter.") + "\n")
		return b.String()
	}

	end := m.scroll + vp
	if end > len(items) {
		end = len(items)
	}
	for i := m.scroll; i < end; i++ {
		it := items[i]
		line := fmt.Sprintf("%-12s %-7s %-58s %s",
			strings.ToUpper(string(it.Status)), it.Ecosystem,
			trunc(render.SanitizeTerminalText(it.ProjectPath), 58),
			trunc(render.SanitizeTerminalText(it.Reason), 46))
		if i == m.cursor {
			b.WriteString(m.theme.activeRow.Render("▶ "+line) + "\n")
		} else {
			b.WriteString("  " + line + "\n")
		}
	}
	if len(items) > vp {
		b.WriteString(m.theme.dim.Render(fmt.Sprintf("  [%d–%d of %d coverage items]", m.scroll+1, end, len(items))) + "\n")
	}
	return b.String()
}

func (m Model) renderLicensesTable() string {
	vp := m.viewportRows()
	items := m.visibleLicenseItems()
	var b strings.Builder

	lic := m.outcome.Report.Licenses
	if lic != nil {
		b.WriteString(m.theme.dim.Render(fmt.Sprintf(
			"  Tiers — Permissive: %d  Weak-Copyleft: %d  Strong-Copyleft: %d  Unknown: %d  Violations: %d",
			lic.ByTier.Permissive, lic.ByTier.WeakCopyleft, lic.ByTier.StrongCopyleft, lic.ByTier.Unknown, len(lic.PolicyViolations),
		)) + "\n")
	}
	b.WriteString(m.theme.headerRow.Render(fmt.Sprintf("  %-16s %-6s %-32s %-12s %-12s %-24s %s",
		"TIER", "ECO", "PACKAGE", "VERSION", "CONTEXT", "LICENSE", "PROJECTS")) + "\n")

	if len(items) == 0 {
		b.WriteString(m.theme.dim.Render("  No packages match the current license filter.") + "\n")
		return b.String()
	}

	end := m.scroll + vp
	if end > len(items) {
		end = len(items)
	}
	for i := m.scroll; i < end; i++ {
		it := items[i]
		tierLabel := strings.ToUpper(it.Tier)
		if it.Allowed {
			tierLabel += " (ALLOW)"
		}
		ctx := formatCtxShort(it.Relationship, it.IsDev, nil)
		proj := fmt.Sprintf("%d proj", len(it.Projects))
		if len(it.Projects) == 1 {
			proj = trunc(render.SanitizeTerminalText(it.Projects[0]), 28)
		}
		line := fmt.Sprintf("%-16s %-6s %-32s %-12s %-12s %-24s %s",
			trunc(tierLabel, 16), it.Ecosystem,
			trunc(render.SanitizeTerminalText(it.Name), 32),
			trunc(it.ResolvedVersion, 12),
			ctx,
			trunc(render.SanitizeTerminalText(it.License), 24),
			proj)
		if i == m.cursor {
			b.WriteString(m.theme.activeRow.Render("▶ "+line) + "\n")
		} else {
			b.WriteString("  " + line + "\n")
		}
	}
	if len(items) > vp {
		b.WriteString(m.theme.dim.Render(fmt.Sprintf("  [%d–%d of %d licensed packages]", m.scroll+1, end, len(items))) + "\n")
	}
	return b.String()
}

func (m Model) viewDetail() string {
	var content strings.Builder
	if m.tab == tabLicenses {
		items := m.visibleLicenseItems()
		if m.cursor >= len(items) {
			return ""
		}
		it := items[m.cursor]
		content.WriteString(m.theme.title.Render(fmt.Sprintf("%s  %s@%s", it.Ecosystem, render.SanitizeTerminalText(it.Name), it.ResolvedVersion)) + "\n\n")
		content.WriteString(fmt.Sprintf("License:       %s (%s)\n", render.SanitizeTerminalText(it.License), it.Tier))
		content.WriteString(fmt.Sprintf("Context:       %s\n", formatCtxShort(it.Relationship, it.IsDev, nil)))
		if it.Allowed {
			content.WriteString(m.theme.ok.Render(fmt.Sprintf("Policy Allow:  Allowed (%s)", render.SanitizeTerminalText(it.AllowReason))) + "\n")
		}
		content.WriteString("\nAffected Projects:\n")
		for _, p := range it.Projects {
			content.WriteString("  • " + render.SanitizeTerminalText(p) + "\n")
		}
		return m.theme.box.Render(content.String()) + "\n" + m.theme.dim.Render("Esc / Enter / Backspace back to Licenses tab") + "\n"
	}
	switch m.groupBy {
	case "package":
		if m.cursor >= len(m.packageGroups) {
			return ""
		}
		g := m.packageGroups[m.cursor]
		content.WriteString(m.theme.title.Render(fmt.Sprintf("%s  %s@%s", g.Ecosystem, render.SanitizeTerminalText(g.Name), g.ResolvedVersion)) + "\n")
		if g.LocalAlias != "" {
			content.WriteString(fmt.Sprintf("Local Alias:   %s\n", render.SanitizeTerminalText(g.LocalAlias)))
		}
		content.WriteString(fmt.Sprintf("Context:       %s\n", formatCtxShort(g.Relationship, g.IsDev, g.IsOptional)))
		if g.License != "" {
			content.WriteString(fmt.Sprintf("License:       %s (%s)\n", render.SanitizeTerminalText(g.License), g.LicenseTier))
		}
		if len(g.DependencyPath) > 0 {
			chain := make([]string, len(g.DependencyPath))
			for i, seg := range g.DependencyPath {
				chain[i] = render.SanitizeTerminalText(seg)
			}
			content.WriteString(fmt.Sprintf("Introduced By: %s\n", strings.Join(chain, " -> ")))
		}
		content.WriteString(fmt.Sprintf("Advisories:    %d (%s)\n", g.AdvisoryCount, formatSevChips(g.Counts)))
		if g.TargetFix != "" {
			content.WriteString(m.theme.ok.Render(fmt.Sprintf("Target Fix:    >= %s (resolves %d/%d advisories)", g.TargetFix, g.FixableCount, g.AdvisoryCount)) + "\n")
		} else {
			content.WriteString(m.theme.warn.Render("Target Fix:    No published fixed version listed in OSV") + "\n")
		}
		content.WriteString("Projects:\n")
		for _, p := range g.Projects {
			content.WriteString("  • " + render.SanitizeTerminalText(p) + "\n")
		}
		content.WriteString("\nAdvisories Affecting This Package:\n")
		for _, f := range g.Findings {
			sev := strings.ToUpper(string(f.Severity.Normalized))
			if f.Severity.RawScore != nil {
				sev = fmt.Sprintf("%s (%.1f)", sev, *f.Severity.RawScore)
			}
			fix := "no fix"
			if f.RecommendedFix != "" {
				fix = "fixed >= " + f.RecommendedFix
			}
			content.WriteString(fmt.Sprintf("\n  %s  %s  [%s]\n",
				m.theme.styleSeverity(f.Severity.Normalized, sev),
				m.theme.accent.Render(f.Advisory.ID),
				fix))
			if len(f.Advisory.Aliases) > 0 {
				content.WriteString("    Aliases: " + strings.Join(f.Advisory.Aliases, ", ") + "\n")
			}
			if f.Advisory.Summary != "" {
				content.WriteString("    Summary: " + render.SanitizeTerminalText(f.Advisory.Summary) + "\n")
			}
			if f.Severity.Vector != "" {
				content.WriteString("    Vector:  " + render.SanitizeTerminalText(f.Severity.Vector) + "\n")
			}
			if f.ThreatIntel != nil {
				if f.ThreatIntel.KnownExploited {
					content.WriteString(m.theme.err.Render(fmt.Sprintf("    CISA KEV: KNOWN EXPLOITED (added %s, due %s, ransomware: %s)", f.ThreatIntel.KEVDateAdded, f.ThreatIntel.KEVDueDate, f.ThreatIntel.KEVRansomware)) + "\n")
				}
				if f.ThreatIntel.EPSSScore != nil {
					content.WriteString(fmt.Sprintf("    EPSS:    %.2f%% probability (percentile %.1f%%, date %s)\n", *f.ThreatIntel.EPSSScore*100, *f.ThreatIntel.EPSSPercentile*100, f.ThreatIntel.EPSSDate))
				}
			}
			for i, ref := range f.Advisory.References {
				if i >= 2 {
					break
				}
				content.WriteString("    Ref:     " + render.SanitizeTerminalText(ref.URL) + "\n")
			}
		}

	case "project":
		if m.cursor >= len(m.projectGroups) {
			return ""
		}
		pg := m.projectGroups[m.cursor]
		content.WriteString(m.theme.title.Render("Project: "+render.SanitizeTerminalText(pg.ProjectPath)) + "\n")
		content.WriteString(fmt.Sprintf("Findings: %d across %d packages (%s)\n\n", pg.FindingCount, pg.PackageCount, formatSevChips(pg.Counts)))
		for _, pkg := range render.GroupFindingsByPackage(pg.Findings, m.sortMode) {
			fix := "none"
			if pkg.TargetFix != "" {
				fix = ">= " + pkg.TargetFix
			}
			content.WriteString(fmt.Sprintf("  • %-10s %s@%s — %d advisories (%s) — fix: %s\n",
				strings.ToUpper(string(pkg.MaxSeverity)),
				render.SanitizeTerminalText(pkg.Name), pkg.ResolvedVersion,
				pkg.AdvisoryCount, formatSevChips(pkg.Counts), fix))
		}

	default:
		if m.cursor >= len(m.filteredFindings) {
			return ""
		}
		f := m.filteredFindings[m.cursor]
		sev := strings.ToUpper(string(f.Severity.Normalized))
		if f.Severity.RawScore != nil {
			sev = fmt.Sprintf("%s (%.1f)", sev, *f.Severity.RawScore)
		}
		content.WriteString(m.theme.title.Render(fmt.Sprintf("%s — %s %s@%s", f.Advisory.ID, f.Package.Ecosystem, render.SanitizeTerminalText(f.Package.Name), f.Package.ResolvedVersion)) + "\n\n")
		content.WriteString(fmt.Sprintf("Severity:      %s\n", m.theme.styleSeverity(f.Severity.Normalized, sev)))
		if f.Severity.Vector != "" {
			content.WriteString(fmt.Sprintf("CVSS Vector:   %s\n", render.SanitizeTerminalText(f.Severity.Vector)))
		}
		if f.Severity.Source != "" {
			content.WriteString(fmt.Sprintf("Score Source:  %s\n", render.SanitizeTerminalText(f.Severity.Source)))
		}
		if len(f.Advisory.Aliases) > 0 {
			content.WriteString(fmt.Sprintf("Aliases:       %s\n", strings.Join(f.Advisory.Aliases, ", ")))
		}
		content.WriteString(fmt.Sprintf("Context:       %s\n", formatCtxShort(f.DependencyContext.Relationship, f.DependencyContext.IsDev, f.DependencyContext.IsOptional)))
		if f.Package.License != "" {
			content.WriteString(fmt.Sprintf("License:       %s (%s)\n", render.SanitizeTerminalText(f.Package.License), f.Package.LicenseTier))
		}
		if len(f.DependencyPath) > 0 {
			chain := make([]string, len(f.DependencyPath))
			for i, seg := range f.DependencyPath {
				chain[i] = render.SanitizeTerminalText(seg)
			}
			content.WriteString(fmt.Sprintf("Introduced By: %s\n", strings.Join(chain, " -> ")))
		}
		if f.RecommendedFix != "" {
			content.WriteString(m.theme.ok.Render(fmt.Sprintf("Recommended:   >= %s", f.RecommendedFix)) + "\n")
		}
		if f.ThreatIntel != nil {
			if f.ThreatIntel.KnownExploited {
				content.WriteString(m.theme.err.Render(fmt.Sprintf("CISA KEV:      KNOWN EXPLOITED (added %s, due %s, ransomware: %s)", f.ThreatIntel.KEVDateAdded, f.ThreatIntel.KEVDueDate, f.ThreatIntel.KEVRansomware)) + "\n")
			}
			if f.ThreatIntel.EPSSScore != nil {
				content.WriteString(fmt.Sprintf("FIRST EPSS:    %.2f%% probability (percentile %.1f%%, date %s)\n", *f.ThreatIntel.EPSSScore*100, *f.ThreatIntel.EPSSPercentile*100, f.ThreatIntel.EPSSDate))
			}
		}
		if f.Advisory.Summary != "" {
			content.WriteString("\nSummary:\n  " + render.SanitizeTerminalText(f.Advisory.Summary) + "\n")
		}
		content.WriteString("\nAffected Locations:\n")
		for _, l := range f.Locations {
			locLine := fmt.Sprintf("  • %s [%s] (%s)", render.SanitizeTerminalText(l.ProjectPath), render.SanitizeTerminalText(l.Context), render.SanitizeTerminalText(l.InventoryPath))
			if len(l.DependencyPath) > 0 {
				chain := make([]string, len(l.DependencyPath))
				for i, seg := range l.DependencyPath {
					chain[i] = render.SanitizeTerminalText(seg)
				}
				locLine += "\n      via " + strings.Join(chain, " -> ")
			}
			content.WriteString(locLine + "\n")
		}
		if len(f.Remediation) > 0 {
			content.WriteString("\nPublished Remediation Candidates:\n")
			for _, r := range f.Remediation {
				content.WriteString(fmt.Sprintf("  • %s: %s (%s)\n", r.Type, r.Version, r.RangeType))
			}
		}
		if len(f.Advisory.References) > 0 {
			content.WriteString("\nReferences:\n")
			for _, ref := range f.Advisory.References {
				content.WriteString(fmt.Sprintf("  • [%s] %s\n", ref.Type, render.SanitizeTerminalText(ref.URL)))
			}
		}
		if len(f.Limitations) > 0 {
			content.WriteString("\nCaveats:\n")
			for _, lm := range f.Limitations {
				content.WriteString("  • " + render.SanitizeTerminalText(lm) + "\n")
			}
		}
	}

	lines := strings.Split(content.String(), "\n")
	maxVis := maxInt(10, m.height-6)
	start := m.detailScroll
	if start > len(lines)-1 {
		start = maxInt(0, len(lines)-1)
	}
	end := start + maxVis
	if end > len(lines) {
		end = len(lines)
	}

	body := strings.Join(lines[start:end], "\n")
	return m.theme.box.Render(body) + "\n" + m.theme.dim.Render("↑/↓/PgUp/PgDn scroll  •  Esc / Enter / Backspace back to results") + "\n"
}

func (m Model) viewExport() string {
	var form strings.Builder
	form.WriteString(m.theme.title.Render("Export Current Filtered Report") + "\n\n")

	fmtLine := fmt.Sprintf("%-14s < %s >  %s", "Format:", m.exportFormats[m.exportFmtIdx], m.theme.dim.Render("(←/→ cycle: action-md, html, json, markdown, sarif, csv, cyclonedx-json, table)"))
	if m.exportFocus == 0 {
		form.WriteString(m.theme.activeRow.Render("▶ "+fmtLine) + "\n")
	} else {
		form.WriteString("  " + fmtLine + "\n")
	}

	pathVal := m.exportPath
	if m.exportFocus == 1 {
		pathVal = "[" + m.exportPath + "█]"
	}
	pathLine := fmt.Sprintf("%-14s %s", "Output File:", pathVal)
	if m.exportFocus == 1 {
		form.WriteString(m.theme.activeRow.Render("▶ "+pathLine) + "\n")
	} else {
		form.WriteString("  " + pathLine + "\n")
	}

	form.WriteString("\n")
	btn := m.theme.button.Render("Save Atomically")
	if m.exportFocus == 2 {
		btn = m.theme.buttonFocus.Render("Save Atomically (Enter)")
	}
	form.WriteString("  " + btn + "\n")

	if m.exportErr != "" {
		form.WriteString("\n" + m.theme.err.Render("Error: "+m.exportErr) + "\n")
	}

	return m.theme.box.Render(form.String()) + "\n" + m.theme.dim.Render("↑/↓/Tab move • ←/→ change format • Enter confirm • Esc cancel") + "\n"
}

func (m Model) viewHelpOverlay() string {
	help := `vigil Interactive TUI Keybindings

Navigation:
  ↑ / ↓, j / k       Move selection up / down
  PgUp / PgDn        Scroll page up / down
  Enter              Inspect selected package / finding / project details

Instant Filters (no re-query needed):
  1 / 2 / 3 / 4 / 5  Min severity: 1=ALL, 2=LOW+, 3=MED+, 4=HIGH+, 5=CRITICAL
  f                  Toggle Fixable Only
  u                  Toggle Unfixable Only
  p                  Toggle Prod Only (exclude devDependencies)
  d                  Toggle Direct Dependencies Only
  x                  Toggle CISA KEV (Known Exploited) Only
  /                  Live search (package, version, GHSA/CVE, summary, project)
  Esc                Clear search / close overlay

Views & Actions:
  g                  Cycle Group By (package -> finding -> project)
  o                  Cycle Sort Order (cvss -> count -> package)
  v                  Toggle Findings tab <-> Coverage tab
  a                  (Coverage tab) Toggle gaps-only vs all items
  e                  Export filtered report (JSON, Markdown, SARIF, CSV, Table)
  c                  Open Scan Configuration screen
  r                  Re-run scan with current configuration
  q / Ctrl+C         Quit`
	return m.theme.box.Render(help) + "\n" + m.theme.dim.Render("Press any of ?, Esc, Enter, or q to close help.") + "\n"
}

func containsStr(slice []string, val string) bool {
	for _, s := range slice {
		if s == val {
			return true
		}
	}
	return false
}

func checkbox(v bool) string {
	if v {
		return "[x]"
	}
	return "[ ]"
}

func cycleString(cur string, vals []string, dir int) string {
	for i, v := range vals {
		if v == cur {
			next := (i + dir + len(vals)) % len(vals)
			return vals[next]
		}
	}
	return vals[0]
}

func formatCtxShort(rel model.DependencyContext, isDev, isOptional *bool) string {
	parts := []string{string(rel)}
	if isDev != nil && *isDev {
		parts = append(parts, "dev")
	}
	if isOptional != nil && *isOptional {
		parts = append(parts, "opt")
	}
	return strings.Join(parts, ",")
}

func formatSevChips(c model.SeverityCounts) string {
	var parts []string
	if c.Critical > 0 {
		parts = append(parts, fmt.Sprintf("%dC", c.Critical))
	}
	if c.High > 0 {
		parts = append(parts, fmt.Sprintf("%dH", c.High))
	}
	if c.Medium > 0 {
		parts = append(parts, fmt.Sprintf("%dM", c.Medium))
	}
	if c.Low > 0 {
		parts = append(parts, fmt.Sprintf("%dL", c.Low))
	}
	if c.Unknown > 0 {
		parts = append(parts, fmt.Sprintf("%dU", c.Unknown))
	}
	if len(parts) == 0 {
		return "0"
	}
	return strings.Join(parts, " ")
}

func trunc(s string, maxLen int) string {
	r := []rune(s)
	if len(r) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return string(r[:maxLen])
	}
	return string(r[:maxLen-3]) + "..."
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

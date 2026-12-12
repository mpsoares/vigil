package cli

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/mpsoares/vigil/internal/config"
	"github.com/mpsoares/vigil/internal/model"
)

// PackageExclusion is a validated --exclude-package specification.
type PackageExclusion struct {
	Raw       string
	Ecosystem model.Ecosystem
	Pattern   string
}

// Options represents parsed and validated CLI options for the scan command.
type Options struct {
	Target              string
	Ecosystem           string   // all | nuget | npm | container
	Images              []string // container image tarballs or rootfs directories
	Sources             []string // osv | ghsa | local:<path>
	Enrichments         []string // kev | epss
	Format              string   // table | json | markdown | action-md | html | sarif | csv
	Output              string
	OutputDir           string
	SplitBy             string // "" | service | package
	FailOn              string // low | medium | high | critical | none
	FailOnUnknown       bool
	FailOnFixableOnly   bool
	FailOnKEV           bool
	FailOnMalicious     bool
	FailOnEPSS          float64
	IgnoreDevInPolicy   bool
	FailOnUnassessed    bool
	MinCoverage         float64
	FilterAffectsPolicy bool
	Baseline            string
	FailOnNewOnly       bool
	Licenses            bool
	Typosquat           bool
	Health              bool
	Reachability        bool
	AbandonedMonths     int
	FailOnLicense       []string
	AllowLicenses       []string
	DenyLicenses        []string
	AllowLicenseTiers   []string
	DenyLicenseTiers    []string

	Severities          []model.SeverityLevel
	MinSeverity         model.SeverityLevel
	FixableOnly         bool
	UnfixableOnly       bool
	KEVOnly             bool
	MinEPSS             float64
	ProdOnly            bool
	ExcludeOptional     bool
	ExcludeTestProjects bool
	QuickWinsOnly       bool
	DirectOnly          bool
	ReachableOnly       bool
	ExcludeAdvisories   []string

	GroupBy      string // finding | package | project
	View         string // summary | compact | detailed
	Sort         string // cvss | severity | package | count
	Limit        int
	ShowCoverage string // summary | gaps | all
	MaxWidth     int

	ExcludePaths    []string
	ExcludePackages []PackageExclusion
	AllowRestore    bool
	TimeoutSeconds  int
	ConfigPath      string
	CacheDir        string
	CacheTTL        time.Duration
	NoCache         bool
	NoColor         bool
	Verbose         bool

	// Loaded repository config (auto-discovered or from --config) and explicitly set CLI flags.
	Config   *config.File
	SetFlags map[string]bool

	Subcommand      string // "" (default TUI) | "scan" | "tui"
	RunTUI          bool
	NoTUI           bool
	AutoRunTUI      bool
	ExplicitCLIMode bool
	ShowHelp        bool
	ShowVersion     bool
}

// ParseArgs parses command-line arguments (excluding argv[0]).
func ParseArgs(args []string) (Options, error) {
	noCacheEnv := isTruthyEnv(os.Getenv("VIGIL_NO_CACHE"))
	defaultCacheDir := ""
	if !noCacheEnv {
		defaultCacheDir = strings.TrimSpace(os.Getenv("VIGIL_CACHE_DIR"))
	}
	opts := Options{
		Target:            ".",
		Ecosystem:         "all",
		Sources:           []string{},
		Enrichments:       []string{},
		Format:            "table",
		FailOn:            "high",
		GroupBy:           "finding",
		View:              "compact",
		Sort:              "cvss",
		ShowCoverage:      "summary",
		MaxWidth:          140,
		TimeoutSeconds:    30,
		CacheDir:          defaultCacheDir,
		CacheTTL:          6 * time.Hour,
		NoCache:           noCacheEnv,
		ExcludePaths:      []string{},
		ExcludePackages:   []PackageExclusion{},
		ExcludeAdvisories: []string{},
		Severities:        []model.SeverityLevel{},
		FailOnLicense:     []string{},
		SetFlags:          map[string]bool{},
	}

	if len(args) == 0 {
		opts.RunTUI = true
		opts.GroupBy = "package"
		return opts, nil
	}

	if args[0] == "--help" || args[0] == "-h" {
		opts.ShowHelp = true
		return opts, nil
	}
	if args[0] == "--version" || args[0] == "-v" {
		opts.ShowVersion = true
		return opts, nil
	}

	var rest []string
	switch args[0] {
	case "scan":
		opts.Subcommand = "scan"
		rest = args[1:]
	case "tui":
		opts.Subcommand = "tui"
		opts.RunTUI = true
		opts.GroupBy = "package"
		rest = args[1:]
	default:
		// No explicit subcommand: default to interactive TUI with optional [target] and [options].
		opts.Subcommand = ""
		opts.RunTUI = true
		opts.GroupBy = "package"
		rest = args
	}

	explicitTUI := false
	targetSet := false
	endOfFlags := false

	for i := 0; i < len(rest); i++ {
		arg := rest[i]

		if !endOfFlags && arg == "--" {
			endOfFlags = true
			continue
		}

		if !endOfFlags && strings.HasPrefix(arg, "-") {
			name, val, hasEq := splitFlag(arg)
			opts.SetFlags[name] = true
			nextVal := func() (string, error) {
				if hasEq {
					return val, nil
				}
				if i+1 >= len(rest) {
					return "", fmt.Errorf("flag %s requires a value", name)
				}
				i++
				return rest[i], nil
			}
			rejectVal := func() error {
				if hasEq {
					return fmt.Errorf("boolean flag %s does not accept a value", name)
				}
				return nil
			}

			switch name {
			case "--help", "-h":
				if err := rejectVal(); err != nil {
					return opts, err
				}
				opts.ShowHelp = true
				return opts, nil
			case "--version", "-v":
				if err := rejectVal(); err != nil {
					return opts, err
				}
				opts.ShowVersion = true
				return opts, nil
			case "--ecosystem":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				v = strings.ToLower(strings.TrimSpace(v))
				if v != "all" && v != "nuget" && v != "npm" && v != "container" {
					return opts, fmt.Errorf("invalid --ecosystem %q; expected one of: all, nuget, npm, container", v)
				}
				opts.Ecosystem = v
			case "--image":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				v = strings.TrimSpace(v)
				if v == "" {
					return opts, errors.New("--image path cannot be empty")
				}
				opts.Images = append(opts.Images, v)
			case "--source":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				parsed, err := parseSources(v)
				if err != nil {
					return opts, err
				}
				opts.Sources = append(opts.Sources, parsed...)
			case "--enrich":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				parsed, cleared, err := parseEnrichments(v)
				if err != nil {
					return opts, err
				}
				if cleared {
					opts.Enrichments = parsed
				} else {
					opts.Enrichments = mergeUniqueStrings(opts.Enrichments, parsed)
				}
			case "--format":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				v = strings.ToLower(strings.TrimSpace(v))
				switch v {
				case "table", "json", "markdown", "md", "action-md", "pr-comment", "html", "sarif", "csv", "cyclonedx-json", "cyclonedx":
					if v == "md" {
						v = "markdown"
					}
					if v == "cyclonedx" {
						v = "cyclonedx-json"
					}
					opts.Format = v
					opts.ExplicitCLIMode = true
				default:
					return opts, fmt.Errorf("invalid --format %q; expected one of: table, json, markdown, action-md, pr-comment, html, sarif, csv, cyclonedx-json", v)
				}
			case "--output":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				if strings.TrimSpace(v) == "" {
					return opts, errors.New("--output path cannot be empty")
				}
				opts.Output = v
				opts.ExplicitCLIMode = true
			case "--output-dir":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				if strings.TrimSpace(v) == "" {
					return opts, errors.New("--output-dir path cannot be empty")
				}
				opts.OutputDir = v
				opts.ExplicitCLIMode = true
			case "--split-by":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				v = strings.ToLower(strings.TrimSpace(v))
				if v != "service" && v != "package" {
					return opts, fmt.Errorf("invalid --split-by %q; expected one of: service, package", v)
				}
				opts.SplitBy = v
				opts.ExplicitCLIMode = true
			case "--fail-on":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				v = strings.ToLower(strings.TrimSpace(v))
				switch v {
				case "low", "medium", "high", "critical", "none":
					opts.FailOn = v
				default:
					return opts, fmt.Errorf("invalid --fail-on %q; expected one of: low, medium, high, critical, none", v)
				}
			case "--fail-on-unknown":
				if err := rejectVal(); err != nil {
					return opts, err
				}
				opts.FailOnUnknown = true
			case "--fail-on-fixable-only":
				if err := rejectVal(); err != nil {
					return opts, err
				}
				opts.FailOnFixableOnly = true
			case "--fail-on-kev":
				if err := rejectVal(); err != nil {
					return opts, err
				}
				opts.FailOnKEV = true
			case "--fail-on-malicious":
				if err := rejectVal(); err != nil {
					return opts, err
				}
				opts.FailOnMalicious = true
			case "--fail-on-epss":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				sc, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
				if err != nil || sc < 0 || sc > 1 {
					return opts, fmt.Errorf("invalid --fail-on-epss %q; expected a probability between 0.0 and 1.0", v)
				}
				opts.FailOnEPSS = sc
			case "--ignore-dev-in-policy":
				if err := rejectVal(); err != nil {
					return opts, err
				}
				opts.IgnoreDevInPolicy = true
			case "--fail-on-unassessed":
				if err := rejectVal(); err != nil {
					return opts, err
				}
				opts.FailOnUnassessed = true
			case "--min-coverage":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				pct, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
				if err != nil || pct < 0 || pct > 100 {
					return opts, fmt.Errorf("invalid --min-coverage %q; expected a number between 0 and 100", v)
				}
				opts.MinCoverage = pct
			case "--filter-affects-policy":
				if err := rejectVal(); err != nil {
					return opts, err
				}
				opts.FilterAffectsPolicy = true
			case "--severity":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				parsed, err := parseSeverityList(v)
				if err != nil {
					return opts, err
				}
				opts.Severities = append(opts.Severities, parsed...)
			case "--min-severity":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				sev, err := parseMinSeverity(v)
				if err != nil {
					return opts, err
				}
				opts.MinSeverity = sev
			case "--fixable-only":
				if err := rejectVal(); err != nil {
					return opts, err
				}
				opts.FixableOnly = true
			case "--unfixable-only":
				if err := rejectVal(); err != nil {
					return opts, err
				}
				opts.UnfixableOnly = true
			case "--kev-only":
				if err := rejectVal(); err != nil {
					return opts, err
				}
				opts.KEVOnly = true
			case "--min-epss":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				sc, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
				if err != nil || sc < 0 || sc > 1 {
					return opts, fmt.Errorf("invalid --min-epss %q; expected a probability between 0.0 and 1.0", v)
				}
				opts.MinEPSS = sc
			case "--prod-only", "--exclude-dev":
				if err := rejectVal(); err != nil {
					return opts, err
				}
				opts.ProdOnly = true
			case "--exclude-optional":
				if err := rejectVal(); err != nil {
					return opts, err
				}
				opts.ExcludeOptional = true
			case "--exclude-test-projects":
				if err := rejectVal(); err != nil {
					return opts, err
				}
				opts.ExcludeTestProjects = true
			case "--quick-wins-only":
				if err := rejectVal(); err != nil {
					return opts, err
				}
				opts.QuickWinsOnly = true
			case "--direct-only":
				if err := rejectVal(); err != nil {
					return opts, err
				}
				opts.DirectOnly = true
			case "--reachable-only":
				if err := rejectVal(); err != nil {
					return opts, err
				}
				opts.ReachableOnly = true
				opts.Reachability = true
			case "--exclude-advisory":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				v = strings.TrimSpace(v)
				if v == "" {
					return opts, errors.New("--exclude-advisory ID cannot be empty")
				}
				opts.ExcludeAdvisories = append(opts.ExcludeAdvisories, v)
			case "--group-by":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				v = strings.ToLower(strings.TrimSpace(v))
				if v != "finding" && v != "package" && v != "project" {
					return opts, fmt.Errorf("invalid --group-by %q; expected one of: finding, package, project", v)
				}
				opts.GroupBy = v
			case "--view":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				v = strings.ToLower(strings.TrimSpace(v))
				if v != "summary" && v != "compact" && v != "detailed" {
					return opts, fmt.Errorf("invalid --view %q; expected one of: summary, compact, detailed", v)
				}
				opts.View = v
				opts.ExplicitCLIMode = true
			case "--sort":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				v = strings.ToLower(strings.TrimSpace(v))
				if v != "cvss" && v != "severity" && v != "package" && v != "count" && v != "epss" {
					return opts, fmt.Errorf("invalid --sort %q; expected one of: cvss, severity, package, count, epss", v)
				}
				opts.Sort = v
			case "--limit":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				n, err := strconv.Atoi(strings.TrimSpace(v))
				if err != nil || n < 0 {
					return opts, fmt.Errorf("invalid --limit %q; expected a non-negative integer", v)
				}
				opts.Limit = n
				opts.ExplicitCLIMode = true
			case "--show-coverage":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				v = strings.ToLower(strings.TrimSpace(v))
				if v != "summary" && v != "gaps" && v != "all" {
					return opts, fmt.Errorf("invalid --show-coverage %q; expected one of: summary, gaps, all", v)
				}
				opts.ShowCoverage = v
				opts.ExplicitCLIMode = true
			case "--max-width":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				n, err := strconv.Atoi(strings.TrimSpace(v))
				if err != nil || (n != 0 && n < 60) {
					return opts, fmt.Errorf("invalid --max-width %q; expected 0 (unlimited) or integer >= 60", v)
				}
				opts.MaxWidth = n
			case "--exclude-path":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				if strings.TrimSpace(v) == "" {
					return opts, errors.New("--exclude-path pattern cannot be empty")
				}
				opts.ExcludePaths = append(opts.ExcludePaths, v)
			case "--exclude-package":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				pe, err := parsePackageExclusion(v)
				if err != nil {
					return opts, err
				}
				opts.ExcludePackages = append(opts.ExcludePackages, pe)
			case "--allow-restore":
				if err := rejectVal(); err != nil {
					return opts, err
				}
				opts.AllowRestore = true
			case "--timeout":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				n, err := strconv.Atoi(strings.TrimSpace(v))
				if err != nil || n <= 0 {
					return opts, fmt.Errorf("invalid --timeout %q; expected a positive integer number of seconds", v)
				}
				opts.TimeoutSeconds = n
			case "--tui":
				if err := rejectVal(); err != nil {
					return opts, err
				}
				explicitTUI = true
				opts.RunTUI = true
				opts.AutoRunTUI = true
			case "--no-tui":
				if err := rejectVal(); err != nil {
					return opts, err
				}
				opts.NoTUI = true
				opts.RunTUI = false
				opts.AutoRunTUI = false
			case "--licenses":
				if err := rejectVal(); err != nil {
					return opts, err
				}
				opts.Licenses = true
			case "--typosquat":
				if err := rejectVal(); err != nil {
					return opts, err
				}
				opts.Typosquat = true
			case "--health":
				if err := rejectVal(); err != nil {
					return opts, err
				}
				opts.Health = true
			case "--reachability":
				if err := rejectVal(); err != nil {
					return opts, err
				}
				opts.Reachability = true
			case "--abandoned-months":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				n, err := strconv.Atoi(strings.TrimSpace(v))
				if err != nil || n <= 0 {
					return opts, fmt.Errorf("invalid --abandoned-months %q; expected a positive integer", v)
				}
				opts.AbandonedMonths = n
				opts.Health = true
			case "--fail-on-license":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				tiers, err := parseLicenseTiers(v)
				if err != nil {
					return opts, err
				}
				opts.FailOnLicense = mergeUniqueStrings(opts.FailOnLicense, tiers)
				opts.Licenses = true
			case "--allow-license":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				lics := parseCommaList(v)
				if len(lics) == 0 {
					return opts, errors.New("--allow-license requires at least one SPDX license identifier")
				}
				opts.AllowLicenses = mergeUniqueStrings(opts.AllowLicenses, lics)
				opts.Licenses = true
			case "--deny-license":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				lics := parseCommaList(v)
				if len(lics) == 0 {
					return opts, errors.New("--deny-license requires at least one SPDX license identifier")
				}
				opts.DenyLicenses = mergeUniqueStrings(opts.DenyLicenses, lics)
				opts.Licenses = true
			case "--baseline":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				if strings.TrimSpace(v) == "" {
					return opts, errors.New("--baseline path cannot be empty")
				}
				opts.Baseline = strings.TrimSpace(v)
			case "--fail-on-new-only":
				if err := rejectVal(); err != nil {
					return opts, err
				}
				opts.FailOnNewOnly = true
			case "--config":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				if strings.TrimSpace(v) == "" {
					return opts, errors.New("--config path cannot be empty")
				}
				opts.ConfigPath = strings.TrimSpace(v)
			case "--cache-dir":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				opts.CacheDir = strings.TrimSpace(v)
				if opts.CacheDir != "" {
					opts.NoCache = false
				}
			case "--no-cache":
				if err := rejectVal(); err != nil {
					return opts, err
				}
				opts.NoCache = true
				opts.CacheDir = ""
			case "--cache-ttl":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				d, err := time.ParseDuration(strings.TrimSpace(v))
				if err != nil || d <= 0 {
					return opts, fmt.Errorf("invalid --cache-ttl %q; expected positive Go duration (e.g., 6h, 30m)", v)
				}
				opts.CacheTTL = d
			case "--no-color":
				if err := rejectVal(); err != nil {
					return opts, err
				}
				opts.NoColor = true
			case "--verbose":
				if err := rejectVal(); err != nil {
					return opts, err
				}
				opts.Verbose = true
			default:
				return opts, fmt.Errorf("unknown flag %q (run 'vigil --help' for usage)", name)
			}
			continue
		}

		// Positional argument: [target]
		if targetSet {
			return opts, fmt.Errorf("unexpected extra positional argument %q; at most one [target] is allowed", arg)
		}
		if strings.TrimSpace(arg) == "" {
			return opts, errors.New("target path cannot be empty")
		}
		opts.Target = arg
		targetSet = true
	}

	if len(opts.Sources) == 0 {
		opts.Sources = []string{"osv"}
	} else {
		opts.Sources = mergeUniqueStrings(nil, opts.Sources)
	}
	// Auto-enable KEV / EPSS enrichment when KEV/EPSS filter, sort, or policy flags are explicitly used.
	if opts.KEVOnly || opts.FailOnKEV {
		opts.Enrichments = mergeUniqueStrings(opts.Enrichments, []string{"kev"})
	}
	if opts.MinEPSS > 0 || opts.FailOnEPSS > 0 || opts.Sort == "epss" {
		opts.Enrichments = mergeUniqueStrings(opts.Enrichments, []string{"epss"})
	}
	if opts.FixableOnly && opts.UnfixableOnly {
		return opts, errors.New("--fixable-only and --unfixable-only cannot be used together")
	}
	if explicitTUI && opts.NoTUI {
		return opts, errors.New("--tui and --no-tui cannot be used together")
	}
	if opts.SplitBy != "" && opts.OutputDir == "" {
		return opts, errors.New("--split-by requires --output-dir <dir>")
	}
	if opts.OutputDir != "" && opts.SplitBy == "" {
		return opts, errors.New("--output-dir requires --split-by <service|package>")
	}
	if opts.Output != "" && opts.OutputDir != "" {
		return opts, errors.New("--output and --output-dir cannot be used together")
	}
	if opts.SplitBy != "" && opts.Format == "table" && !hasFormatFlag(rest) {
		opts.Format = "action-md"
	}
	// If user ran without a subcommand but explicitly requested a CLI output format/file, run non-interactively.
	if opts.Subcommand == "" && !explicitTUI && opts.ExplicitCLIMode {
		opts.RunTUI = false
	}

	return opts, nil
}

func isTruthyEnv(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func hasFormatFlag(args []string) bool {
	for _, a := range args {
		if a == "--format" || strings.HasPrefix(a, "--format=") {
			return true
		}
	}
	return false
}

func splitFlag(arg string) (name, val string, hasEq bool) {
	if idx := strings.IndexByte(arg, '='); idx >= 0 {
		return arg[:idx], arg[idx+1:], true
	}
	return arg, "", false
}

func parseSources(raw string) ([]string, error) {
	parts := strings.Split(raw, ",")
	var out []string
	for _, p := range parts {
		t := strings.TrimSpace(p)
		if t == "" {
			continue
		}
		lower := strings.ToLower(t)
		switch {
		case lower == "osv":
			out = append(out, "osv")
		case lower == "ghsa":
			out = append(out, "ghsa")
		case strings.HasPrefix(lower, "local:"):
			path := strings.TrimSpace(t[len("local:"):])
			if path == "" {
				return nil, fmt.Errorf("invalid --source %q; expected local:<file-or-dir-path>", t)
			}
			out = append(out, "local:"+path)
		default:
			return nil, fmt.Errorf("invalid --source %q; expected one of: osv, ghsa, local:<path>", t)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("--source requires at least one advisory source (osv, ghsa, local:<path>)")
	}
	return out, nil
}

func parseEnrichments(raw string) ([]string, bool, error) {
	parts := strings.Split(raw, ",")
	var out []string
	cleared := false
	for _, p := range parts {
		v := strings.ToLower(strings.TrimSpace(p))
		if v == "" {
			continue
		}
		switch v {
		case "none":
			out = []string{}
			cleared = true
		case "kev":
			out = append(out, "kev")
		case "epss":
			out = append(out, "epss")
		case "all":
			out = append(out, "kev", "epss")
		default:
			return nil, false, fmt.Errorf("invalid --enrich %q; expected comma-separated list of: none, kev, epss, all", v)
		}
	}
	return mergeUniqueStrings(nil, out), cleared, nil
}

func mergeUniqueStrings(base, extra []string) []string {
	seen := make(map[string]bool, len(base)+len(extra))
	out := make([]string, 0, len(base)+len(extra))
	for _, s := range base {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range extra {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func parseSeverityList(raw string) ([]model.SeverityLevel, error) {
	parts := strings.Split(raw, ",")
	out := make([]model.SeverityLevel, 0, len(parts))
	for _, p := range parts {
		v := strings.ToLower(strings.TrimSpace(p))
		if v == "" {
			continue
		}
		switch v {
		case "critical":
			out = append(out, model.SeverityCritical)
		case "high":
			out = append(out, model.SeverityHigh)
		case "medium", "moderate":
			out = append(out, model.SeverityMedium)
		case "low":
			out = append(out, model.SeverityLow)
		case "unknown":
			out = append(out, model.SeverityUnknown)
		default:
			return nil, fmt.Errorf("invalid --severity value %q; expected comma-separated list of: critical, high, medium, low, unknown", v)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("--severity requires at least one severity level")
	}
	return out, nil
}

func parseLicenseTiers(raw string) ([]string, error) {
	parts := strings.Split(raw, ",")
	var out []string
	for _, p := range parts {
		v := strings.ToLower(strings.TrimSpace(p))
		if v == "" {
			continue
		}
		switch v {
		case "permissive", "weak-copyleft", "strong-copyleft", "unknown":
			out = append(out, v)
		default:
			return nil, fmt.Errorf("invalid --fail-on-license tier %q; expected comma-separated list of: permissive, weak-copyleft, strong-copyleft, unknown", v)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("--fail-on-license requires at least one tier (permissive, weak-copyleft, strong-copyleft, unknown)")
	}
	return out, nil
}

func parseCommaList(raw string) []string {
	parts := strings.Split(raw, ",")
	var out []string
	for _, p := range parts {
		if v := strings.TrimSpace(p); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func parseMinSeverity(raw string) (model.SeverityLevel, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "critical":
		return model.SeverityCritical, nil
	case "high":
		return model.SeverityHigh, nil
	case "medium", "moderate":
		return model.SeverityMedium, nil
	case "low":
		return model.SeverityLow, nil
	default:
		return "", fmt.Errorf("invalid --min-severity %q; expected one of: low, medium, high, critical", v)
	}
}

func parsePackageExclusion(raw string) (PackageExclusion, error) {
	idx := strings.IndexByte(raw, ':')
	if idx <= 0 || idx == len(raw)-1 {
		return PackageExclusion{}, fmt.Errorf("invalid --exclude-package %q; expected <ecosystem:pattern> (e.g., npm:lodash or nuget:Newtonsoft.*)", raw)
	}
	ecoRaw := strings.ToLower(strings.TrimSpace(raw[:idx]))
	pattern := strings.TrimSpace(raw[idx+1:])
	if pattern == "" {
		return PackageExclusion{}, fmt.Errorf("invalid --exclude-package %q; pattern cannot be empty", raw)
	}
	var eco model.Ecosystem
	switch ecoRaw {
	case "nuget":
		eco = model.EcosystemNuGet
	case "npm":
		eco = model.EcosystemNPM
	default:
		return PackageExclusion{}, fmt.Errorf("invalid --exclude-package ecosystem %q; expected nuget or npm", ecoRaw)
	}
	return PackageExclusion{
		Raw:       raw,
		Ecosystem: eco,
		Pattern:   pattern,
	}, nil
}

// ToEffectiveOptions converts parsed CLI options to the report metadata representation.
func (o Options) ToEffectiveOptions() model.EffectiveOptions {
	exPaths := make([]string, len(o.ExcludePaths))
	copy(exPaths, o.ExcludePaths)

	exPkgs := make([]string, len(o.ExcludePackages))
	for i, p := range o.ExcludePackages {
		exPkgs[i] = p.Raw
	}

	sevs := make([]string, len(o.Severities))
	for i, s := range o.Severities {
		sevs[i] = string(s)
	}

	exAdvs := make([]string, len(o.ExcludeAdvisories))
	copy(exAdvs, o.ExcludeAdvisories)

	sources := make([]string, len(o.Sources))
	copy(sources, o.Sources)
	enrichments := make([]string, len(o.Enrichments))
	copy(enrichments, o.Enrichments)

	failOnLic := make([]string, len(o.FailOnLicense))
	copy(failOnLic, o.FailOnLicense)
	allowLic := make([]string, len(o.AllowLicenses))
	copy(allowLic, o.AllowLicenses)
	denyLic := make([]string, len(o.DenyLicenses))
	copy(denyLic, o.DenyLicenses)

	cacheTTLStr := ""
	if o.CacheDir != "" && o.CacheTTL > 0 {
		cacheTTLStr = o.CacheTTL.String()
	}

	return model.EffectiveOptions{
		Ecosystem:           o.Ecosystem,
		Sources:             sources,
		Enrichments:         enrichments,
		Format:              o.Format,
		Output:              o.Output,
		OutputDir:           o.OutputDir,
		SplitBy:             o.SplitBy,
		FailOn:              o.FailOn,
		FailOnUnknown:       o.FailOnUnknown,
		FailOnFixableOnly:   o.FailOnFixableOnly,
		FailOnKEV:           o.FailOnKEV,
		FailOnMalicious:     o.FailOnMalicious,
		FailOnEPSS:          o.FailOnEPSS,
		IgnoreDevInPolicy:   o.IgnoreDevInPolicy,
		FailOnUnassessed:    o.FailOnUnassessed,
		MinCoverage:         o.MinCoverage,
		FilterAffectsPolicy: o.FilterAffectsPolicy,
		Baseline:            o.Baseline,
		FailOnNewOnly:       o.FailOnNewOnly,
		Licenses:            o.Licenses,
		Typosquat:           o.Typosquat,
		Health:              o.Health,
		Reachability:        o.Reachability,
		ReachableOnly:       o.ReachableOnly,
		AbandonedMonths:     o.AbandonedMonths,
		FailOnLicense:       failOnLic,
		AllowLicenses:       allowLic,
		DenyLicenses:        denyLic,
		Severities:          sevs,
		MinSeverity:         string(o.MinSeverity),
		FixableOnly:         o.FixableOnly,
		UnfixableOnly:       o.UnfixableOnly,
		KEVOnly:             o.KEVOnly,
		MinEPSS:             o.MinEPSS,
		ProdOnly:            o.ProdOnly,
		ExcludeOptional:     o.ExcludeOptional,
		ExcludeTestProjects: o.ExcludeTestProjects,
		QuickWinsOnly:       o.QuickWinsOnly,
		DirectOnly:          o.DirectOnly,
		GroupBy:             o.GroupBy,
		View:                o.View,
		Sort:                o.Sort,
		Limit:               o.Limit,
		ShowCoverage:        o.ShowCoverage,
		MaxWidth:            o.MaxWidth,
		ExcludePaths:        exPaths,
		ExcludePackages:     exPkgs,
		ExcludeAdvisories:   exAdvs,
		AllowRestore:        o.AllowRestore,
		TimeoutSeconds:      o.TimeoutSeconds,
		ConfigPath:          o.ConfigPath,
		CacheDir:            o.CacheDir,
		CacheTTL:            cacheTTLStr,
		NoColor:             o.NoColor,
		Verbose:             o.Verbose,
	}
}

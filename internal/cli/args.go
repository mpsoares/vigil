package cli

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"pkg-assess/internal/model"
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
	Ecosystem           string // all | nuget | npm
	Format              string // table | json | markdown | sarif | csv
	Output              string
	FailOn              string // low | medium | high | critical | none
	FailOnUnknown       bool
	FailOnFixableOnly   bool
	IgnoreDevInPolicy   bool
	FailOnUnassessed    bool
	MinCoverage         float64
	FilterAffectsPolicy bool

	Severities        []model.SeverityLevel
	MinSeverity       model.SeverityLevel
	FixableOnly       bool
	UnfixableOnly     bool
	ProdOnly          bool
	ExcludeOptional   bool
	DirectOnly        bool
	ExcludeAdvisories []string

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
	NoColor         bool
	Verbose         bool

	ShowHelp    bool
	ShowVersion bool
}

// ParseArgs parses command-line arguments (excluding argv[0]).
func ParseArgs(args []string) (Options, error) {
	opts := Options{
		Target:            ".",
		Ecosystem:         "all",
		Format:            "table",
		FailOn:            "high",
		GroupBy:           "finding",
		View:              "compact",
		Sort:              "cvss",
		ShowCoverage:      "summary",
		MaxWidth:          140,
		TimeoutSeconds:    30,
		ExcludePaths:      []string{},
		ExcludePackages:   []PackageExclusion{},
		ExcludeAdvisories: []string{},
		Severities:        []model.SeverityLevel{},
	}

	if len(args) == 0 {
		return opts, errors.New("missing command; expected 'scan' (run 'pkg-assess --help' for usage)")
	}

	if args[0] == "--help" || args[0] == "-h" {
		opts.ShowHelp = true
		return opts, nil
	}
	if args[0] == "--version" || args[0] == "-v" {
		opts.ShowVersion = true
		return opts, nil
	}

	if args[0] != "scan" {
		return opts, fmt.Errorf("unknown command %q; expected 'scan' (run 'pkg-assess --help' for usage)", args[0])
	}

	rest := args[1:]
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
				if v != "all" && v != "nuget" && v != "npm" {
					return opts, fmt.Errorf("invalid --ecosystem %q; expected one of: all, nuget, npm", v)
				}
				opts.Ecosystem = v
			case "--format":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				v = strings.ToLower(strings.TrimSpace(v))
				switch v {
				case "table", "json", "markdown", "md", "sarif", "csv":
					if v == "md" {
						v = "markdown"
					}
					opts.Format = v
				default:
					return opts, fmt.Errorf("invalid --format %q; expected one of: table, json, markdown, sarif, csv", v)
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
			case "--direct-only":
				if err := rejectVal(); err != nil {
					return opts, err
				}
				opts.DirectOnly = true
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
			case "--sort":
				v, err := nextVal()
				if err != nil {
					return opts, err
				}
				v = strings.ToLower(strings.TrimSpace(v))
				if v != "cvss" && v != "severity" && v != "package" && v != "count" {
					return opts, fmt.Errorf("invalid --sort %q; expected one of: cvss, severity, package, count", v)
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
				return opts, fmt.Errorf("unknown flag %q (run 'pkg-assess --help' for usage)", name)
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

	if opts.FixableOnly && opts.UnfixableOnly {
		return opts, errors.New("--fixable-only and --unfixable-only cannot be used together")
	}

	return opts, nil
}

func splitFlag(arg string) (name, val string, hasEq bool) {
	if idx := strings.IndexByte(arg, '='); idx >= 0 {
		return arg[:idx], arg[idx+1:], true
	}
	return arg, "", false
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

	return model.EffectiveOptions{
		Ecosystem:           o.Ecosystem,
		Format:              o.Format,
		Output:              o.Output,
		FailOn:              o.FailOn,
		FailOnUnknown:       o.FailOnUnknown,
		FailOnFixableOnly:   o.FailOnFixableOnly,
		IgnoreDevInPolicy:   o.IgnoreDevInPolicy,
		FailOnUnassessed:    o.FailOnUnassessed,
		MinCoverage:         o.MinCoverage,
		FilterAffectsPolicy: o.FilterAffectsPolicy,
		Severities:          sevs,
		MinSeverity:         string(o.MinSeverity),
		FixableOnly:         o.FixableOnly,
		UnfixableOnly:       o.UnfixableOnly,
		ProdOnly:            o.ProdOnly,
		ExcludeOptional:     o.ExcludeOptional,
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
		NoColor:             o.NoColor,
		Verbose:             o.Verbose,
	}
}

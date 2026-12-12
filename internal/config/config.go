package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// File represents a repository-level vigil.yaml / .vigil.yaml configuration file.
type File struct {
	Ecosystem         string            `yaml:"ecosystem"`
	Sources           []string          `yaml:"sources"`
	Enrich            []string          `yaml:"enrich"`
	ExcludePaths      []string          `yaml:"exclude_paths"`
	ExcludePackages   []string          `yaml:"exclude_packages"`
	ExcludeAdvisories []string          `yaml:"exclude_advisories"`
	AllowRestore      *bool             `yaml:"allow_restore"`
	Timeout           *int              `yaml:"timeout"`
	CacheDir          string            `yaml:"cache_dir"`
	CacheTTL          string            `yaml:"cache_ttl"`
	Baseline          string            `yaml:"baseline"`
	Typosquat         *bool             `yaml:"typosquat"`
	Health            *bool             `yaml:"health"`
	Reachability      *bool             `yaml:"reachability"`
	AbandonedMonths   *int              `yaml:"abandoned_months"`
	Filters           FilterConfig      `yaml:"filters"`
	Policy            PolicyConfig      `yaml:"policy"`
	Suppressions      []SuppressionRule `yaml:"suppressions"`
	Licenses          LicenseConfig     `yaml:"licenses"`
}

// FilterConfig configures default triage/display filters inside vigil.yaml.
type FilterConfig struct {
	MinSeverity         string   `yaml:"min_severity"`
	ProdOnly            *bool    `yaml:"prod_only"`
	ExcludeTestProjects *bool    `yaml:"exclude_test_projects"`
	QuickWinsOnly       *bool    `yaml:"quick_wins_only"`
	DirectOnly          *bool    `yaml:"direct_only"`
	ReachableOnly       *bool    `yaml:"reachable_only"`
	ExcludeOptional     *bool    `yaml:"exclude_optional"`
	FixableOnly         *bool    `yaml:"fixable_only"`
	UnfixableOnly       *bool    `yaml:"unfixable_only"`
	KEVOnly             *bool    `yaml:"kev_only"`
	MinEPSS             *float64 `yaml:"min_epss"`
	GroupBy             string   `yaml:"group_by"`
	Sort                string   `yaml:"sort"`
}

// PolicyConfig configures CI failure policy defaults inside vigil.yaml.
type PolicyConfig struct {
	FailOn              string   `yaml:"fail_on"`
	FailOnUnknown       *bool    `yaml:"fail_on_unknown"`
	FailOnFixableOnly   *bool    `yaml:"fail_on_fixable_only"`
	FailOnKEV           *bool    `yaml:"fail_on_kev"`
	FailOnMalicious     *bool    `yaml:"fail_on_malicious"`
	FailOnEPSS          *float64 `yaml:"fail_on_epss"`
	IgnoreDevInPolicy   *bool    `yaml:"ignore_dev_in_policy"`
	FailOnUnassessed    *bool    `yaml:"fail_on_unassessed"`
	MinCoverage         *float64 `yaml:"min_coverage"`
	FilterAffectsPolicy *bool    `yaml:"filter_affects_policy"`
	FailOnNewOnly       *bool    `yaml:"fail_on_new_only"`
}

// SuppressionRule defines a structured, time-bounded vulnerability suppression.
type SuppressionRule struct {
	ID      string `yaml:"id"`
	Package string `yaml:"package"`
	Reason  string `yaml:"reason"`
	Author  string `yaml:"author"`
	Expires string `yaml:"expires"` // YYYY-MM-DD
}

// LicenseConfig configures opt-in package license inventory and policy overrides.
type LicenseConfig struct {
	Enabled       *bool              `yaml:"enabled"`
	FailOn        []string           `yaml:"fail_on"`
	AllowTiers    []string           `yaml:"allow_tiers"`
	DenyTiers     []string           `yaml:"deny_tiers"`
	AllowLicenses []string           `yaml:"allow_licenses"`
	DenyLicenses  []string           `yaml:"deny_licenses"`
	Tiers         map[string]string  `yaml:"tiers"`
	Allow         []LicenseAllowRule `yaml:"allow"`
}

// LicenseAllowRule allows a specific package to bypass license tier/SPDX policy failures.
type LicenseAllowRule struct {
	Package string `yaml:"package"`
	Reason  string `yaml:"reason"`
	Author  string `yaml:"author"`
	Expires string `yaml:"expires"` // optional YYYY-MM-DD
}

// DiscoverAndLoad resolves an explicit configPath (if non-empty) or auto-discovers
// vigil.yaml / .vigil.yaml in the target root directory (or nearest ancestor up to the .git root).
// Returns (nil, "", nil) when no config file is present and configPath is empty.
func DiscoverAndLoad(target, explicitPath string) (*File, string, error) {
	cfg, p, _, err := DiscoverAndLoadWithWarnings(target, explicitPath)
	return cfg, p, err
}

// DiscoverAndLoadWithWarnings behaves like DiscoverAndLoad and also returns non-fatal diagnostic
// warnings (for example, when both vigil.yaml and .vigil.yaml coexist in the same directory).
func DiscoverAndLoadWithWarnings(target, explicitPath string) (*File, string, []string, error) {
	if strings.TrimSpace(explicitPath) != "" {
		cfg, err := LoadFile(explicitPath)
		if err != nil {
			return nil, explicitPath, nil, err
		}
		return cfg, explicitPath, nil, nil
	}

	rootDir := target
	if strings.TrimSpace(rootDir) == "" {
		rootDir = "."
	}
	if abs, err := filepath.Abs(rootDir); err == nil {
		rootDir = abs
	}
	if st, err := os.Stat(rootDir); err == nil && !st.IsDir() {
		rootDir = filepath.Dir(rootDir)
	}

	cur := rootDir
	for {
		var found []string
		for _, name := range []string{"vigil.yaml", ".vigil.yaml"} {
			candidate := filepath.Join(cur, name)
			if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
				found = append(found, candidate)
			}
		}
		if len(found) > 0 {
			var warnings []string
			if len(found) > 1 {
				warnings = append(warnings, fmt.Sprintf("both %s and %s exist; using %s", found[0], found[1], found[0]))
			}
			cfg, err := LoadFile(found[0])
			if err != nil {
				return nil, found[0], warnings, err
			}
			return cfg, found[0], warnings, nil
		}

		// Stop walking upward once we reach a .git repository boundary or filesystem root.
		if _, err := os.Stat(filepath.Join(cur, ".git")); err == nil {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return nil, "", nil, nil
}

// LoadFile reads, parses, and validates a vigil YAML configuration file.
func LoadFile(path string) (*File, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	// Strip UTF-8 BOM if present
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})

	var cfg File
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		// Allow completely empty YAML file cleanly, while still rejecting truncated/malformed YAML.
		if !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("invalid config %q: %w", path, err)
		}
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config %q: %w", path, err)
	}
	return &cfg, nil
}

// Validate checks config field values, sources, enrichments, exclusions, license tiers, and suppression rules.
func (c *File) Validate() error {
	if c == nil {
		return nil
	}
	if eco := strings.ToLower(strings.TrimSpace(c.Ecosystem)); eco != "" {
		if eco != "all" && eco != "nuget" && eco != "npm" && eco != "container" {
			return fmt.Errorf("invalid ecosystem %q (expected all, nuget, npm, or container)", c.Ecosystem)
		}
	}
	for i, rawSrc := range c.Sources {
		for _, part := range strings.Split(rawSrc, ",") {
			t := strings.TrimSpace(part)
			if t == "" {
				continue
			}
			lower := strings.ToLower(t)
			switch {
			case lower == "osv", lower == "ghsa":
			case strings.HasPrefix(lower, "local:"):
				if strings.TrimSpace(t[len("local:"):]) == "" {
					return fmt.Errorf("sources[%d] %q: expected local:<file-or-dir-path>", i, rawSrc)
				}
			default:
				return fmt.Errorf("sources[%d] %q: expected osv, ghsa, or local:<path>", i, rawSrc)
			}
		}
	}
	for i, rawEnr := range c.Enrich {
		for _, part := range strings.Split(rawEnr, ",") {
			v := strings.ToLower(strings.TrimSpace(part))
			if v == "" {
				continue
			}
			switch v {
			case "none", "kev", "epss", "all":
			default:
				return fmt.Errorf("enrich[%d] %q: expected none, kev, epss, or all", i, rawEnr)
			}
		}
	}
	for i, rawPkg := range c.ExcludePackages {
		t := strings.TrimSpace(rawPkg)
		idx := strings.IndexByte(t, ':')
		if idx <= 0 || idx == len(t)-1 {
			return fmt.Errorf("exclude_packages[%d] %q: expected <ecosystem:pattern> (e.g., npm:lodash, nuget:Foo.*)", i, rawPkg)
		}
		eco := strings.ToLower(strings.TrimSpace(t[:idx]))
		if eco != "nuget" && eco != "npm" {
			return fmt.Errorf("exclude_packages[%d] %q: invalid ecosystem %q (expected nuget or npm)", i, rawPkg, eco)
		}
		if strings.TrimSpace(t[idx+1:]) == "" {
			return fmt.Errorf("exclude_packages[%d] %q: pattern cannot be empty", i, rawPkg)
		}
	}
	if fo := strings.ToLower(strings.TrimSpace(c.Policy.FailOn)); fo != "" {
		switch fo {
		case "low", "medium", "high", "critical", "none":
		default:
			return fmt.Errorf("invalid policy.fail_on %q (expected low, medium, high, critical, or none)", c.Policy.FailOn)
		}
	}
	if c.Timeout != nil && *c.Timeout <= 0 {
		return fmt.Errorf("timeout must be a positive integer, got %d", *c.Timeout)
	}
	if c.AbandonedMonths != nil && *c.AbandonedMonths <= 0 {
		return fmt.Errorf("abandoned_months must be a positive integer, got %d", *c.AbandonedMonths)
	}
	if strings.TrimSpace(c.CacheTTL) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(c.CacheTTL))
		if err != nil || d <= 0 {
			return fmt.Errorf("invalid cache_ttl %q (expected positive duration like 6h)", c.CacheTTL)
		}
	}
	if c.Policy.FailOnEPSS != nil && (*c.Policy.FailOnEPSS < 0 || *c.Policy.FailOnEPSS > 1) {
		return fmt.Errorf("policy.fail_on_epss must be between 0.0 and 1.0")
	}
	if c.Policy.MinCoverage != nil && (*c.Policy.MinCoverage < 0 || *c.Policy.MinCoverage > 100) {
		return fmt.Errorf("policy.min_coverage must be between 0 and 100")
	}

	// Validate filters block
	if ms := strings.ToLower(strings.TrimSpace(c.Filters.MinSeverity)); ms != "" {
		switch ms {
		case "low", "medium", "moderate", "high", "critical":
		default:
			return fmt.Errorf("invalid filters.min_severity %q (expected low, medium, high, or critical)", c.Filters.MinSeverity)
		}
	}
	if c.Filters.MinEPSS != nil && (*c.Filters.MinEPSS < 0 || *c.Filters.MinEPSS > 1) {
		return fmt.Errorf("filters.min_epss must be between 0.0 and 1.0")
	}
	if c.Filters.FixableOnly != nil && *c.Filters.FixableOnly && c.Filters.UnfixableOnly != nil && *c.Filters.UnfixableOnly {
		return errors.New("filters.fixable_only and filters.unfixable_only cannot both be true")
	}
	if gb := strings.ToLower(strings.TrimSpace(c.Filters.GroupBy)); gb != "" {
		switch gb {
		case "finding", "package", "project":
		default:
			return fmt.Errorf("invalid filters.group_by %q (expected finding, package, or project)", c.Filters.GroupBy)
		}
	}
	if sr := strings.ToLower(strings.TrimSpace(c.Filters.Sort)); sr != "" {
		switch sr {
		case "cvss", "severity", "package", "count", "epss":
		default:
			return fmt.Errorf("invalid filters.sort %q (expected cvss, severity, package, count, or epss)", c.Filters.Sort)
		}
	}

	for i, s := range c.Suppressions {
		if strings.TrimSpace(s.ID) == "" {
			return fmt.Errorf("suppressions[%d].id is required", i)
		}
		if strings.TrimSpace(s.Reason) == "" {
			return fmt.Errorf("suppressions[%d].reason is required", i)
		}
		exp := strings.TrimSpace(s.Expires)
		if exp == "" {
			return fmt.Errorf("suppressions[%d].expires is required (YYYY-MM-DD)", i)
		}
		if _, err := time.Parse("2006-01-02", exp); err != nil {
			return fmt.Errorf("suppressions[%d].expires %q must use YYYY-MM-DD format", i, s.Expires)
		}
	}

	for i, rawTier := range c.Licenses.FailOn {
		for _, part := range strings.Split(rawTier, ",") {
			t := strings.ToLower(strings.TrimSpace(part))
			if t == "" {
				continue
			}
			switch t {
			case "permissive", "weak-copyleft", "strong-copyleft", "unknown":
			default:
				return fmt.Errorf("licenses.fail_on[%d] %q: expected permissive, weak-copyleft, strong-copyleft, or unknown", i, rawTier)
			}
		}
	}
	for i, rawTier := range c.Licenses.AllowTiers {
		for _, part := range strings.Split(rawTier, ",") {
			t := strings.ToLower(strings.TrimSpace(part))
			if t == "" {
				continue
			}
			switch t {
			case "permissive", "weak-copyleft", "strong-copyleft", "unknown":
			default:
				return fmt.Errorf("licenses.allow_tiers[%d] %q: expected permissive, weak-copyleft, strong-copyleft, or unknown", i, rawTier)
			}
		}
	}
	for i, rawTier := range c.Licenses.DenyTiers {
		for _, part := range strings.Split(rawTier, ",") {
			t := strings.ToLower(strings.TrimSpace(part))
			if t == "" {
				continue
			}
			switch t {
			case "permissive", "weak-copyleft", "strong-copyleft", "unknown":
			default:
				return fmt.Errorf("licenses.deny_tiers[%d] %q: expected permissive, weak-copyleft, strong-copyleft, or unknown", i, rawTier)
			}
		}
	}
	for i, al := range c.Licenses.Allow {
		if strings.TrimSpace(al.Package) == "" {
			return fmt.Errorf("licenses.allow[%d].package is required", i)
		}
		if exp := strings.TrimSpace(al.Expires); exp != "" {
			if _, err := time.Parse("2006-01-02", exp); err != nil {
				return fmt.Errorf("licenses.allow[%d].expires %q must use YYYY-MM-DD format", i, al.Expires)
			}
		}
	}
	for id, tier := range c.Licenses.Tiers {
		if strings.TrimSpace(id) == "" {
			return errors.New("licenses.tiers cannot contain an empty SPDX identifier")
		}
		switch strings.ToLower(strings.TrimSpace(tier)) {
		case "permissive", "weak-copyleft", "strong-copyleft", "unknown":
		default:
			return fmt.Errorf("invalid licenses.tiers[%q] = %q (expected permissive, weak-copyleft, strong-copyleft, or unknown)", id, tier)
		}
	}
	return nil
}

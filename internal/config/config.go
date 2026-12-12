package config

import (
	"bytes"
	"errors"
	"fmt"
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
	Policy            PolicyConfig      `yaml:"policy"`
	Suppressions      []SuppressionRule `yaml:"suppressions"`
	Licenses          LicenseConfig     `yaml:"licenses"`
}

// PolicyConfig configures CI failure policy defaults inside vigil.yaml.
type PolicyConfig struct {
	FailOn              string   `yaml:"fail_on"`
	FailOnUnknown       *bool    `yaml:"fail_on_unknown"`
	FailOnFixableOnly   *bool    `yaml:"fail_on_fixable_only"`
	FailOnKEV           *bool    `yaml:"fail_on_kev"`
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
	Enabled *bool              `yaml:"enabled"`
	FailOn  []string           `yaml:"fail_on"`
	Tiers   map[string]string  `yaml:"tiers"`
	Allow   []LicenseAllowRule `yaml:"allow"`
}

// LicenseAllowRule allows a specific package to bypass license tier policy failures.
type LicenseAllowRule struct {
	Package string `yaml:"package"`
	Reason  string `yaml:"reason"`
}

// DiscoverAndLoad resolves an explicit configPath (if non-empty) or auto-discovers
// vigil.yaml / .vigil.yaml in the target root directory.
// Returns (nil, "", nil) when no config file is present and configPath is empty.
func DiscoverAndLoad(target, explicitPath string) (*File, string, error) {
	if strings.TrimSpace(explicitPath) != "" {
		cfg, err := LoadFile(explicitPath)
		if err != nil {
			return nil, explicitPath, err
		}
		return cfg, explicitPath, nil
	}

	rootDir := target
	if strings.TrimSpace(rootDir) == "" {
		rootDir = "."
	}
	if st, err := os.Stat(rootDir); err == nil && !st.IsDir() {
		rootDir = filepath.Dir(rootDir)
	}

	for _, name := range []string{"vigil.yaml", ".vigil.yaml"} {
		candidate := filepath.Join(rootDir, name)
		if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
			cfg, err := LoadFile(candidate)
			if err != nil {
				return nil, candidate, err
			}
			return cfg, candidate, nil
		}
	}
	return nil, "", nil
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
		// Allow completely empty YAML file cleanly
		if !strings.Contains(err.Error(), "EOF") {
			return nil, fmt.Errorf("invalid config %q: %w", path, err)
		}
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config %q: %w", path, err)
	}
	return &cfg, nil
}

// Validate checks config field values and suppression rule formats.
func (c *File) Validate() error {
	if c == nil {
		return nil
	}
	if eco := strings.ToLower(strings.TrimSpace(c.Ecosystem)); eco != "" {
		if eco != "all" && eco != "nuget" && eco != "npm" {
			return fmt.Errorf("invalid ecosystem %q (expected all, nuget, or npm)", c.Ecosystem)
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

	for i, al := range c.Licenses.Allow {
		if strings.TrimSpace(al.Package) == "" {
			return fmt.Errorf("licenses.allow[%d].package is required", i)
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

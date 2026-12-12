package cli

import (
	"fmt"
	"strings"
	"time"

	"github.com/mpsoares/vigil/internal/config"
	"github.com/mpsoares/vigil/internal/model"
)

// ApplyConfig merges repository vigil.yaml settings into Options while preserving
// explicit CLI flag precedence (any flag recorded in o.SetFlags wins).
func (o *Options) ApplyConfig(cfg *config.File, cfgPath string) error {
	if cfg == nil {
		return nil
	}
	o.Config = cfg
	o.ConfigPath = cfgPath

	flagSet := func(names ...string) bool {
		if o.SetFlags == nil {
			return false
		}
		for _, n := range names {
			if o.SetFlags[n] {
				return true
			}
		}
		return false
	}

	if !flagSet("--ecosystem") && strings.TrimSpace(cfg.Ecosystem) != "" {
		o.Ecosystem = strings.ToLower(strings.TrimSpace(cfg.Ecosystem))
	}

	if !flagSet("--source") && len(cfg.Sources) > 0 {
		var parsed []string
		for _, raw := range cfg.Sources {
			p, err := parseSources(raw)
			if err != nil {
				return fmt.Errorf("config sources: %w", err)
			}
			parsed = append(parsed, p...)
		}
		if len(parsed) > 0 {
			o.Sources = mergeUniqueStrings(nil, parsed)
		}
	}

	if !flagSet("--enrich") && len(cfg.Enrich) > 0 {
		var parsed []string
		for _, raw := range cfg.Enrich {
			p, cleared, err := parseEnrichments(raw)
			if err != nil {
				return fmt.Errorf("config enrich: %w", err)
			}
			if cleared {
				parsed = p
			} else {
				parsed = mergeUniqueStrings(parsed, p)
			}
		}
		o.Enrichments = parsed
	}

	if len(cfg.ExcludePaths) > 0 {
		o.ExcludePaths = mergeUniqueStrings(cfg.ExcludePaths, o.ExcludePaths)
	}
	if len(cfg.ExcludePackages) > 0 {
		var cfgPkgs []PackageExclusion
		seenRaw := make(map[string]bool)
		for _, raw := range cfg.ExcludePackages {
			pe, err := parsePackageExclusion(raw)
			if err != nil {
				return fmt.Errorf("config exclude_packages: %w", err)
			}
			if !seenRaw[pe.Raw] {
				seenRaw[pe.Raw] = true
				cfgPkgs = append(cfgPkgs, pe)
			}
		}
		for _, existing := range o.ExcludePackages {
			if !seenRaw[existing.Raw] {
				seenRaw[existing.Raw] = true
				cfgPkgs = append(cfgPkgs, existing)
			}
		}
		o.ExcludePackages = cfgPkgs
	}
	if len(cfg.ExcludeAdvisories) > 0 {
		o.ExcludeAdvisories = mergeUniqueStrings(cfg.ExcludeAdvisories, o.ExcludeAdvisories)
	}

	if !flagSet("--allow-restore") && cfg.AllowRestore != nil {
		o.AllowRestore = *cfg.AllowRestore
	}
	if !flagSet("--timeout") && cfg.Timeout != nil && *cfg.Timeout > 0 {
		o.TimeoutSeconds = *cfg.Timeout
	}
	if !flagSet("--cache-dir", "--no-cache") && !o.NoCache && o.CacheDir == "" && strings.TrimSpace(cfg.CacheDir) != "" {
		o.CacheDir = strings.TrimSpace(cfg.CacheDir)
	}
	if !flagSet("--cache-ttl") && strings.TrimSpace(cfg.CacheTTL) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(cfg.CacheTTL))
		if err != nil || d <= 0 {
			return fmt.Errorf("config cache_ttl: invalid duration %q", cfg.CacheTTL)
		}
		o.CacheTTL = d
	}

	if !flagSet("--baseline") && strings.TrimSpace(cfg.Baseline) != "" {
		o.Baseline = strings.TrimSpace(cfg.Baseline)
	}
	if !flagSet("--typosquat") && cfg.Typosquat != nil {
		o.Typosquat = *cfg.Typosquat
	}
	if !flagSet("--health") && cfg.Health != nil {
		o.Health = *cfg.Health
	}
	if !flagSet("--reachability") && cfg.Reachability != nil {
		o.Reachability = *cfg.Reachability
	}
	if !flagSet("--abandoned-months") && cfg.AbandonedMonths != nil && *cfg.AbandonedMonths > 0 {
		o.AbandonedMonths = *cfg.AbandonedMonths
		if cfg.Health == nil || *cfg.Health {
			o.Health = true
		}
	}

	// Filter defaults from vigil.yaml (CLI flags always win)
	f := cfg.Filters
	if !flagSet("--min-severity") && strings.TrimSpace(f.MinSeverity) != "" {
		ms, err := parseMinSeverity(f.MinSeverity)
		if err != nil {
			return fmt.Errorf("config filters.min_severity: %w", err)
		}
		o.MinSeverity = ms
	}
	if !flagSet("--prod-only", "--exclude-dev") && f.ProdOnly != nil {
		o.ProdOnly = *f.ProdOnly
	}
	if !flagSet("--exclude-test-projects") && f.ExcludeTestProjects != nil {
		o.ExcludeTestProjects = *f.ExcludeTestProjects
	}
	if !flagSet("--quick-wins-only") && f.QuickWinsOnly != nil {
		o.QuickWinsOnly = *f.QuickWinsOnly
	}
	if !flagSet("--direct-only") && f.DirectOnly != nil {
		o.DirectOnly = *f.DirectOnly
	}
	if !flagSet("--reachable-only") && f.ReachableOnly != nil {
		o.ReachableOnly = *f.ReachableOnly
		if *f.ReachableOnly {
			o.Reachability = true
		}
	}
	if !flagSet("--exclude-optional") && f.ExcludeOptional != nil {
		o.ExcludeOptional = *f.ExcludeOptional
	}
	if !flagSet("--fixable-only") && f.FixableOnly != nil {
		o.FixableOnly = *f.FixableOnly
	}
	if !flagSet("--unfixable-only") && f.UnfixableOnly != nil {
		o.UnfixableOnly = *f.UnfixableOnly
	}
	if !flagSet("--kev-only") && f.KEVOnly != nil {
		o.KEVOnly = *f.KEVOnly
	}
	if !flagSet("--min-epss") && f.MinEPSS != nil {
		o.MinEPSS = *f.MinEPSS
	}
	if !flagSet("--group-by") && strings.TrimSpace(f.GroupBy) != "" {
		o.GroupBy = strings.ToLower(strings.TrimSpace(f.GroupBy))
	}
	if !flagSet("--sort") && strings.TrimSpace(f.Sort) != "" {
		o.Sort = strings.ToLower(strings.TrimSpace(f.Sort))
	}
	_ = model.SeverityHigh // ensure model import stays cleanly referenced

	// Policy defaults from vigil.yaml (CLI flags always win)
	p := cfg.Policy
	if !flagSet("--fail-on") && strings.TrimSpace(p.FailOn) != "" {
		o.FailOn = strings.ToLower(strings.TrimSpace(p.FailOn))
	}
	if !flagSet("--fail-on-unknown") && p.FailOnUnknown != nil {
		o.FailOnUnknown = *p.FailOnUnknown
	}
	if !flagSet("--fail-on-fixable-only") && p.FailOnFixableOnly != nil {
		o.FailOnFixableOnly = *p.FailOnFixableOnly
	}
	if !flagSet("--fail-on-kev") && p.FailOnKEV != nil {
		o.FailOnKEV = *p.FailOnKEV
	}
	if !flagSet("--fail-on-malicious") && p.FailOnMalicious != nil {
		o.FailOnMalicious = *p.FailOnMalicious
	}
	if !flagSet("--fail-on-epss") && p.FailOnEPSS != nil {
		o.FailOnEPSS = *p.FailOnEPSS
	}
	if !flagSet("--ignore-dev-in-policy") && p.IgnoreDevInPolicy != nil {
		o.IgnoreDevInPolicy = *p.IgnoreDevInPolicy
	}
	if !flagSet("--fail-on-unassessed") && p.FailOnUnassessed != nil {
		o.FailOnUnassessed = *p.FailOnUnassessed
	}
	if !flagSet("--min-coverage") && p.MinCoverage != nil {
		o.MinCoverage = *p.MinCoverage
	}
	if !flagSet("--filter-affects-policy") && p.FilterAffectsPolicy != nil {
		o.FilterAffectsPolicy = *p.FilterAffectsPolicy
	}
	if !flagSet("--fail-on-new-only") && p.FailOnNewOnly != nil {
		o.FailOnNewOnly = *p.FailOnNewOnly
	}

	// License inventory & policy defaults from vigil.yaml
	lic := cfg.Licenses
	if !flagSet("--licenses") && lic.Enabled != nil {
		o.Licenses = *lic.Enabled
	}
	if !flagSet("--fail-on-license") && len(lic.FailOn) > 0 {
		var tiers []string
		for _, raw := range lic.FailOn {
			parsed, err := parseLicenseTiers(raw)
			if err != nil {
				return fmt.Errorf("config licenses.fail_on: %w", err)
			}
			tiers = mergeUniqueStrings(tiers, parsed)
		}
		o.FailOnLicense = tiers
		if len(tiers) > 0 && (lic.Enabled == nil || *lic.Enabled) {
			o.Licenses = true
		}
	}
	if len(lic.AllowTiers) > 0 {
		var tiers []string
		for _, raw := range lic.AllowTiers {
			parsed, err := parseLicenseTiers(raw)
			if err != nil {
				return fmt.Errorf("config licenses.allow_tiers: %w", err)
			}
			tiers = mergeUniqueStrings(tiers, parsed)
		}
		o.AllowLicenseTiers = tiers
		if len(tiers) > 0 && (lic.Enabled == nil || *lic.Enabled) {
			o.Licenses = true
		}
	}
	if len(lic.DenyTiers) > 0 {
		var tiers []string
		for _, raw := range lic.DenyTiers {
			parsed, err := parseLicenseTiers(raw)
			if err != nil {
				return fmt.Errorf("config licenses.deny_tiers: %w", err)
			}
			tiers = mergeUniqueStrings(tiers, parsed)
		}
		o.DenyLicenseTiers = tiers
		if len(tiers) > 0 && (lic.Enabled == nil || *lic.Enabled) {
			o.Licenses = true
		}
	}
	if !flagSet("--allow-license") && len(lic.AllowLicenses) > 0 {
		o.AllowLicenses = mergeUniqueStrings(nil, lic.AllowLicenses)
		if lic.Enabled == nil || *lic.Enabled {
			o.Licenses = true
		}
	}
	if !flagSet("--deny-license") && len(lic.DenyLicenses) > 0 {
		o.DenyLicenses = mergeUniqueStrings(nil, lic.DenyLicenses)
		if lic.Enabled == nil || *lic.Enabled {
			o.Licenses = true
		}
	}

	// Re-apply auto-enrichment when policy triggers KEV/EPSS from config
	if o.KEVOnly || o.FailOnKEV {
		o.Enrichments = mergeUniqueStrings(o.Enrichments, []string{"kev"})
	}
	if o.MinEPSS > 0 || o.FailOnEPSS > 0 || o.Sort == "epss" {
		o.Enrichments = mergeUniqueStrings(o.Enrichments, []string{"epss"})
	}

	return nil
}

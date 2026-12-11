package cli

import (
	"testing"

	"pkg-assess/internal/model"
)

func TestParseArgs_V11FilteringGroupingPolicyAndFormats(t *testing.T) {
	args := []string{
		"scan", "./repo",
		"--format", "sarif",
		"--severity", "critical,high",
		"--min-severity", "high",
		"--fixable-only",
		"--prod-only",
		"--exclude-optional",
		"--direct-only",
		"--exclude-advisory", "CVE-2026-1234",
		"--group-by", "package",
		"--view", "summary",
		"--sort", "count",
		"--limit", "25",
		"--show-coverage", "gaps",
		"--max-width", "120",
		"--fail-on-fixable-only",
		"--ignore-dev-in-policy",
		"--fail-on-unassessed",
		"--min-coverage", "80.5",
		"--filter-affects-policy",
	}
	opts, err := ParseArgs(args)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if opts.Format != "sarif" || opts.GroupBy != "package" || opts.View != "summary" || opts.Sort != "count" || opts.Limit != 25 || opts.ShowCoverage != "gaps" || opts.MaxWidth != 120 {
		t.Errorf("unexpected display opts: %+v", opts)
	}
	if !opts.FixableOnly || !opts.ProdOnly || !opts.ExcludeOptional || !opts.DirectOnly || opts.MinSeverity != model.SeverityHigh || len(opts.Severities) != 2 {
		t.Errorf("unexpected filter opts: %+v", opts)
	}
	if !opts.FailOnFixableOnly || !opts.IgnoreDevInPolicy || !opts.FailOnUnassessed || opts.MinCoverage != 80.5 || !opts.FilterAffectsPolicy {
		t.Errorf("unexpected policy opts: %+v", opts)
	}
	if len(opts.ExcludeAdvisories) != 1 || opts.ExcludeAdvisories[0] != "CVE-2026-1234" {
		t.Errorf("unexpected exclude advisories: %v", opts.ExcludeAdvisories)
	}
}

func TestParseArgs_V11InvalidFlags(t *testing.T) {
	bad := [][]string{
		{"scan", "--fixable-only", "--unfixable-only"},
		{"scan", "--severity", "urgent"},
		{"scan", "--min-severity", "unknown"},
		{"scan", "--group-by", "ecosystem"},
		{"scan", "--view", "verbose"},
		{"scan", "--sort", "date"},
		{"scan", "--limit", "-1"},
		{"scan", "--show-coverage", "none"},
		{"scan", "--max-width", "40"},
		{"scan", "--min-coverage", "105"},
		{"scan", "--exclude-advisory", ""},
	}
	for _, tc := range bad {
		if _, err := ParseArgs(tc); err == nil {
			t.Errorf("expected error for invalid args %v", tc)
		}
	}
}

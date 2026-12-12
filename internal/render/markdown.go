package render

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/mpsoares/vigil/internal/model"
)

// FormatMarkdown renders an AssessmentReport as PR-friendly GitHub/Azure DevOps Markdown.
func FormatMarkdown(report model.AssessmentReport, opts RenderOptions) []byte {
	var b bytes.Buffer

	fmt.Fprintf(&b, "# vigil Vulnerability Report\n\n")
	fmt.Fprintf(&b, "- **Target:** `%s`\n", mdEscape(report.Metadata.TargetPath))
	fmt.Fprintf(&b, "- **Timestamp (UTC):** `%s`\n", mdEscape(report.Metadata.ScanTimestamp))
	fmt.Fprintf(&b, "- **Advisory Source:** %s\n", mdEscape(report.Metadata.AdvisorySource))
	if len(report.Metadata.EnrichmentSources) > 0 {
		fmt.Fprintf(&b, "- **Threat Intel Enrichment:** %s\n", mdEscape(strings.Join(report.Metadata.EnrichmentSources, ", ")))
	}
	fmt.Fprintf(&b, "- **Assessment Status:** `%s` | **Policy Status:** `%s` (`--fail-on %s`)\n",
		report.AssessmentStatus, report.PolicyStatus, mdEscape(report.Metadata.EffectiveOptions.FailOn))
	if report.BaselineSummary != nil {
		bs := report.BaselineSummary
		fmt.Fprintf(&b, "- **Baseline Diff (`%s`):** New: `%d` | Existing: `%d` | Resolved: `%d`\n",
			mdEscape(bs.BaselinePath), bs.NewCount, bs.ExistingCount, bs.ResolvedCount)
	}

	eligible := report.Coverage.Discovered - report.Coverage.Excluded
	fmt.Fprintf(&b, "- **Coverage:** `%d/%d` eligible projects assessed (`%.1f%%`) — Unassessed: `%d`, Unsupported: `%d`, Failed: `%d`, Excluded: `%d`\n\n",
		report.Coverage.Assessed, eligible, report.Coverage.CoveragePercent,
		report.Coverage.Unassessed, report.Coverage.Unsupported, report.Coverage.Failed, report.Coverage.Excluded)

	if eligible > 0 && report.Coverage.Assessed < eligible {
		var gapParts []string
		if report.Coverage.Failed > 0 {
			gapParts = append(gapParts, fmt.Sprintf("%d failed", report.Coverage.Failed))
		}
		if report.Coverage.Unassessed > 0 {
			gapParts = append(gapParts, fmt.Sprintf("%d unassessed", report.Coverage.Unassessed))
		}
		if report.Coverage.Unsupported > 0 {
			gapParts = append(gapParts, fmt.Sprintf("%d unsupported", report.Coverage.Unsupported))
		}
		hint := ""
		if report.Coverage.Unassessed > 0 && !report.Metadata.EffectiveOptions.AllowRestore {
			hint = " Run `dotnet restore` (or `--allow-restore`) / `npm install --package-lock-only` for full coverage."
		}
		fmt.Fprintf(&b, "> **Warning:** %d of %d eligible projects assessed (%.1f%%) — %s.%s\n\n",
			report.Coverage.Assessed, eligible, report.Coverage.CoveragePercent, strings.Join(gapParts, ", "), hint)
	}

	// Summary table
	fmt.Fprintf(&b, "## Summary\n\n")
	fmt.Fprintf(&b, "| Critical | High | Medium | Low | Unknown | Unique Advisories | Affected Packages | Prod | Dev-only | Fixable |\n")
	fmt.Fprintf(&b, "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	fmt.Fprintf(&b, "| %d | %d | %d | %d | %d | %d | %d | %d | %d | %d |\n\n",
		report.Metrics.BySeverity.Critical,
		report.Metrics.BySeverity.High,
		report.Metrics.BySeverity.Medium,
		report.Metrics.BySeverity.Low,
		report.Metrics.BySeverity.Unknown,
		report.Metrics.UniqueAdvisories,
		report.Metrics.AffectedPackageVersions,
		report.Metrics.ProdFindings,
		report.Metrics.DevOnlyFindings,
		report.Metrics.FixableFindings,
	)

	if report.Metrics.FilteredOutFindings > 0 {
		fmt.Fprintf(&b, "_Showing **%d** of **%d** findings (%d filtered out by active CLI filters)._\n\n",
			report.Metrics.DisplayedFindings, report.Metrics.TotalFindings, report.Metrics.FilteredOutFindings)
	}

	// Findings
	fmt.Fprintf(&b, "## Findings\n\n")
	if len(report.Findings) == 0 {
		if report.Metrics.TotalFindings > 0 && report.Metrics.FilteredOutFindings > 0 {
			fmt.Fprintf(&b, "No findings matched the active filters (%d findings were filtered out).\n\n", report.Metrics.FilteredOutFindings)
		} else {
			fmt.Fprintf(&b, "No known vulnerabilities found within scanned scope (`%d` assessed inventories) using %s as of `%s`.\n\n",
				report.Coverage.Assessed, mdEscape(report.Metadata.AdvisorySource), mdEscape(report.Metadata.ScanTimestamp))
		}
	} else if opts.GroupBy == "package" || opts.View == "summary" {
		groups := GroupFindingsByPackage(report.Findings, opts.Sort)
		shown := groups
		if opts.Limit > 0 && opts.Limit < len(shown) {
			shown = shown[:opts.Limit]
		}
		fmt.Fprintf(&b, "| Max Severity | Ecosystem | Package | Version | Context | Advisories | Recommended Target Fix | Projects |\n")
		fmt.Fprintf(&b, "| --- | --- | --- | --- | --- | --- | --- | ---: |\n")
		for _, g := range shown {
			sev := strings.ToUpper(string(g.MaxSeverity))
			if g.MaxRawScore != nil {
				sev = fmt.Sprintf("%s (%.1f)", sev, *g.MaxRawScore)
			}
			if g.HasKEV {
				sev += " `KEV`"
			}
			if g.MaxEPSS != nil {
				sev += fmt.Sprintf(" (EPSS %.1f%%)", *g.MaxEPSS*100)
			}
			if g.BaselineStatus != "" {
				sev += " `" + strings.ToUpper(g.BaselineStatus) + "`"
			}
			fix := "none listed"
			if g.TargetFix != "" {
				fix = "`>= " + mdEscape(g.TargetFix) + "`"
			}
			ctxBadge := "`" + formatContextBadge(g.Relationship, g.IsDev, g.IsOptional) + "`"
			if len(g.DependencyPath) > 0 {
				ctxBadge += "<br>Introduced by: `" + mdEscape(strings.Join(g.DependencyPath, " -> ")) + "`"
			}
			fmt.Fprintf(&b, "| **%s** | %s | `%s` | `%s` | %s | %d (%s) | %s | %d |\n",
				sev, g.Ecosystem, mdEscape(g.Name), mdEscape(g.ResolvedVersion),
				ctxBadge,
				g.AdvisoryCount, formatSeverityChips(g.Counts), fix, len(g.Projects))
		}
		b.WriteByte('\n')
	} else {
		shown := report.Findings
		if opts.Limit > 0 && opts.Limit < len(shown) {
			shown = shown[:opts.Limit]
		}
		fmt.Fprintf(&b, "| Severity | Ecosystem | Package | Version | Context | Advisory | Recommended Fix | Summary |\n")
		fmt.Fprintf(&b, "| --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, f := range shown {
			sev := strings.ToUpper(string(f.Severity.Normalized))
			if f.Severity.RawScore != nil {
				sev = fmt.Sprintf("%s (%.1f)", sev, *f.Severity.RawScore)
			}
			if f.ThreatIntel != nil {
				if f.ThreatIntel.KnownExploited {
					sev += " `KEV`"
				}
				if f.ThreatIntel.EPSSScore != nil {
					sev += fmt.Sprintf(" (EPSS %.1f%%)", *f.ThreatIntel.EPSSScore*100)
				}
			}
			if f.BaselineStatus != "" {
				sev += " `" + strings.ToUpper(f.BaselineStatus) + "`"
			}
			fix := "none listed"
			if f.RecommendedFix != "" {
				fix = "`" + mdEscape(f.RecommendedFix) + "`"
			}
			summaryCell := mdEscape(truncateText(f.Advisory.Summary, 100))
			if len(f.DependencyPath) > 0 {
				chain := "Introduced by: `" + mdEscape(strings.Join(f.DependencyPath, " -> ")) + "`"
				if summaryCell != "" {
					summaryCell += "<br>" + chain
				} else {
					summaryCell = chain
				}
			}
			fmt.Fprintf(&b, "| **%s** | %s | `%s` | `%s` | `%s` | `%s` | %s | %s |\n",
				sev, f.Package.Ecosystem, mdEscape(f.Package.Name), mdEscape(f.Package.ResolvedVersion),
				formatContextBadge(f.DependencyContext.Relationship, f.DependencyContext.IsDev, f.DependencyContext.IsOptional),
				mdEscape(f.Advisory.ID), fix, summaryCell)
		}
		b.WriteByte('\n')
	}

	// Collapsible coverage & snapshots
	if len(report.Coverage.Items) > 0 {
		fmt.Fprintf(&b, "<details>\n<summary>Coverage Details (%d discovered items)</summary>\n\n", len(report.Coverage.Items))
		fmt.Fprintf(&b, "| Status | Ecosystem | Project | Reason |\n| --- | --- | --- | --- |\n")
		for _, item := range report.Coverage.Items {
			fmt.Fprintf(&b, "| `%s` | %s | `%s` | %s |\n", item.Status, mdEscape(item.Ecosystem), mdEscape(item.ProjectPath), mdEscape(item.Reason))
		}
		fmt.Fprintf(&b, "\n</details>\n\n")
	}

	if report.Licenses != nil {
		lic := report.Licenses
		fmt.Fprintf(&b, "## License Inventory (%d packages)\n\n", lic.TotalPackages)
		fmt.Fprintf(&b, "| Permissive | Weak-Copyleft | Strong-Copyleft | Unknown | Policy Violations |\n| ---: | ---: | ---: | ---: | ---: |\n")
		fmt.Fprintf(&b, "| %d | %d | %d | %d | %d |\n\n",
			lic.ByTier.Permissive, lic.ByTier.WeakCopyleft, lic.ByTier.StrongCopyleft, lic.ByTier.Unknown, len(lic.PolicyViolations))
		if len(lic.PolicyViolations) > 0 {
			fmt.Fprintf(&b, "| Tier | Ecosystem | Package | Version | License |\n| --- | --- | --- | --- | --- |\n")
			for _, v := range lic.PolicyViolations {
				fmt.Fprintf(&b, "| **%s** | %s | `%s` | `%s` | `%s` |\n",
					strings.ToUpper(v.Tier), v.Ecosystem, mdEscape(v.Package), mdEscape(v.ResolvedVersion), mdEscape(v.License))
			}
			b.WriteByte('\n')
		}
	}

	if len(report.SuppressedFindings) > 0 {
		fmt.Fprintf(&b, "## Suppressed Findings (%d)\n\n", len(report.SuppressedFindings))
		fmt.Fprintf(&b, "| Advisory | Package | Version | Reason | Author | Expires |\n| --- | --- | --- | --- | --- | --- |\n")
		for _, sf := range report.SuppressedFindings {
			fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | %s | %s | `%s` |\n",
				mdEscape(sf.Finding.Advisory.ID), mdEscape(sf.Finding.Package.Name), mdEscape(sf.Finding.Package.ResolvedVersion),
				mdEscape(sf.Reason), mdEscape(sf.Author), mdEscape(sf.Expires))
		}
		b.WriteByte('\n')
	}
	if len(report.ExpiredSuppressions) > 0 {
		fmt.Fprintf(&b, "## Expired Suppressions Warning (%d)\n\n", len(report.ExpiredSuppressions))
		for _, exp := range report.ExpiredSuppressions {
			fmt.Fprintf(&b, "- **Expired %s** (`%s`): %s\n", mdEscape(exp.Expires), mdEscape(exp.ID), mdEscape(exp.Message))
		}
		b.WriteByte('\n')
	}

	if len(report.OperationalErrors) > 0 {
		fmt.Fprintf(&b, "## Operational Errors\n\n")
		for _, oe := range report.OperationalErrors {
			fmt.Fprintf(&b, "- `[%s]` (`%s`): %s\n", mdEscape(oe.Code), mdEscape(oe.Scope), mdEscape(oe.Message))
		}
		b.WriteByte('\n')
	}

	fmt.Fprintf(&b, "---\n\n_%s_  \n_%s_\n", mdEscape(report.Metadata.ScopeDisclaimer), mdEscape(report.Metadata.AssessmentBoundary))
	return b.Bytes()
}

func mdEscape(s string) string {
	clean := SanitizeTerminalText(s)
	clean = strings.ReplaceAll(clean, "|", "\\|")
	return clean
}

package render

import (
	"bytes"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/mpsoares/vigil/internal/model"
)

var (
	// Matches ANSI CSI sequences (ESC [ ... final byte), OSC sequences (ESC ] ... BEL or ST), and 2-byte ESC sequences.
	ansiEscapeRe = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]`)
)

// SanitizeTerminalText strips ANSI escape sequences and control characters from untrusted strings
// before rendering to terminal stdout.
func SanitizeTerminalText(s string) string {
	cleaned := ansiEscapeRe.ReplaceAllString(s, "")
	var b strings.Builder
	b.Grow(len(cleaned))
	for _, r := range cleaned {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			continue
		case unicode.IsControl(r):
			continue
		default:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

// FormatTable renders an AssessmentReport using default compact table options.
func FormatTable(report model.AssessmentReport, useColor bool) []byte {
	return FormatTableWithOptions(report, DefaultRenderOptions(useColor))
}

// FormatTableWithOptions renders an AssessmentReport as a concise, ANSI-safe table report
// supporting executive summaries, collapsed coverage, package/project/finding grouping, and bounded widths.
func FormatTableWithOptions(report model.AssessmentReport, opts RenderOptions) []byte {
	if opts.GroupBy == "" {
		opts.GroupBy = "finding"
	}
	if opts.View == "" {
		opts.View = "compact"
	}
	if opts.ShowCoverage == "" {
		opts.ShowCoverage = "summary"
	}

	var b bytes.Buffer
	useColor := opts.UseColor

	// 1. Executive Header
	fmt.Fprintf(&b, "vigil v%s  |  Target: %s\n", SanitizeTerminalText(report.Metadata.ToolVersion), SanitizeTerminalText(report.Metadata.TargetPath))
	fmt.Fprintf(&b, "Timestamp (UTC): %s  |  Advisory Source: %s\n", SanitizeTerminalText(report.Metadata.ScanTimestamp), SanitizeTerminalText(report.Metadata.AdvisorySource))
	if len(report.Metadata.EnrichmentSources) > 0 {
		fmt.Fprintf(&b, "Threat Intel Enrichment: %s\n", strings.Join(sanitizeSlice(report.Metadata.EnrichmentSources), ", "))
	}
	fmt.Fprintf(&b, "Assessment Status: %s  |  Policy Status: %s (fail-on: %s, fail-on-unknown: %t)\n",
		colorStatus(string(report.AssessmentStatus), useColor),
		colorStatus(string(report.PolicyStatus), useColor),
		SanitizeTerminalText(report.Metadata.EffectiveOptions.FailOn),
		report.Metadata.EffectiveOptions.FailOnUnknown,
	)
	if report.BaselineSummary != nil {
		bs := report.BaselineSummary
		fmt.Fprintf(&b, "Baseline Diff (%s): New: %d | Existing: %d | Resolved: %d",
			SanitizeTerminalText(bs.BaselinePath), bs.NewCount, bs.ExistingCount, bs.ResolvedCount)
		if bs.NewlyKEVCount > 0 {
			fmt.Fprintf(&b, " | Newly KEV: %d", bs.NewlyKEVCount)
		}
		b.WriteByte('\n')
	}

	// Prominent coverage percentage + warning when projects are unassessed
	eligible := report.Coverage.Discovered - report.Coverage.Excluded
	fmt.Fprintf(&b, "Coverage: %d/%d eligible projects assessed (%.1f%%)", report.Coverage.Assessed, eligible, report.Coverage.CoveragePercent)
	if report.Coverage.Unassessed > 0 || report.Coverage.Unsupported > 0 || report.Coverage.Failed > 0 {
		var gaps []string
		if report.Coverage.Unassessed > 0 {
			gaps = append(gaps, fmt.Sprintf("%d unassessed", report.Coverage.Unassessed))
		}
		if report.Coverage.Unsupported > 0 {
			gaps = append(gaps, fmt.Sprintf("%d unsupported", report.Coverage.Unsupported))
		}
		if report.Coverage.Failed > 0 {
			gaps = append(gaps, fmt.Sprintf("%d failed", report.Coverage.Failed))
		}
		fmt.Fprintf(&b, "  [%s]", strings.Join(gaps, ", "))
	}
	b.WriteByte('\n')
	if report.Coverage.Unassessed > 0 && eligible > 0 && report.Coverage.CoveragePercent < 100 {
		fmt.Fprintf(&b, "  WARNING: %d of %d eligible projects were NOT assessed. Run 'dotnet restore' (or --allow-restore) / 'npm install --package-lock-only' for full coverage.\n",
			report.Coverage.Unassessed, eligible)
	}

	if report.Metadata.WithdrawnFiltered > 0 {
		fmt.Fprintf(&b, "Withdrawn Advisories Excluded: %d\n", report.Metadata.WithdrawnFiltered)
	}
	b.WriteByte('\n')

	// 2. Executive Metrics & Breakdown
	fmt.Fprintf(&b, "Metrics:\n")
	fmt.Fprintf(&b, "  Unique Advisories:         %d\n", report.Metrics.UniqueAdvisories)
	fmt.Fprintf(&b, "  Affected Package Versions: %d\n", report.Metrics.AffectedPackageVersions)
	fmt.Fprintf(&b, "  Affected Occurrences:      %d\n", report.Metrics.AffectedOccurrences)
	if report.Metrics.FilteredOutFindings > 0 {
		fmt.Fprintf(&b, "  Displayed Findings:        %d of %d (%d filtered out by active filters)\n",
			report.Metrics.DisplayedFindings, report.Metrics.TotalFindings, report.Metrics.FilteredOutFindings)
	}
	fmt.Fprintf(&b, "  By Severity:               CRITICAL %d | HIGH %d | MEDIUM %d | LOW %d | UNKNOWN %d\n",
		report.Metrics.BySeverity.Critical,
		report.Metrics.BySeverity.High,
		report.Metrics.BySeverity.Medium,
		report.Metrics.BySeverity.Low,
		report.Metrics.BySeverity.Unknown,
	)
	scopeLine := fmt.Sprintf("  By Scope:                  Prod %d | Dev-only %d | Direct %d | Transitive %d | Fixable %d | Unfixable %d",
		report.Metrics.ProdFindings,
		report.Metrics.DevOnlyFindings,
		report.Metrics.DirectFindings,
		report.Metrics.TransitiveFindings,
		report.Metrics.FixableFindings,
		report.Metrics.UnfixableFindings,
	)
	if len(report.Metadata.EnrichmentSources) > 0 || report.Metrics.KnownExploitedFindings > 0 {
		scopeLine += fmt.Sprintf(" | CISA KEV %d", report.Metrics.KnownExploitedFindings)
	}
	b.WriteString(scopeLine + "\n")
	b.WriteByte('\n')

	// 3. Findings Section (placed BEFORE verbose coverage details so developers see risk immediately!)
	writeFindingsSection(&b, report, opts)

	// 4. Coverage Summary (smartly collapsed by default on large repos)
	writeCoverageSection(&b, report, opts)

	// 5. Assessed Inventory Snapshots (SHA-256)
	if len(report.Metadata.AssessedFiles) > 0 {
		fmt.Fprintf(&b, "Assessed Inventory Snapshots (SHA-256):\n")
		maxSnap := len(report.Metadata.AssessedFiles)
		if opts.ShowCoverage == "summary" && maxSnap > 10 {
			maxSnap = 10
		}
		for i := 0; i < maxSnap; i++ {
			f := report.Metadata.AssessedFiles[i]
			fmt.Fprintf(&b, "  - %s (%s): %s\n",
				SanitizeTerminalText(f.Path),
				SanitizeTerminalText(f.Kind),
				SanitizeTerminalText(f.SHA256),
			)
		}
		if len(report.Metadata.AssessedFiles) > maxSnap {
			fmt.Fprintf(&b, "  ... and %d more assessed inventories (use --show-coverage all or --format json to view all)\n", len(report.Metadata.AssessedFiles)-maxSnap)
		}
		b.WriteByte('\n')
	}

	// 5a. Opt-in License Inventory Summary
	if report.Licenses != nil {
		lic := report.Licenses
		fmt.Fprintf(&b, "License Inventory (%d unique packages): Permissive: %d | Weak-Copyleft: %d | Strong-Copyleft: %d | Unknown: %d\n",
			lic.TotalPackages, lic.ByTier.Permissive, lic.ByTier.WeakCopyleft, lic.ByTier.StrongCopyleft, lic.ByTier.Unknown)
		if len(lic.PolicyViolations) > 0 {
			fmt.Fprintf(&b, "  License Policy Violations (%d):\n", len(lic.PolicyViolations))
			for _, v := range lic.PolicyViolations {
				fmt.Fprintf(&b, "    - [%s] %s %s@%s — %s\n",
					strings.ToUpper(v.Tier),
					SanitizeTerminalText(string(v.Ecosystem)),
					SanitizeTerminalText(v.Package),
					SanitizeTerminalText(v.ResolvedVersion),
					SanitizeTerminalText(v.License),
				)
			}
		}
		b.WriteByte('\n')
	}

	// 5b. Suppressed Findings & Expired Suppression Warnings
	if len(report.SuppressedFindings) > 0 {
		fmt.Fprintf(&b, "Suppressed Findings (%d):\n", len(report.SuppressedFindings))
		for _, sf := range report.SuppressedFindings {
			authorPart := ""
			if sf.Author != "" {
				authorPart = " by " + SanitizeTerminalText(sf.Author)
			}
			fmt.Fprintf(&b, "  - [%s] %s %s@%s (%s) — %s (expires %s%s)\n",
				strings.ToUpper(string(sf.Finding.Severity.Normalized)),
				SanitizeTerminalText(string(sf.Finding.Package.Ecosystem)),
				SanitizeTerminalText(sf.Finding.Package.Name),
				SanitizeTerminalText(sf.Finding.Package.ResolvedVersion),
				SanitizeTerminalText(sf.Finding.Advisory.ID),
				SanitizeTerminalText(sf.Reason),
				SanitizeTerminalText(sf.Expires),
				authorPart,
			)
		}
		b.WriteByte('\n')
	}
	if len(report.ExpiredSuppressions) > 0 {
		fmt.Fprintf(&b, "Expired Suppressions Warning (%d):\n", len(report.ExpiredSuppressions))
		for _, exp := range report.ExpiredSuppressions {
			fmt.Fprintf(&b, "  - [EXPIRED %s] %s: %s\n",
				SanitizeTerminalText(exp.Expires),
				SanitizeTerminalText(exp.ID),
				SanitizeTerminalText(exp.Message),
			)
		}
		b.WriteByte('\n')
	}

	// 6. Operational Errors
	if len(report.OperationalErrors) > 0 {
		fmt.Fprintf(&b, "Operational Errors (%d):\n", len(report.OperationalErrors))
		for _, oe := range report.OperationalErrors {
			if oe.Scope != "" {
				fmt.Fprintf(&b, "  - [%s] (%s): %s\n", SanitizeTerminalText(oe.Code), SanitizeTerminalText(oe.Scope), SanitizeTerminalText(oe.Message))
			} else {
				fmt.Fprintf(&b, "  - [%s]: %s\n", SanitizeTerminalText(oe.Code), SanitizeTerminalText(oe.Message))
			}
		}
		b.WriteByte('\n')
	}

	if len(report.SupplyChainSignals) > 0 {
		fmt.Fprintf(&b, "Supply-Chain & Health Signals (%d):\n", len(report.SupplyChainSignals))
		for _, sig := range report.SupplyChainSignals {
			extra := ""
			if sig.SimilarTo != "" {
				extra = fmt.Sprintf(" (similar to %s)", SanitizeTerminalText(sig.SimilarTo))
			} else if sig.Alternative != "" {
				extra = fmt.Sprintf(" (use %s)", SanitizeTerminalText(sig.Alternative))
			}
			fmt.Fprintf(&b, "  - [%s/%s] %s %s@%s%s: %s\n",
				strings.ToUpper(string(sig.Severity)),
				strings.ToUpper(sig.Kind),
				SanitizeTerminalText(string(sig.Ecosystem)),
				SanitizeTerminalText(sig.Package),
				SanitizeTerminalText(sig.ResolvedVersion),
				extra,
				SanitizeTerminalText(sig.Message),
			)
		}
		b.WriteByte('\n')
	}

	// 7. Shared Notes, Boundary & Scope Disclaimer (printed ONCE instead of per-row!)
	if report.Metrics.FixableFindings > 0 {
		fmt.Fprintf(&b, "Remediation Note: Published fixed versions are sourced from OSV affected ranges; upgrade compatibility and transitive resolution are unverified.\n")
	}
	fmt.Fprintf(&b, "Scope Disclaimer: %s\n", SanitizeTerminalText(report.Metadata.ScopeDisclaimer))
	fmt.Fprintf(&b, "Assessment Boundary: %s\n", SanitizeTerminalText(report.Metadata.AssessmentBoundary))

	return b.Bytes()
}

func writeFindingsSection(b *bytes.Buffer, report model.AssessmentReport, opts RenderOptions) {
	if len(report.Findings) == 0 {
		fmt.Fprintf(b, "Findings:\n")
		if report.Metrics.TotalFindings > 0 && report.Metrics.FilteredOutFindings > 0 {
			fmt.Fprintf(b, "  No findings matched the active display filters (%d total findings were filtered out).\n\n", report.Metrics.FilteredOutFindings)
			return
		}
		fmt.Fprintf(b, "  No known vulnerabilities found within scanned scope (%d assessed inventories) using %s as of %s.\n\n",
			report.Coverage.Assessed,
			SanitizeTerminalText(report.Metadata.AdvisorySource),
			SanitizeTerminalText(report.Metadata.ScanTimestamp),
		)
		return
	}

	// Summary view: show top 10 vulnerable packages regardless of group-by
	if opts.View == "summary" {
		pkgGroups := GroupFindingsByPackage(report.Findings, opts.Sort)
		limit := 10
		if opts.Limit > 0 {
			limit = opts.Limit
		}
		if limit > len(pkgGroups) {
			limit = len(pkgGroups)
		}
		fmt.Fprintf(b, "Top Affected Packages (showing %d of %d packages across %d findings; use --group-by package or --view compact for full list):\n",
			limit, len(pkgGroups), len(report.Findings))
		writePackageGroupTable(b, pkgGroups[:limit], opts.UseColor, opts.MaxWidth)
		b.WriteByte('\n')
		return
	}

	switch opts.GroupBy {
	case "package":
		pkgGroups := GroupFindingsByPackage(report.Findings, opts.Sort)
		shown := pkgGroups
		if opts.Limit > 0 && opts.Limit < len(shown) {
			shown = shown[:opts.Limit]
		}
		fmt.Fprintf(b, "Affected Packages (%d packages, %d findings):\n", len(pkgGroups), len(report.Findings))
		writePackageGroupTable(b, shown, opts.UseColor, opts.MaxWidth)
		if len(shown) < len(pkgGroups) {
			fmt.Fprintf(b, "  ... truncated to %d of %d packages (--limit %d)\n", len(shown), len(pkgGroups), opts.Limit)
		}
		b.WriteByte('\n')

	case "project":
		projGroups := GroupFindingsByProject(report.Findings, opts.Sort)
		shown := projGroups
		if opts.Limit > 0 && opts.Limit < len(shown) {
			shown = shown[:opts.Limit]
		}
		fmt.Fprintf(b, "Affected Projects (%d projects, %d findings):\n", len(projGroups), len(report.Findings))
		for _, pg := range shown {
			fmt.Fprintf(b, "  Project: %s  (%d findings across %d packages | %s)\n",
				SanitizeTerminalText(pg.ProjectPath), pg.FindingCount, pg.PackageCount, formatSeverityChips(pg.Counts))
			subPkgs := GroupFindingsByPackage(pg.Findings, opts.Sort)
			writePackageGroupTable(b, subPkgs, opts.UseColor, opts.MaxWidth)
			b.WriteByte('\n')
		}
		if len(shown) < len(projGroups) {
			fmt.Fprintf(b, "  ... truncated to %d of %d projects (--limit %d)\n\n", len(shown), len(projGroups), opts.Limit)
		}

	default: // "finding"
		shown := report.Findings
		if opts.Limit > 0 && opts.Limit < len(shown) {
			shown = shown[:opts.Limit]
		}
		fmt.Fprintf(b, "Findings (%d):\n", len(report.Findings))
		writeFindingTable(b, shown, opts)
		if len(shown) < len(report.Findings) {
			fmt.Fprintf(b, "  ... truncated to %d of %d findings (--limit %d)\n", len(shown), len(report.Findings), opts.Limit)
		}
		b.WriteByte('\n')
	}
}

func writePackageGroupTable(b *bytes.Buffer, groups []PackageGroup, useColor bool, maxWidth int) {
	headers := []string{"MAX SEV", "ECOSYSTEM", "PACKAGE", "VERSION", "CONTEXT", "ADVISORIES", "TARGET FIX", "PROJECTS"}
	rows := make([][]string, 0, len(groups))
	sevs := make([]model.SeverityLevel, 0, len(groups))

	pkgCap := 34
	if maxWidth > 0 && maxWidth < 110 {
		pkgCap = 24
	}

	for _, g := range groups {
		sevStr := strings.ToUpper(string(g.MaxSeverity))
		if g.MaxRawScore != nil {
			sevStr = fmt.Sprintf("%s (%.1f)", sevStr, *g.MaxRawScore)
		}
		if g.HasKEV {
			sevStr += " [KEV]"
		}
		if g.MaxEPSS != nil {
			sevStr += fmt.Sprintf(" E:%.0f%%", *g.MaxEPSS*100)
		}
		if g.BaselineStatus != "" {
			sevStr += " [" + strings.ToUpper(g.BaselineStatus) + "]"
		}
		pkgLabel := SanitizeTerminalText(g.Name)
		if g.LocalAlias != "" {
			pkgLabel = fmt.Sprintf("%s (alias:%s)", pkgLabel, SanitizeTerminalText(g.LocalAlias))
		}
		advCell := fmt.Sprintf("%d (%s)", g.AdvisoryCount, formatSeverityChips(g.Counts))
		fixCell := "none listed"
		if g.TargetFix != "" {
			fixCell = ">= " + SanitizeTerminalText(g.TargetFix)
			if g.FixableCount < g.AdvisoryCount {
				fixCell += fmt.Sprintf(" (%d/%d)", g.FixableCount, g.AdvisoryCount)
			}
		}
		projCell := fmt.Sprintf("%d", len(g.Projects))
		if len(g.Projects) == 1 {
			projCell = truncateText(SanitizeTerminalText(g.Projects[0]), 36)
		}

		rows = append(rows, []string{
			sevStr,
			SanitizeTerminalText(string(g.Ecosystem)),
			truncateText(pkgLabel, pkgCap),
			SanitizeTerminalText(g.ResolvedVersion),
			formatContextBadge(g.Relationship, g.IsDev, g.IsOptional),
			advCell,
			fixCell,
			projCell,
		})
		sevs = append(sevs, g.MaxSeverity)
	}

	renderAlignedTable(b, headers, rows, sevs, useColor)
}

func writeFindingTable(b *bytes.Buffer, findings []model.Finding, opts RenderOptions) {
	headers := []string{"SEVERITY", "ECOSYSTEM", "PACKAGE", "VERSION", "CONTEXT", "ADVISORY", "REMEDIATION"}
	rows := make([][]string, 0, len(findings))
	sevs := make([]model.SeverityLevel, 0, len(findings))

	remMaxLen := 38
	summaryMaxLen := 110
	if opts.MaxWidth > 0 && opts.MaxWidth >= 80 {
		summaryMaxLen = opts.MaxWidth - 18
		if summaryMaxLen < 60 {
			summaryMaxLen = 60
		}
	}
	if opts.View == "detailed" {
		remMaxLen = 0
		summaryMaxLen = 0
	}

	for _, f := range findings {
		sevStr := strings.ToUpper(string(f.Severity.Normalized))
		if f.Severity.RawScore != nil {
			sevStr = fmt.Sprintf("%s (%.1f)", sevStr, *f.Severity.RawScore)
		}
		if f.ThreatIntel != nil {
			if f.ThreatIntel.KnownExploited {
				sevStr += " [KEV]"
			}
			if f.ThreatIntel.EPSSScore != nil {
				sevStr += fmt.Sprintf(" E:%.0f%%", *f.ThreatIntel.EPSSScore*100)
			}
		}
		if f.BaselineStatus != "" {
			sevStr += " [" + strings.ToUpper(f.BaselineStatus) + "]"
		}
		if f.NewlyKEV {
			sevStr += " [NEW-KEV]"
		}
		pkgLabel := SanitizeTerminalText(f.Package.Name)
		if f.Package.LocalAlias != "" {
			pkgLabel = fmt.Sprintf("%s (alias: %s)", pkgLabel, SanitizeTerminalText(f.Package.LocalAlias))
		}
		remStr := formatRemediationCompact(f, opts.View == "detailed")
		if remMaxLen > 0 {
			remStr = truncateText(remStr, remMaxLen)
		}

		rows = append(rows, []string{
			sevStr,
			SanitizeTerminalText(string(f.Package.Ecosystem)),
			pkgLabel,
			SanitizeTerminalText(f.Package.ResolvedVersion),
			formatContextBadge(f.DependencyContext.Relationship, f.DependencyContext.IsDev, f.DependencyContext.IsOptional),
			SanitizeTerminalText(f.Advisory.ID),
			SanitizeTerminalText(remStr),
		})
		sevs = append(sevs, f.Severity.Normalized)
	}

	widths := computeColumnWidths(headers, rows)
	writeTableRow(b, headers, widths, "", false)
	sep := make([]string, len(headers))
	for i, w := range widths {
		sep[i] = strings.Repeat("-", w)
	}
	writeTableRow(b, sep, widths, "", false)

	for idx, r := range rows {
		writeTableRow(b, r, widths, sevs[idx], opts.UseColor)
		f := findings[idx]

		if opts.View == "detailed" {
			if f.Advisory.Summary != "" {
				fmt.Fprintf(b, "    Summary:     %s\n", SanitizeTerminalText(f.Advisory.Summary))
			}
			if len(f.Advisory.Aliases) > 0 {
				cleanAliases := sanitizeSlice(f.Advisory.Aliases)
				fmt.Fprintf(b, "    Aliases:     %s\n", strings.Join(cleanAliases, ", "))
			}
			fmt.Fprintf(b, "    Locations:   %s\n", formatLocationsLine(f.Locations))
			if len(f.DependencyPath) > 0 {
				fmt.Fprintf(b, "    Introduced By: %s\n", strings.Join(sanitizeSlice(f.DependencyPath), " -> "))
			}
			if len(f.Limitations) > 0 {
				fmt.Fprintf(b, "    Caveats:     %s\n", strings.Join(sanitizeSlice(f.Limitations), " "))
			}
		} else {
			// Compact view: 1 concise sub-line with summary + alias, avoiding repeated 110-char caveats.
			var metaParts []string
			if f.Advisory.Summary != "" {
				metaParts = append(metaParts, truncateText(SanitizeTerminalText(f.Advisory.Summary), summaryMaxLen))
			}
			if len(f.Advisory.Aliases) > 0 {
				metaParts = append(metaParts, "["+SanitizeTerminalText(f.Advisory.Aliases[0])+"]")
			}
			if len(metaParts) > 0 {
				fmt.Fprintf(b, "    %s\n", strings.Join(metaParts, " "))
			}
			if len(f.DependencyPath) > 0 {
				fmt.Fprintf(b, "    Introduced By: %s\n", strings.Join(sanitizeSlice(f.DependencyPath), " -> "))
			}
			if len(f.Locations) > 1 {
				fmt.Fprintf(b, "    Locations (%d): %s\n", len(f.Locations), truncateText(formatLocationsLine(f.Locations), summaryMaxLen))
			}
		}
	}
}

func writeCoverageSection(b *bytes.Buffer, report model.AssessmentReport, opts RenderOptions) {
	fmt.Fprintf(b, "Coverage Summary:\n")
	fmt.Fprintf(b, "  Discovered: %d | Assessed: %d | Unassessed: %d | Excluded: %d | Unsupported: %d | Failed: %d (%.1f%% assessed)\n",
		report.Coverage.Discovered,
		report.Coverage.Assessed,
		report.Coverage.Unassessed,
		report.Coverage.Excluded,
		report.Coverage.Unsupported,
		report.Coverage.Failed,
		report.Coverage.CoveragePercent,
	)

	// Show every item directly when explicitly requested or when the repo is small (<= 10 items).
	if opts.ShowCoverage == "all" || len(report.Coverage.Items) <= 10 {
		for _, item := range report.Coverage.Items {
			writeCoverageItemLine(b, item, opts.ShowCoverage == "all")
		}
	} else if opts.ShowCoverage == "gaps" {
		for _, item := range report.Coverage.Items {
			if item.Status == model.CoverageAssessed {
				continue
			}
			writeCoverageItemLine(b, item, false)
		}
	} else {
		// Summary mode on large repos: list assessed projects + group repetitive gaps by (status, ecosystem, reason).
		assessedShown := 0
		type gapKey struct {
			status model.CoverageStatus
			eco    string
			reason string
		}
		gapCounts := make(map[gapKey]int)
		gapSamples := make(map[gapKey][]string)

		for _, item := range report.Coverage.Items {
			if item.Status == model.CoverageAssessed {
				if assessedShown < 10 {
					writeCoverageItemLine(b, item, false)
				}
				assessedShown++
				continue
			}
			k := gapKey{status: item.Status, eco: item.Ecosystem, reason: item.Reason}
			gapCounts[k]++
			if len(gapSamples[k]) < 3 {
				gapSamples[k] = append(gapSamples[k], item.ProjectPath)
			}
		}
		if assessedShown > 10 {
			fmt.Fprintf(b, "  ... and %d more assessed projects\n", assessedShown-10)
		}

		keys := make([]gapKey, 0, len(gapCounts))
		for k := range gapCounts {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			if keys[i].status != keys[j].status {
				return keys[i].status < keys[j].status
			}
			if keys[i].eco != keys[j].eco {
				return keys[i].eco < keys[j].eco
			}
			return keys[i].reason < keys[j].reason
		})
		for _, k := range keys {
			cnt := gapCounts[k]
			fmt.Fprintf(b, "  - [%s] (%s) %d project(s): %s\n",
				strings.ToUpper(string(k.status)),
				SanitizeTerminalText(k.eco),
				cnt,
				SanitizeTerminalText(k.reason),
			)
			if cnt <= 3 {
				for _, s := range gapSamples[k] {
					fmt.Fprintf(b, "      • %s\n", SanitizeTerminalText(s))
				}
			} else {
				fmt.Fprintf(b, "      Examples: %s ... (+%d more; pass --show-coverage all to list all)\n",
					strings.Join(sanitizeSlice(gapSamples[k]), ", "), cnt-len(gapSamples[k]))
			}
		}
	}

	if len(report.Coverage.UnresolvedItems) > 0 {
		fmt.Fprintf(b, "  Unresolved Inventory Items (%d):\n", len(report.Coverage.UnresolvedItems))
		for _, u := range report.Coverage.UnresolvedItems {
			fmt.Fprintf(b, "    - (%s) %s in %s: %s\n",
				SanitizeTerminalText(u.Ecosystem),
				SanitizeTerminalText(u.Name),
				SanitizeTerminalText(u.ProjectPath),
				SanitizeTerminalText(u.Reason),
			)
		}
	}
	if len(report.Coverage.ExcludedPackages) > 0 {
		fmt.Fprintf(b, "  Excluded Packages (%d, not queried against OSV):\n", len(report.Coverage.ExcludedPackages))
		for _, ep := range report.Coverage.ExcludedPackages {
			fmt.Fprintf(b, "    - (%s) %s@%s in %s [%s] (pattern: %s)\n",
				SanitizeTerminalText(string(ep.Ecosystem)),
				SanitizeTerminalText(ep.Name),
				SanitizeTerminalText(ep.ResolvedVersion),
				SanitizeTerminalText(ep.ProjectPath),
				SanitizeTerminalText(ep.Context),
				SanitizeTerminalText(ep.Pattern),
			)
		}
	}
	if len(report.Coverage.ExcludedAdvisories) > 0 {
		fmt.Fprintf(b, "  Excluded Advisories (%d): %s\n",
			len(report.Coverage.ExcludedAdvisories),
			strings.Join(sanitizeSlice(report.Coverage.ExcludedAdvisories), ", "),
		)
	}
	b.WriteByte('\n')
}

func writeCoverageItemLine(b *bytes.Buffer, item model.CoverageItem, includeAction bool) {
	line := fmt.Sprintf("  - [%s] (%s) %s", strings.ToUpper(string(item.Status)), SanitizeTerminalText(item.Ecosystem), SanitizeTerminalText(item.ProjectPath))
	if item.InventoryPath != "" && item.InventoryPath != item.ProjectPath {
		line += fmt.Sprintf(" -> %s", SanitizeTerminalText(item.InventoryPath))
	}
	if item.Reason != "" {
		line += fmt.Sprintf(" (%s)", SanitizeTerminalText(item.Reason))
	}
	b.WriteString(line + "\n")
	if includeAction && item.Instructions != "" {
		fmt.Fprintf(b, "      Action: %s\n", SanitizeTerminalText(item.Instructions))
	}
}

func formatRemediationCompact(f model.Finding, detailed bool) string {
	if len(f.Remediation) == 0 {
		return "none listed"
	}
	if detailed {
		parts := make([]string, 0, len(f.Remediation))
		for _, r := range f.Remediation {
			parts = append(parts, r.Type+": "+r.Version)
		}
		return strings.Join(parts, ", ")
	}
	if f.RecommendedFix != "" {
		fixedCount := 0
		for _, r := range f.Remediation {
			if r.Type == "fixed" {
				fixedCount++
			}
		}
		if fixedCount > 1 {
			return fmt.Sprintf("fixed: %s (+%d)", f.RecommendedFix, fixedCount-1)
		}
		return "fixed: " + f.RecommendedFix
	}
	// Only last_affected available
	return fmt.Sprintf("%s: %s", f.Remediation[0].Type, f.Remediation[0].Version)
}

func formatLocationsLine(locs []model.FindingLocation) string {
	parts := make([]string, 0, len(locs))
	for _, l := range locs {
		loc := fmt.Sprintf("%s [%s]", SanitizeTerminalText(l.ProjectPath), SanitizeTerminalText(l.Context))
		if l.LocalAlias != "" {
			loc += fmt.Sprintf(" (alias: %s)", SanitizeTerminalText(l.LocalAlias))
		}
		parts = append(parts, loc)
	}
	return strings.Join(parts, "; ")
}

func sanitizeSlice(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = SanitizeTerminalText(s)
	}
	return out
}

func computeColumnWidths(headers []string, rows [][]string) []int {
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = len(h)
	}
	for _, r := range rows {
		for i, cell := range r {
			if len(cell) > widths[i] {
				widths[i] = len(cell)
			}
		}
	}
	return widths
}

func renderAlignedTable(b *bytes.Buffer, headers []string, rows [][]string, sevs []model.SeverityLevel, useColor bool) {
	widths := computeColumnWidths(headers, rows)
	writeTableRow(b, headers, widths, "", false)
	sep := make([]string, len(headers))
	for i, w := range widths {
		sep[i] = strings.Repeat("-", w)
	}
	writeTableRow(b, sep, widths, "", false)
	for i, r := range rows {
		var sev model.SeverityLevel
		if i < len(sevs) {
			sev = sevs[i]
		}
		writeTableRow(b, r, widths, sev, useColor)
	}
}

func writeTableRow(b *bytes.Buffer, cells []string, widths []int, sev model.SeverityLevel, useColor bool) {
	b.WriteString("  ")
	for i, c := range cells {
		padded := c
		if i < len(cells)-1 {
			padded = c + strings.Repeat(" ", widths[i]-len(c))
		}
		if i == 0 && sev != "" && useColor {
			padded = colorSeverity(padded, sev)
		}
		if i > 0 {
			b.WriteString("  ")
		}
		b.WriteString(padded)
	}
	b.WriteByte('\n')
}

func colorSeverity(text string, sev model.SeverityLevel) string {
	const reset = "\x1b[0m"
	switch sev {
	case model.SeverityCritical:
		return "\x1b[1;31m" + text + reset
	case model.SeverityHigh:
		return "\x1b[31m" + text + reset
	case model.SeverityMedium:
		return "\x1b[33m" + text + reset
	case model.SeverityLow:
		return "\x1b[36m" + text + reset
	default:
		return "\x1b[90m" + text + reset
	}
}

func colorStatus(status string, useColor bool) string {
	clean := SanitizeTerminalText(status)
	if !useColor {
		return clean
	}
	const reset = "\x1b[0m"
	switch clean {
	case "complete", "pass":
		return "\x1b[32m" + clean + reset
	case "partial":
		return "\x1b[33m" + clean + reset
	case "failed", "fail":
		return "\x1b[31m" + clean + reset
	default:
		return clean
	}
}

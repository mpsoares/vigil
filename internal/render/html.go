package render

import (
	"bytes"
	"fmt"
	"html"
	"strings"

	"github.com/mpsoares/vigil/internal/branding"
	"github.com/mpsoares/vigil/internal/model"
)

// FormatHTML renders a self-contained, inline-CSS HTML report safe for Outlook/Gmail emails
// and Azure DevOps Work Item descriptions (zero external assets, zero scripts, strict HTML escaping).
func FormatHTML(report model.AssessmentReport) []byte {
	plan := BuildActionPlan(report)
	var b bytes.Buffer

	b.WriteString(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>vigil Security Remediation Report</title>
</head>
<body style="margin:0;padding:20px;background-color:#f4f6f8;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#1f2937;font-size:14px;line-height:1.5;">
<div style="max-width:960px;margin:0 auto;background:#ffffff;border:1px solid #d1d5db;border-radius:8px;overflow:hidden;">
`)

	// Header Banner
	b.WriteString(`<div style="background:#0f172a;color:#f8fafc;padding:20px 24px;">`)
	b.WriteString(branding.LogoHTML())
	title := "vigil Security Remediation Plan"
	if name := shortScopeTitle(report.Metadata.TargetPath); name != "" {
		title += " — " + name
	}
	fmt.Fprintf(&b, `<h1 style="margin:0 0 6px 0;font-size:20px;font-weight:700;">%s</h1>`, escHTML(title))
	fmt.Fprintf(&b, `<div style="font-size:13px;color:#cbd5e1;">Scope: <code style="background:#1e293b;padding:2px 6px;border-radius:4px;color:#f1f5f9;">%s</code> &nbsp;|&nbsp; Scanned: %s &nbsp;|&nbsp; Source: %s</div>`,
		escHTML(report.Metadata.TargetPath), escHTML(report.Metadata.ScanTimestamp), escHTML(report.Metadata.AdvisorySource))
	if len(report.Metadata.EnrichmentSources) > 0 {
		fmt.Fprintf(&b, `<div style="font-size:12px;color:#94a3b8;margin-top:4px;">Threat Intel Enrichment: %s</div>`, escHTML(strings.Join(report.Metadata.EnrichmentSources, ", ")))
	}
	b.WriteString(`</div><div style="padding:20px 24px;">`)

	// Coverage Warning (whenever assessed < eligible: failed, unassessed, or unsupported)
	eligible := report.Coverage.Discovered - report.Coverage.Excluded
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
			hint = ` Run <code>dotnet restore</code> (or <code>--allow-restore</code>) / <code>npm install --package-lock-only</code> to improve coverage.`
		} else if report.Coverage.Failed > 0 {
			hint = ` Check Operational Errors below for failed restore/parse details.`
		}
		fmt.Fprintf(&b, `<div style="background:#fffbeb;border-left:4px solid #d97706;padding:12px 16px;margin-bottom:16px;border-radius:4px;color:#92400e;"><strong>Partial Coverage Warning:</strong> %d of %d eligible projects assessed (%.1f%%) &mdash; %s.%s</div>`,
			report.Coverage.Assessed, eligible, report.Coverage.CoveragePercent, escHTML(strings.Join(gapParts, ", ")), hint)
	}

	// KPI Summary Table (email-safe layout)
	if report.BaselineSummary != nil {
		bs := report.BaselineSummary
		fmt.Fprintf(&b, `<div style="background:#eff6ff;border-left:4px solid #2563eb;padding:10px 14px;margin-bottom:16px;border-radius:4px;color:#1e40af;font-size:13px;"><strong>Baseline Diff (%s):</strong> <strong>%d</strong> New &nbsp;|&nbsp; <strong>%d</strong> Existing &nbsp;|&nbsp; <strong>%d</strong> Resolved</div>`,
			escHTML(bs.BaselinePath), bs.NewCount, bs.ExistingCount, bs.ResolvedCount)
	}
	b.WriteString(`<table role="presentation" width="100%" cellpadding="0" cellspacing="8" style="border-collapse:separate;margin:0 -8px 18px -8px;"><tr>`)
	writeKPICard(&b, "Critical", fmt.Sprintf("%d", report.Metrics.BySeverity.Critical), "#dc2626", "#fef2f2")
	writeKPICard(&b, "High", fmt.Sprintf("%d", report.Metrics.BySeverity.High), "#ea580c", "#fff7ed")
	writeKPICard(&b, "CISA KEV", fmt.Sprintf("%d", report.Metrics.KnownExploitedFindings), "#991b1b", "#fef2f2")
	writeKPICard(&b, "Quick Wins", fmt.Sprintf("%d pkgs", len(plan.QuickWins)), "#15803d", "#f0fdf4")
	writeKPICard(&b, "Major Upgrades", fmt.Sprintf("%d pkgs", len(plan.MajorUpgrades)), "#1d4ed8", "#eff6ff")
	writeKPICard(&b, "Coverage", fmt.Sprintf("%.1f%%", report.Coverage.CoveragePercent), "#334155", "#f8fafc")
	b.WriteString(`</tr></table>`)

	if len(report.Findings) == 0 {
		fmt.Fprintf(&b, `<div style="background:#f0fdf4;border:1px solid #bbf7d0;color:#166534;padding:14px 16px;border-radius:6px;margin-bottom:16px;"><strong>No actionable vulnerabilities found</strong> within scanned scope (%d assessed inventories) as of %s.</div>`,
			report.Coverage.Assessed, escHTML(report.Metadata.ScanTimestamp))
	} else {
		if len(plan.QuickWins) > 0 {
			writeHTMLBucket(&b, "1. Quick Wins — Direct Patch & Minor Upgrades", "Low breaking-change risk; safe to prioritize immediately.", "#15803d", plan.QuickWins)
		}
		if len(plan.MajorUpgrades) > 0 {
			writeHTMLBucket(&b, "2. Planned Upgrades — Direct Major Version Jumps", "Major version bump required; review release notes for breaking API changes.", "#1d4ed8", plan.MajorUpgrades)
		}
		if len(plan.TransitiveOrUnfixable) > 0 {
			writeHTMLBucket(&b, "3. Transitive Dependencies & Unfixable Advisories", "Upgrade parent dependencies, add an explicit pin/override, or evaluate reachability.", "#6b21a8", plan.TransitiveOrUnfixable)
		}
	}

	// Definition of Done Box
	b.WriteString(`<div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;padding:14px 16px;margin-top:16px;">`)
	b.WriteString(`<h3 style="margin:0 0 8px 0;font-size:15px;color:#0f172a;">Definition of Done</h3>`)
	b.WriteString(`<ul style="margin:0 0 10px 0;padding-left:20px;">`)
	b.WriteString(`<li>Update affected package references and regenerate lockfiles/assets (<code>dotnet restore</code> / <code>npm install</code>).</li>`)
	b.WriteString(`<li>Verify build and automated tests pass.</li>`)
	b.WriteString(`<li>Re-run <code>vigil</code> to confirm exit code <code>0</code>:</li></ul>`)
	fmt.Fprintf(&b, `<pre style="margin:0;padding:10px 12px;background:#0f172a;color:#e2e8f0;border-radius:4px;font-family:Consolas,Monaco,monospace;font-size:12px;overflow-x:auto;">%s</pre>`, escHTML(plan.VerifyCommand))
	b.WriteString(`</div>`)

	// Opt-in License Inventory Summary
	if report.Licenses != nil {
		lic := report.Licenses
		b.WriteString(`<div style="background:#f8fafc;border:1px solid #cbd5e1;border-radius:6px;padding:12px 16px;margin-top:16px;">`)
		fmt.Fprintf(&b, `<h3 style="margin:0 0 6px 0;font-size:14px;color:#0f172a;">License Inventory (%d packages)</h3>`, lic.TotalPackages)
		fmt.Fprintf(&b, `<div style="font-size:12px;color:#334155;">Permissive: <strong>%d</strong> &nbsp;|&nbsp; Weak-Copyleft: <strong>%d</strong> &nbsp;|&nbsp; Strong-Copyleft: <strong>%d</strong> &nbsp;|&nbsp; Unknown: <strong>%d</strong></div>`,
			lic.ByTier.Permissive, lic.ByTier.WeakCopyleft, lic.ByTier.StrongCopyleft, lic.ByTier.Unknown)
		if len(lic.PolicyViolations) > 0 {
			fmt.Fprintf(&b, `<div style="margin-top:8px;color:#991b1b;font-size:12px;"><strong>License Policy Violations (%d):</strong><ul style="margin:4px 0 0 0;padding-left:18px;">`, len(lic.PolicyViolations))
			for _, v := range lic.PolicyViolations {
				fmt.Fprintf(&b, `<li><strong>[%s]</strong> <code>%s@%s</code> (%s) &mdash; <code>%s</code></li>`,
					escHTML(strings.ToUpper(v.Tier)), escHTML(v.Package), escHTML(v.ResolvedVersion), escHTML(string(v.Ecosystem)), escHTML(v.License))
			}
			b.WriteString(`</ul></div>`)
		}
		b.WriteString(`</div>`)
	}

	// Suppressed Findings & Expired Suppression Warnings
	if len(report.SuppressedFindings) > 0 {
		b.WriteString(`<div style="background:#f8fafc;border:1px solid #cbd5e1;border-radius:6px;padding:12px 16px;margin-top:16px;">`)
		fmt.Fprintf(&b, `<h3 style="margin:0 0 6px 0;font-size:14px;color:#334155;">Suppressed Findings (%d)</h3><ul style="margin:0;padding-left:18px;font-size:12px;color:#475569;">`, len(report.SuppressedFindings))
		for _, sf := range report.SuppressedFindings {
			fmt.Fprintf(&b, `<li><code>%s</code> on <code>%s@%s</code> — %s (expires <code>%s</code>, author: %s)</li>`,
				escHTML(sf.Finding.Advisory.ID), escHTML(sf.Finding.Package.Name), escHTML(sf.Finding.Package.ResolvedVersion),
				escHTML(sf.Reason), escHTML(sf.Expires), escHTML(sf.Author))
		}
		b.WriteString(`</ul></div>`)
	}
	if len(report.ExpiredSuppressions) > 0 {
		b.WriteString(`<div style="background:#fffbeb;border:1px solid #fde68a;border-radius:6px;padding:12px 16px;margin-top:16px;color:#92400e;">`)
		fmt.Fprintf(&b, `<h3 style="margin:0 0 6px 0;font-size:14px;">Expired Suppressions Warning (%d)</h3><ul style="margin:0;padding-left:18px;font-size:12px;">`, len(report.ExpiredSuppressions))
		for _, exp := range report.ExpiredSuppressions {
			fmt.Fprintf(&b, `<li><strong>EXPIRED %s</strong> (<code>%s</code>): %s</li>`, escHTML(exp.Expires), escHTML(exp.ID), escHTML(exp.Message))
		}
		b.WriteString(`</ul></div>`)
	}

	// Operational Errors (e.g., failed dotnet restore or malformed lockfiles)
	if len(report.OperationalErrors) > 0 {
		b.WriteString(`<div style="background:#fef2f2;border:1px solid #fecaca;border-radius:6px;padding:12px 16px;margin-top:16px;color:#991b1b;">`)
		fmt.Fprintf(&b, `<h3 style="margin:0 0 6px 0;font-size:14px;">Operational Errors (%d)</h3><ul style="margin:0;padding-left:18px;font-size:12px;">`, len(report.OperationalErrors))
		maxErrs := len(report.OperationalErrors)
		if maxErrs > 25 {
			maxErrs = 25
		}
		for i := 0; i < maxErrs; i++ {
			oe := report.OperationalErrors[i]
			if oe.Scope != "" {
				fmt.Fprintf(&b, `<li><code>[%s]</code> <strong>%s</strong>: %s</li>`, escHTML(oe.Code), escHTML(oe.Scope), escHTML(oe.Message))
			} else {
				fmt.Fprintf(&b, `<li><code>[%s]</code> %s</li>`, escHTML(oe.Code), escHTML(oe.Message))
			}
		}
		if len(report.OperationalErrors) > maxErrs {
			fmt.Fprintf(&b, `<li>...and %d more operational error(s)</li>`, len(report.OperationalErrors)-maxErrs)
		}
		b.WriteString(`</ul></div>`)
	}

	// Footer Disclaimer
	fmt.Fprintf(&b, `<div style="margin-top:18px;padding-top:12px;border-top:1px solid #e5e7eb;font-size:12px;color:#6b7280;">%s<br>%s</div>`,
		escHTML(report.Metadata.ScopeDisclaimer), escHTML(report.Metadata.AssessmentBoundary))
	b.WriteString(`</div></div></body></html>` + "\n")

	return b.Bytes()
}

func writeKPICard(b *bytes.Buffer, label, value, fg, bg string) {
	fmt.Fprintf(b, `<td width="16.6%%" style="background:%s;border:1px solid #e5e7eb;border-radius:6px;padding:10px 12px;text-align:center;">`, bg)
	fmt.Fprintf(b, `<div style="font-size:11px;text-transform:uppercase;letter-spacing:0.04em;color:#64748b;font-weight:600;">%s</div>`, escHTML(label))
	fmt.Fprintf(b, `<div style="font-size:18px;font-weight:700;color:%s;margin-top:2px;">%s</div></td>`, fg, escHTML(value))
}

func writeHTMLBucket(b *bytes.Buffer, title, subtitle, accentColor string, items []ActionItem) {
	fmt.Fprintf(b, `<h2 style="margin:22px 0 4px 0;font-size:16px;color:#0f172a;border-bottom:2px solid %s;padding-bottom:6px;">%s (%d)</h2>`, accentColor, escHTML(title), len(items))
	fmt.Fprintf(b, `<div style="font-size:12px;color:#64748b;margin-bottom:12px;">%s</div>`, escHTML(subtitle))

	for _, item := range items {
		sevBg, sevFg := htmlSeverityColors(item.MaxSeverity)
		sevText := strings.ToUpper(string(item.MaxSeverity))
		if item.MaxRawScore != nil {
			sevText = fmt.Sprintf("%s %.1f", sevText, *item.MaxRawScore)
		}

		b.WriteString(`<div style="border:1px solid #e2e8f0;border-radius:6px;margin-bottom:12px;overflow:hidden;">`)
		// Card Header
		b.WriteString(`<div style="background:#f8fafc;padding:10px 14px;border-bottom:1px solid #e2e8f0;">`)
		fmt.Fprintf(b, `<span style="display:inline-block;background:%s;color:%s;font-weight:700;font-size:11px;padding:2px 8px;border-radius:4px;margin-right:6px;">%s · %s</span>`, sevBg, sevFg, escHTML(item.Priority), escHTML(sevText))
		if item.HasKEV {
			b.WriteString(`<span style="display:inline-block;background:#7f1d1d;color:#ffffff;font-weight:700;font-size:11px;padding:2px 8px;border-radius:4px;margin-right:6px;">CISA KEV</span>`)
		}
		if item.MaxEPSS != nil {
			fmt.Fprintf(b, `<span style="display:inline-block;background:#f1f5f9;color:#334155;font-weight:600;font-size:11px;padding:2px 7px;border-radius:4px;margin-right:6px;">EPSS %.0f%%</span>`, *item.MaxEPSS*100)
		}
		if item.UpgradeType != "" && item.UpgradeType != "none" {
			uBg, uFg := htmlUpgradeColors(item.UpgradeType)
			fmt.Fprintf(b, `<span style="display:inline-block;background:%s;color:%s;font-weight:700;font-size:11px;padding:2px 8px;border-radius:4px;margin-right:6px;">%s</span>`, uBg, uFg, escHTML(strings.ToUpper(item.UpgradeType)))
		}

		targetHTML := `<span style="color:#991b1b;font-weight:600;">No published fix</span>`
		if item.TargetVersion != "" {
			targetHTML = fmt.Sprintf(`<code style="background:#dcfce7;color:#166534;padding:2px 6px;border-radius:4px;font-weight:700;">&gt;= %s</code>`, escHTML(item.TargetVersion))
		}
		fmt.Fprintf(b, `<div style="margin-top:6px;font-size:15px;"><strong>%s</strong>`, escHTML(item.PackageName))
		if item.BaselineStatus != "" {
			bBg, bFg := "#e2e8f0", "#475569"
			if item.BaselineStatus == "new" {
				bBg, bFg = "#fee2e2", "#991b1b"
			}
			fmt.Fprintf(b, ` <span style="background:%s;color:%s;padding:1px 6px;border-radius:3px;font-size:11px;font-weight:700;">%s</span>`, bBg, bFg, escHTML(strings.ToUpper(item.BaselineStatus)))
		}
		fmt.Fprintf(b, ` <span style="color:#64748b;font-size:12px;">(%s · %s)</span> &nbsp; <code style="background:#f1f5f9;padding:2px 6px;border-radius:4px;">%s</code> &rarr; %s</div>`,
			escHTML(string(item.Ecosystem)), escHTML(string(item.Relationship)), escHTML(item.CurrentVersion), targetHTML)
		b.WriteString(`</div>`)

		// Card Body
		b.WriteString(`<div style="padding:12px 14px;">`)
		fmt.Fprintf(b, `<div style="margin-bottom:8px;font-size:13px;"><strong>Impact:</strong> %d advisories (%s) &nbsp;|&nbsp; <strong>Affected:</strong> %d prod, %d test project(s)</div>`,
			item.AdvisoryCount, escHTML(formatSeverityChips(item.SeverityCounts)), len(item.ProdProjects), len(item.TestProjects))
		if len(item.DependencyPath) > 0 {
			fmt.Fprintf(b, `<div style="margin-bottom:8px;font-size:12px;color:#475569;"><strong>Introduced By:</strong> <code style="background:#f1f5f9;padding:2px 6px;border-radius:3px;">%s</code></div>`,
				escHTML(strings.Join(item.DependencyPath, " -> ")))
		}
		if item.ActionGuidance != "" {
			fmt.Fprintf(b, `<div style="margin-bottom:8px;font-size:13px;color:#334155;"><strong>Action:</strong> %s</div>`, escHTML(item.ActionGuidance))
		}

		// Top advisories
		if len(item.TopAdvisories) > 0 {
			b.WriteString(`<div style="margin-bottom:8px;"><strong style="font-size:12px;color:#475569;">Key Advisories:</strong><ul style="margin:4px 0 0 0;padding-left:18px;font-size:13px;">`)
			for _, adv := range item.TopAdvisories {
				label := adv.ID
				if adv.CVE != "" && adv.CVE != adv.ID {
					label += " / " + adv.CVE
				}
				linkHTML := fmt.Sprintf(`<code>%s</code>`, escHTML(label))
				if adv.URL != "" {
					linkHTML = fmt.Sprintf(`<a href="%s" style="color:#2563eb;text-decoration:none;font-weight:600;">%s</a>`, escHTML(adv.URL), escHTML(label))
				}
				fmt.Fprintf(b, `<li>%s — %s</li>`, linkHTML, escHTML(truncateText(adv.Summary, 150)))
			}
			b.WriteString(`</ul></div>`)
		}

		// Affected projects
		b.WriteString(`<div style="margin-bottom:8px;"><strong style="font-size:12px;color:#475569;">Affected Projects:</strong><ul style="margin:4px 0 0 0;padding-left:18px;font-size:12px;font-family:Consolas,Monaco,monospace;">`)
		writeHTMLProjectList(b, item.ProdProjects, false, 15)
		writeHTMLProjectList(b, item.TestProjects, true, 8)
		b.WriteString(`</ul></div>`)

		// Fix commands
		if len(item.FixCommands) > 0 {
			fmt.Fprintf(b, `<pre style="margin:8px 0 0 0;padding:8px 10px;background:#0f172a;color:#e2e8f0;border-radius:4px;font-family:Consolas,Monaco,monospace;font-size:12px;overflow-x:auto;">%s</pre>`,
				escHTML(strings.Join(item.FixCommands, "\n")))
		}
		b.WriteString(`</div></div>`)
	}
}

func writeHTMLProjectList(b *bytes.Buffer, projs []ActionProject, isTest bool, maxShow int) {
	limit := len(projs)
	if limit > maxShow {
		limit = maxShow
	}
	badge := ""
	if isTest {
		badge = ` <span style="background:#f1f5f9;color:#64748b;padding:1px 5px;border-radius:3px;font-family:sans-serif;font-size:11px;">test</span>`
	}
	for i := 0; i < limit; i++ {
		p := projs[i]
		ctx := ""
		if len(p.Contexts) > 0 && !(len(p.Contexts) == 1 && p.Contexts[0] == ".") {
			ctx = fmt.Sprintf(` <span style="color:#64748b;">[%s]</span>`, escHTML(strings.Join(p.Contexts, ", ")))
		}
		fmt.Fprintf(b, `<li>%s%s%s</li>`, escHTML(p.ProjectPath), ctx, badge)
	}
	if len(projs) > limit {
		fmt.Fprintf(b, `<li style="color:#64748b;font-family:sans-serif;">...and %d more %s project(s)</li>`, len(projs)-limit, map[bool]string{true: "test", false: "production"}[isTest])
	}
}

func htmlSeverityColors(sev model.SeverityLevel) (bg, fg string) {
	switch sev {
	case model.SeverityCritical:
		return "#dc2626", "#ffffff"
	case model.SeverityHigh:
		return "#ea580c", "#ffffff"
	case model.SeverityMedium:
		return "#f59e0b", "#1f2937"
	case model.SeverityLow:
		return "#0284c7", "#ffffff"
	default:
		return "#64748b", "#ffffff"
	}
}

func htmlUpgradeColors(upType string) (bg, fg string) {
	switch upType {
	case "patch":
		return "#dcfce7", "#166534"
	case "minor":
		return "#e0f2fe", "#075985"
	case "major":
		return "#fef3c7", "#92400e"
	default:
		return "#f1f5f9", "#475569"
	}
}

func escHTML(s string) string {
	return html.EscapeString(SanitizeTerminalText(s))
}

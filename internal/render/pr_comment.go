package render

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/mpsoares/vigil/internal/model"
)

// PRCommentMarker is an idempotent HTML marker used by GitHub Actions and Azure DevOps tasks
// to locate and update an existing sticky PR comment rather than spamming duplicate threads.
const PRCommentMarker = "<!-- vigil-pr-comment -->"

// FormatPRComment renders a concise, collapsible Markdown report tailored for GitHub Pull Request
// comments and Azure DevOps Pull Request discussion threads.
func FormatPRComment(report model.AssessmentReport) []byte {
	plan := BuildActionPlan(report)
	var b bytes.Buffer

	b.WriteString(PRCommentMarker + "\n")

	statusIcon := "PASS"
	switch {
	case report.AssessmentStatus != model.AssessmentComplete:
		statusIcon = strings.ToUpper(string(report.AssessmentStatus))
	case report.PolicyStatus == model.PolicyFail:
		statusIcon = "FAIL"
	}

	fmt.Fprintf(&b, "## vigil Security Assessment — `%s`\n\n", statusIcon)

	// Compact KPI line
	fmt.Fprintf(&b, "| Critical | High | Medium | Low | KEV | Malicious | Quick Wins | Coverage |\n")
	fmt.Fprintf(&b, "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	fmt.Fprintf(&b, "| **%d** | **%d** | %d | %d | %d | %d | %d | %.1f%% |\n\n",
		report.Metrics.BySeverity.Critical,
		report.Metrics.BySeverity.High,
		report.Metrics.BySeverity.Medium,
		report.Metrics.BySeverity.Low,
		report.Metrics.KnownExploitedFindings,
		report.Metrics.MaliciousFindings,
		len(plan.QuickWins),
		report.Coverage.CoveragePercent,
	)

	if report.BaselineSummary != nil {
		bs := report.BaselineSummary
		fmt.Fprintf(&b, "> **Baseline Diff:** **+%d New** | %d Existing | **-%d Resolved**",
			bs.NewCount, bs.ExistingCount, bs.ResolvedCount)
		if bs.NewlyKEVCount > 0 {
			fmt.Fprintf(&b, " | **%d Newly KEV**", bs.NewlyKEVCount)
		}
		b.WriteString("\n\n")
	}

	if len(report.Findings) == 0 {
		fmt.Fprintf(&b, "No actionable vulnerabilities found within scanned scope (`%d` assessed inventories) as of `%s`.\n\n",
			report.Coverage.Assessed, mdEscape(report.Metadata.ScanTimestamp))
	} else {
		writePRCommentBucket(&b, "Quick Wins (Direct Patch/Minor Upgrades)", plan.QuickWins, true)
		writePRCommentBucket(&b, "Planned Upgrades (Direct Major Upgrades)", plan.MajorUpgrades, false)
		writePRCommentBucket(&b, "Transitive & Unfixable Advisories", plan.TransitiveOrUnfixable, false)
	}

	if report.Licenses != nil && len(report.Licenses.PolicyViolations) > 0 {
		fmt.Fprintf(&b, "<details open>\n<summary><strong>License Policy Violations (%d)</strong></summary>\n\n", len(report.Licenses.PolicyViolations))
		b.WriteString("| Ecosystem | Package | License | Tier | Reason |\n")
		b.WriteString("| --- | --- | --- | --- | --- |\n")
		for _, v := range report.Licenses.PolicyViolations {
			fmt.Fprintf(&b, "| %s | `%s@%s` | `%s` | `%s` | %s |\n",
				v.Ecosystem, mdEscape(v.Package), mdEscape(v.ResolvedVersion),
				mdEscape(v.License), mdEscape(v.Tier), mdEscape(v.Reason))
		}
		b.WriteString("\n</details>\n\n")
	}

	if len(report.SupplyChainSignals) > 0 {
		fmt.Fprintf(&b, "<details>\n<summary><strong>Supply-Chain &amp; Health Signals (%d)</strong></summary>\n\n", len(report.SupplyChainSignals))
		b.WriteString("| Kind | Severity | Package | Details |\n")
		b.WriteString("| --- | --- | --- | --- |\n")
		for _, s := range report.SupplyChainSignals {
			fmt.Fprintf(&b, "| `%s` | `%s` | `%s@%s` | %s |\n",
				mdEscape(s.Kind), strings.ToUpper(string(s.Severity)),
				mdEscape(s.Package), mdEscape(s.ResolvedVersion), mdEscape(s.Message))
		}
		b.WriteString("\n</details>\n\n")
	}

	fmt.Fprintf(&b, "<sub>Source: %s | Policy: `%s` (`--fail-on %s`) | Scanned: `%s`</sub>\n",
		mdEscape(report.Metadata.AdvisorySource),
		report.PolicyStatus,
		mdEscape(report.Metadata.EffectiveOptions.FailOn),
		mdEscape(report.Metadata.ScanTimestamp),
	)

	return b.Bytes()
}

func writePRCommentBucket(b *bytes.Buffer, title string, items []ActionItem, openByDefault bool) {
	if len(items) == 0 {
		return
	}
	openAttr := ""
	if openByDefault {
		openAttr = " open"
	}
	fmt.Fprintf(b, "<details%s>\n<summary><strong>%s (%d packages)</strong></summary>\n\n", openAttr, title, len(items))
	b.WriteString("| Priority | Package | Version | Fix Target | Severity | Advisories | Projects |\n")
	b.WriteString("| --- | --- | --- | --- | --- | ---: | ---: |\n")
	for _, it := range items {
		fix := "_none_"
		if it.TargetVersion != "" {
			fix = "`>= " + mdEscape(it.TargetVersion) + "`"
		}
		sev := strings.ToUpper(string(it.MaxSeverity))
		if it.HasKEV {
			sev += " `KEV`"
		}
		fmt.Fprintf(b, "| **%s** | `%s` (%s) | `%s` | %s | %s | %d | %d |\n",
			it.Priority, mdEscape(it.PackageName), it.Ecosystem,
			mdEscape(it.CurrentVersion), fix, sev, it.AdvisoryCount,
			len(it.ProdProjects)+len(it.TestProjects))
	}
	b.WriteString("\n</details>\n\n")
}

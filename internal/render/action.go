package render

import (
	"bytes"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/mpsoares/vigil/internal/engine"
	"github.com/mpsoares/vigil/internal/model"
	"github.com/mpsoares/vigil/internal/semver"
)

// ActionAdvisory summarizes one of the top advisories backing a remediation item.
type ActionAdvisory struct {
	ID             string
	CVE            string
	URL            string
	Severity       model.SeverityLevel
	RawScore       *float64
	KnownExploited bool
	EPSSScore      *float64
	Summary        string
}

// ActionProject identifies an affected project with its TFM/workspace contexts.
type ActionProject struct {
	ProjectPath   string
	Contexts      []string
	IsTestProject bool
}

// ActionItem represents a single developer-assignable package upgrade task.
type ActionItem struct {
	Priority       string // P0 | P1 | P2 | P3
	Bucket         string // quick-win | major-upgrade | transitive-or-unfixable
	Ecosystem      model.Ecosystem
	PackageName    string
	CurrentVersion string
	TargetVersion  string
	UpgradeType    string // patch | minor | major | none
	Relationship   model.DependencyContext
	IsDev          bool
	LocalAlias     string
	MaxSeverity    model.SeverityLevel
	MaxRawScore    *float64
	HasKEV         bool
	MaxEPSS        *float64
	AdvisoryCount  int
	SeverityCounts model.SeverityCounts
	TopAdvisories  []ActionAdvisory
	ProdProjects   []ActionProject
	TestProjects   []ActionProject
	DependencyPath []string
	BaselineStatus string
	FixCommands    []string
	ActionGuidance string
}

// ActionPlan organizes findings into objective developer remediation buckets.
type ActionPlan struct {
	QuickWins             []ActionItem
	MajorUpgrades         []ActionItem
	TransitiveOrUnfixable []ActionItem
	TotalPackages         int
	ProdProjectCount      int
	TestProjectCount      int
	VerifyCommand         string
}

// BuildActionPlan converts an AssessmentReport into a prioritized developer remediation plan.
func BuildActionPlan(report model.AssessmentReport) ActionPlan {
	plan := ActionPlan{
		QuickWins:             []ActionItem{},
		MajorUpgrades:         []ActionItem{},
		TransitiveOrUnfixable: []ActionItem{},
		VerifyCommand:         buildVerifyCommand(report),
	}

	if len(report.Findings) == 0 {
		return plan
	}

	// Always sort packages by true remediation urgency: KEV -> Severity -> CVSS -> EPSS -> Count
	pkgGroups := GroupFindingsByPackage(report.Findings, "cvss")
	sort.SliceStable(pkgGroups, func(i, j int) bool {
		a, b := pkgGroups[i], pkgGroups[j]
		if a.HasKEV != b.HasKEV {
			return a.HasKEV
		}
		ra, rb := model.SeverityRank(a.MaxSeverity), model.SeverityRank(b.MaxSeverity)
		if ra != rb {
			return ra > rb
		}
		sa, sb := scoreOrNeg(a.MaxRawScore), scoreOrNeg(b.MaxRawScore)
		if sa != sb {
			return sa > sb
		}
		ea, eb := scoreOrNeg(a.MaxEPSS), scoreOrNeg(b.MaxEPSS)
		if ea != eb {
			return ea > eb
		}
		return a.AdvisoryCount > b.AdvisoryCount
	})

	allProdProjs := make(map[string]bool)
	allTestProjs := make(map[string]bool)

	for _, g := range pkgGroups {
		item := buildActionItem(g)
		for _, p := range item.ProdProjects {
			allProdProjs[p.ProjectPath] = true
		}
		for _, p := range item.TestProjects {
			allTestProjs[p.ProjectPath] = true
		}

		switch item.Bucket {
		case "quick-win":
			plan.QuickWins = append(plan.QuickWins, item)
		case "major-upgrade":
			plan.MajorUpgrades = append(plan.MajorUpgrades, item)
		default:
			plan.TransitiveOrUnfixable = append(plan.TransitiveOrUnfixable, item)
		}
	}

	plan.TotalPackages = len(pkgGroups)
	plan.ProdProjectCount = len(allProdProjs)
	plan.TestProjectCount = len(allTestProjs)
	return plan
}

func buildActionItem(g PackageGroup) ActionItem {
	upType := "none"
	if g.TargetFix != "" {
		upType = semver.ClassifyUpgrade(g.ResolvedVersion, g.TargetFix)
		if upType == "" {
			upType = "upgrade"
		}
	}

	isDirect := g.Relationship == model.DepDirect
	bucket := "transitive-or-unfixable"
	if isDirect && g.TargetFix != "" {
		if upType == "patch" || upType == "minor" {
			bucket = "quick-win"
		} else {
			bucket = "major-upgrade"
		}
	}

	// Collect unique projects with their TFMs/workspace contexts, split into Prod vs Test
	projCtxs := make(map[string]map[string]bool)
	projIsTest := make(map[string]bool)
	for _, f := range g.Findings {
		for _, loc := range f.Locations {
			if projCtxs[loc.ProjectPath] == nil {
				projCtxs[loc.ProjectPath] = make(map[string]bool)
			}
			if loc.Context != "" {
				projCtxs[loc.ProjectPath][loc.Context] = true
			}
			projIsTest[loc.ProjectPath] = loc.IsTestProject || engine.IsTestProject(loc.ProjectPath)
		}
	}

	var prodProjs, testProjs []ActionProject
	projPaths := make([]string, 0, len(projCtxs))
	for p := range projCtxs {
		projPaths = append(projPaths, p)
	}
	sort.Strings(projPaths)

	for _, p := range projPaths {
		ctxs := make([]string, 0, len(projCtxs[p]))
		for c := range projCtxs[p] {
			ctxs = append(ctxs, c)
		}
		sort.Strings(ctxs)
		ap := ActionProject{
			ProjectPath:   p,
			Contexts:      ctxs,
			IsTestProject: projIsTest[p],
		}
		if ap.IsTestProject {
			testProjs = append(testProjs, ap)
		} else {
			prodProjs = append(prodProjs, ap)
		}
	}

	// Top 3 advisories sorted by KEV -> Severity -> CVSS -> EPSS
	sortedFindings := make([]model.Finding, len(g.Findings))
	copy(sortedFindings, g.Findings)
	sort.SliceStable(sortedFindings, func(i, j int) bool {
		a, b := sortedFindings[i], sortedFindings[j]
		ak := a.ThreatIntel != nil && a.ThreatIntel.KnownExploited
		bk := b.ThreatIntel != nil && b.ThreatIntel.KnownExploited
		if ak != bk {
			return ak
		}
		ra, rb := model.SeverityRank(a.Severity.Normalized), model.SeverityRank(b.Severity.Normalized)
		if ra != rb {
			return ra > rb
		}
		sa, sb := scoreOrNeg(a.Severity.RawScore), scoreOrNeg(b.Severity.RawScore)
		if sa != sb {
			return sa > sb
		}
		return a.Advisory.ID < b.Advisory.ID
	})

	topN := 3
	if len(sortedFindings) < topN {
		topN = len(sortedFindings)
	}
	topAdvs := make([]ActionAdvisory, 0, topN)
	for _, f := range sortedFindings[:topN] {
		cve := ""
		for _, al := range f.Advisory.Aliases {
			if strings.HasPrefix(strings.ToUpper(al), "CVE-") {
				cve = al
				break
			}
		}
		if cve == "" && strings.HasPrefix(strings.ToUpper(f.Advisory.ID), "CVE-") {
			cve = f.Advisory.ID
		}
		refURL := pickBestAdvisoryURL(f.Advisory)
		var kev bool
		var epss *float64
		if f.ThreatIntel != nil {
			kev = f.ThreatIntel.KnownExploited
			epss = f.ThreatIntel.EPSSScore
		}
		topAdvs = append(topAdvs, ActionAdvisory{
			ID:             f.Advisory.ID,
			CVE:            cve,
			URL:            refURL,
			Severity:       f.Severity.Normalized,
			RawScore:       f.Severity.RawScore,
			KnownExploited: kev,
			EPSSScore:      epss,
			Summary:        SanitizeTerminalText(f.Advisory.Summary),
		})
	}

	isDev := g.IsDev != nil && *g.IsDev
	cmds, guidance := buildRemediationCommands(g, upType, prodProjs, testProjs)

	return ActionItem{
		Priority:       priorityTier(g.HasKEV, g.MaxSeverity),
		Bucket:         bucket,
		Ecosystem:      g.Ecosystem,
		PackageName:    g.Name,
		CurrentVersion: g.ResolvedVersion,
		TargetVersion:  g.TargetFix,
		UpgradeType:    upType,
		Relationship:   g.Relationship,
		IsDev:          isDev,
		LocalAlias:     g.LocalAlias,
		MaxSeverity:    g.MaxSeverity,
		MaxRawScore:    g.MaxRawScore,
		HasKEV:         g.HasKEV,
		MaxEPSS:        g.MaxEPSS,
		AdvisoryCount:  g.AdvisoryCount,
		SeverityCounts: g.Counts,
		TopAdvisories:  topAdvs,
		ProdProjects:   prodProjs,
		TestProjects:   testProjs,
		DependencyPath: append([]string(nil), g.DependencyPath...),
		BaselineStatus: g.BaselineStatus,
		FixCommands:    cmds,
		ActionGuidance: guidance,
	}
}

func priorityTier(hasKEV bool, sev model.SeverityLevel) string {
	if hasKEV || sev == model.SeverityCritical {
		return "P0"
	}
	if sev == model.SeverityHigh {
		return "P1"
	}
	if sev == model.SeverityMedium {
		return "P2"
	}
	return "P3"
}

func pickBestAdvisoryURL(adv model.FindingAdvisory) string {
	for _, r := range adv.References {
		if strings.EqualFold(r.Type, "ADVISORY") && r.URL != "" {
			return r.URL
		}
	}
	for _, r := range adv.References {
		if strings.Contains(r.URL, "/advisories/") || strings.Contains(r.URL, "nvd.nist.gov/vuln/detail/") {
			return r.URL
		}
	}
	if strings.HasPrefix(adv.ID, "GHSA-") {
		return "https://github.com/advisories/" + adv.ID
	}
	if adv.ID != "" {
		return "https://osv.dev/vulnerability/" + adv.ID
	}
	for _, r := range adv.References {
		if r.URL != "" {
			return r.URL
		}
	}
	return ""
}

func buildRemediationCommands(g PackageGroup, upType string, prodProjs, testProjs []ActionProject) ([]string, string) {
	allProjs := append(append([]ActionProject{}, prodProjs...), testProjs...)
	target := g.TargetFix

	if target == "" {
		return nil, "No published fixed version is listed in OSV. Evaluate whether the vulnerable code path is reachable, apply vendor mitigations, or replace the package."
	}

	switch g.Ecosystem {
	case model.EcosystemNuGet:
		if g.Relationship == model.DepTransitive {
			guidance := fmt.Sprintf("Transitive NuGet dependency. Upgrade the parent package pulling in %s, or add a direct pin/central PackageVersion >= %s and re-run dotnet restore.", g.Name, target)
			var cmds []string
			if len(allProjs) > 0 {
				cmds = append(cmds, fmt.Sprintf("dotnet list \"%s\" package --include-transitive", allProjs[0].ProjectPath))
			}
			cmds = append(cmds, fmt.Sprintf("<PackageVersion Include=\"%s\" Version=\"%s\" />  <!-- if using Directory.Packages.props -->", g.Name, target))
			return cmds, guidance
		}
		var cmds []string
		if len(allProjs) <= 3 {
			for _, p := range allProjs {
				cmds = append(cmds, fmt.Sprintf("dotnet add \"%s\" package %s --version %s", p.ProjectPath, g.Name, target))
			}
		} else {
			cmds = append(cmds,
				fmt.Sprintf("# If using Central Package Management (Directory.Packages.props):"),
				fmt.Sprintf("<PackageVersion Include=\"%s\" Version=\"%s\" />", g.Name, target),
				fmt.Sprintf("# Or update affected .csproj files (%d projects) to Version=\"%s\" and run: dotnet restore", len(allProjs), target),
			)
		}
		guidance := fmt.Sprintf("Direct NuGet %s upgrade (%s -> %s).", upType, g.ResolvedVersion, target)
		if upType == "major" {
			guidance += " Review release notes for breaking API changes before merging."
		}
		return cmds, guidance

	case model.EcosystemNPM:
		pkgSpec := fmt.Sprintf("%s@%s", g.Name, target)
		if g.LocalAlias != "" {
			pkgSpec = fmt.Sprintf("%s@npm:%s@%s", g.LocalAlias, g.Name, target)
		}
		if g.Relationship == model.DepTransitive {
			dir := "."
			if len(allProjs) > 0 {
				dir = path.Dir(strings.ReplaceAll(allProjs[0].ProjectPath, "\\", "/"))
			}
			cmds := []string{
				fmt.Sprintf("cd \"%s\" && npm update %s", dir, g.Name),
				fmt.Sprintf("// Or pin in package.json \"overrides\": { \"%s\": \">=%s\" } then run: npm install", g.Name, target),
			}
			return cmds, fmt.Sprintf("Transitive npm dependency. Update parent dependency or add an npm override >= %s and regenerate package-lock.json.", target)
		}
		var cmds []string
		flag := ""
		if g.IsDev != nil && *g.IsDev {
			flag = " --save-dev"
		}
		for i, p := range allProjs {
			if i >= 3 {
				break
			}
			dir := path.Dir(strings.ReplaceAll(p.ProjectPath, "\\", "/"))
			if dir == "." || dir == "" {
				cmds = append(cmds, fmt.Sprintf("npm install%s %s", flag, pkgSpec))
			} else {
				cmds = append(cmds, fmt.Sprintf("npm --prefix \"%s\" install%s %s", dir, flag, pkgSpec))
			}
		}
		guidance := fmt.Sprintf("Direct npm %s upgrade (%s -> %s).", upType, g.ResolvedVersion, target)
		if upType == "major" {
			guidance += " Review changelog for breaking changes before merging."
		}
		return cmds, guidance
	}
	return nil, ""
}

func buildVerifyCommand(report model.AssessmentReport) string {
	parts := []string{"vigil scan", fmt.Sprintf("\"%s\"", SanitizeTerminalText(report.Metadata.TargetPath))}
	if report.Metadata.EffectiveOptions.MinSeverity != "" {
		parts = append(parts, "--min-severity", report.Metadata.EffectiveOptions.MinSeverity)
	} else if report.Metadata.EffectiveOptions.FailOn != "" && report.Metadata.EffectiveOptions.FailOn != "none" {
		parts = append(parts, "--fail-on", report.Metadata.EffectiveOptions.FailOn)
	}
	if report.Metadata.EffectiveOptions.ProdOnly {
		parts = append(parts, "--prod-only")
	}
	if report.Metadata.EffectiveOptions.ExcludeTestProjects {
		parts = append(parts, "--exclude-test-projects")
	}
	parts = append(parts, "--no-tui")
	return strings.Join(parts, " ")
}

func shortScopeTitle(targetPath string) string {
	clean := strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(targetPath), "\\", "/"), "/")
	if clean == "" || clean == "." {
		return ""
	}
	base := path.Base(clean)
	if base == "" || base == "." || base == "/" {
		return ""
	}
	return base
}

// FormatActionMarkdown renders a concise, objective developer remediation checklist
// tailored for Azure DevOps Work Items, GitHub Issues, and engineering PRs.
func FormatActionMarkdown(report model.AssessmentReport) []byte {
	plan := BuildActionPlan(report)
	var b bytes.Buffer

	if name := shortScopeTitle(report.Metadata.TargetPath); name != "" {
		fmt.Fprintf(&b, "# Security Remediation Plan — %s\n\n", mdEscape(name))
	} else {
		fmt.Fprintf(&b, "# Security Remediation Plan\n\n")
	}
	fmt.Fprintf(&b, "- **Scope:** `%s`\n", mdEscape(report.Metadata.TargetPath))
	fmt.Fprintf(&b, "- **Scanned (UTC):** `%s` | **Source:** %s", mdEscape(report.Metadata.ScanTimestamp), mdEscape(report.Metadata.AdvisorySource))
	if len(report.Metadata.EnrichmentSources) > 0 {
		fmt.Fprintf(&b, " + %s", mdEscape(strings.Join(report.Metadata.EnrichmentSources, ", ")))
	}
	b.WriteString("\n")

	eligible := report.Coverage.Discovered - report.Coverage.Excluded
	fmt.Fprintf(&b, "- **Coverage:** `%d/%d` projects assessed (`%.1f%%`)", report.Coverage.Assessed, eligible, report.Coverage.CoveragePercent)
	if report.Coverage.Assessed < eligible {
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
		fmt.Fprintf(&b, " — _%s_", strings.Join(gapParts, ", "))
	}
	b.WriteString("\n")
	fmt.Fprintf(&b, "- **Action Summary:** `%d` packages to address (`%d` Quick Wins [Patch/Minor], `%d` Major Upgrades, `%d` Transitive/Unfixable) across `%d` prod and `%d` test projects\n",
		plan.TotalPackages, len(plan.QuickWins), len(plan.MajorUpgrades), len(plan.TransitiveOrUnfixable),
		plan.ProdProjectCount, plan.TestProjectCount)
	if report.BaselineSummary != nil {
		bs := report.BaselineSummary
		fmt.Fprintf(&b, "- **Baseline Diff (`%s`):** `%d` new, `%d` existing, `%d` resolved\n",
			mdEscape(bs.BaselinePath), bs.NewCount, bs.ExistingCount, bs.ResolvedCount)
	}
	b.WriteString("\n")

	if len(report.Findings) == 0 {
		fmt.Fprintf(&b, "**No actionable vulnerabilities matched the selected scope and filters.**\n\n")
		fmt.Fprintf(&b, "_%s_\n", mdEscape(report.Metadata.ScopeDisclaimer))
		return b.Bytes()
	}

	// Compact Executive Triage Matrix
	fmt.Fprintf(&b, "| Priority | Critical | High | Medium | Low | CISA KEV | Quick Wins | Major Upgrades | Transitive/Unfixable |\n")
	fmt.Fprintf(&b, "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	fmt.Fprintf(&b, "| Findings / Pkgs | %d | %d | %d | %d | %d | %d pkgs | %d pkgs | %d pkgs |\n\n",
		report.Metrics.BySeverity.Critical,
		report.Metrics.BySeverity.High,
		report.Metrics.BySeverity.Medium,
		report.Metrics.BySeverity.Low,
		report.Metrics.KnownExploitedFindings,
		len(plan.QuickWins),
		len(plan.MajorUpgrades),
		len(plan.TransitiveOrUnfixable),
	)

	if len(plan.QuickWins) > 0 {
		fmt.Fprintf(&b, "## 1. Quick Wins — Direct Patch & Minor Upgrades (Low Breaking Risk)\n\n")
		for _, item := range plan.QuickWins {
			writeActionItemMD(&b, item)
		}
	}

	if len(plan.MajorUpgrades) > 0 {
		fmt.Fprintf(&b, "## 2. Planned Upgrades — Direct Major Version Jumps (Review Breaking Changes)\n\n")
		for _, item := range plan.MajorUpgrades {
			writeActionItemMD(&b, item)
		}
	}

	if len(plan.TransitiveOrUnfixable) > 0 {
		fmt.Fprintf(&b, "## 3. Transitive Dependencies & Unfixable Advisories\n\n")
		for _, item := range plan.TransitiveOrUnfixable {
			writeActionItemMD(&b, item)
		}
	}

	fmt.Fprintf(&b, "## Definition of Done\n\n")
	fmt.Fprintf(&b, "- [ ] Update package versions and regenerate lockfiles/assets (`dotnet restore` / `npm install`)\n")
	fmt.Fprintf(&b, "- [ ] Build and verify automated unit/integration tests pass\n")
	fmt.Fprintf(&b, "- [ ] Re-run verification and confirm policy passes (exit code `0`):\n\n")
	fmt.Fprintf(&b, "```powershell\n%s\n```\n\n", plan.VerifyCommand)

	if report.Licenses != nil {
		lic := report.Licenses
		fmt.Fprintf(&b, "## License Inventory (%d packages)\n\n", lic.TotalPackages)
		fmt.Fprintf(&b, "- Permissive: `%d` | Weak-Copyleft: `%d` | Strong-Copyleft: `%d` | Unknown: `%d`\n",
			lic.ByTier.Permissive, lic.ByTier.WeakCopyleft, lic.ByTier.StrongCopyleft, lic.ByTier.Unknown)
		if len(lic.PolicyViolations) > 0 {
			fmt.Fprintf(&b, "- **License Policy Violations (%d):**\n", len(lic.PolicyViolations))
			for _, v := range lic.PolicyViolations {
				fmt.Fprintf(&b, "  - [%s] `%s@%s` (%s) — `%s`\n",
					strings.ToUpper(v.Tier), mdEscape(v.Package), mdEscape(v.ResolvedVersion), v.Ecosystem, mdEscape(v.License))
			}
		}
		b.WriteByte('\n')
	}

	if len(report.SuppressedFindings) > 0 {
		fmt.Fprintf(&b, "## Suppressed Findings (%d)\n\n", len(report.SuppressedFindings))
		for _, sf := range report.SuppressedFindings {
			fmt.Fprintf(&b, "- `%s` on `%s@%s` — %s _(expires `%s`, author: %s)_\n",
				mdEscape(sf.Finding.Advisory.ID), mdEscape(sf.Finding.Package.Name), mdEscape(sf.Finding.Package.ResolvedVersion),
				mdEscape(sf.Reason), mdEscape(sf.Expires), mdEscape(sf.Author))
		}
		b.WriteByte('\n')
	}
	if len(report.ExpiredSuppressions) > 0 {
		fmt.Fprintf(&b, "## Expired Suppressions Warning (%d)\n\n", len(report.ExpiredSuppressions))
		for _, exp := range report.ExpiredSuppressions {
			fmt.Fprintf(&b, "- **EXPIRED `%s`** (`%s`): %s\n", mdEscape(exp.Expires), mdEscape(exp.ID), mdEscape(exp.Message))
		}
		b.WriteByte('\n')
	}

	if len(report.OperationalErrors) > 0 {
		fmt.Fprintf(&b, "## Operational Warnings\n\n")
		for _, oe := range report.OperationalErrors {
			fmt.Fprintf(&b, "- `[%s]` %s\n", mdEscape(oe.Code), mdEscape(oe.Message))
		}
		b.WriteByte('\n')
	}

	fmt.Fprintf(&b, "---\n_%s_\n", mdEscape(report.Metadata.AssessmentBoundary))
	return b.Bytes()
}

func writeActionItemMD(b *bytes.Buffer, item ActionItem) {
	sevBadge := strings.ToUpper(string(item.MaxSeverity))
	if item.MaxRawScore != nil {
		sevBadge = fmt.Sprintf("%s %.1f", sevBadge, *item.MaxRawScore)
	}
	if item.HasKEV {
		sevBadge += " · CISA KEV"
	}
	if item.MaxEPSS != nil {
		sevBadge += fmt.Sprintf(" · EPSS %.0f%%", *item.MaxEPSS*100)
	}
	if item.BaselineStatus != "" {
		sevBadge += " · " + strings.ToUpper(item.BaselineStatus)
	}

	targetStr := "no published fix"
	if item.TargetVersion != "" {
		targetStr = fmt.Sprintf("`>= %s` (%s)", mdEscape(item.TargetVersion), strings.ToUpper(item.UpgradeType))
	}
	role := string(item.Relationship)
	if item.IsDev {
		role += ", dev"
	}

	fmt.Fprintf(b, "### [%s · %s] `%s` `%s` → %s\n\n",
		item.Priority, sevBadge, mdEscape(item.PackageName), mdEscape(item.CurrentVersion), targetStr)
	fmt.Fprintf(b, "- **Ecosystem / Scope:** %s (%s) — **%d advisories** (%s)\n",
		item.Ecosystem, role, item.AdvisoryCount, formatSeverityChips(item.SeverityCounts))
	if len(item.DependencyPath) > 0 {
		fmt.Fprintf(b, "- **Introduced By:** `%s`\n", mdEscape(strings.Join(item.DependencyPath, " -> ")))
	}
	if item.ActionGuidance != "" {
		fmt.Fprintf(b, "- **Action:** %s\n", mdEscape(item.ActionGuidance))
	}

	if len(item.TopAdvisories) > 0 {
		fmt.Fprintf(b, "- **Key Advisories:**\n")
		for _, adv := range item.TopAdvisories {
			label := adv.ID
			if adv.CVE != "" && adv.CVE != adv.ID {
				label = adv.ID + " / " + adv.CVE
			}
			link := fmt.Sprintf("`%s`", mdEscape(label))
			if adv.URL != "" {
				link = fmt.Sprintf("[`%s`](%s)", mdEscape(label), adv.URL)
			}
			extra := strings.ToUpper(string(adv.Severity))
			if adv.RawScore != nil {
				extra = fmt.Sprintf("%s %.1f", extra, *adv.RawScore)
			}
			if adv.KnownExploited {
				extra += ", KEV"
			}
			summary := adv.Summary
			if summary == "" {
				summary = "See advisory link for details"
			}
			fmt.Fprintf(b, "  - %s (%s) — %s\n", link, extra, mdEscape(truncateText(summary, 140)))
		}
		if item.AdvisoryCount > len(item.TopAdvisories) {
			fmt.Fprintf(b, "  - _...and %d additional advisories resolved by this upgrade_\n", item.AdvisoryCount-len(item.TopAdvisories))
		}
	}

	// Affected projects checklist (explicit prod vs test split)
	totalProjs := len(item.ProdProjects) + len(item.TestProjects)
	fmt.Fprintf(b, "- **Affected Projects (%d total: %d prod, %d test):**\n", totalProjs, len(item.ProdProjects), len(item.TestProjects))
	writeProjectChecklistMD(b, item.ProdProjects, false, 20)
	if len(item.TestProjects) > 0 {
		writeProjectChecklistMD(b, item.TestProjects, true, 10)
	}

	if len(item.FixCommands) > 0 {
		fmt.Fprintf(b, "- **Suggested Fix:**\n\n```powershell\n")
		for _, c := range item.FixCommands {
			fmt.Fprintf(b, "%s\n", c)
		}
		fmt.Fprintf(b, "```\n")
	}
	b.WriteByte('\n')
}

func writeProjectChecklistMD(b *bytes.Buffer, projs []ActionProject, isTest bool, maxShow int) {
	tag := ""
	if isTest {
		tag = " _(test)_"
	}
	limit := len(projs)
	if limit > maxShow {
		limit = maxShow
	}
	for i := 0; i < limit; i++ {
		p := projs[i]
		ctxStr := ""
		if len(p.Contexts) > 0 && !(len(p.Contexts) == 1 && p.Contexts[0] == ".") {
			ctxStr = fmt.Sprintf(" `[%s]`", strings.Join(p.Contexts, ", "))
		}
		fmt.Fprintf(b, "  - [ ] `%s`%s%s\n", mdEscape(p.ProjectPath), ctxStr, tag)
	}
	if len(projs) > limit {
		fmt.Fprintf(b, "  - _...and %d more %s project(s)_\n", len(projs)-limit, map[bool]string{true: "test", false: "production"}[isTest])
	}
}

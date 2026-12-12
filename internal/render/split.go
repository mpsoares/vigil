package render

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/mpsoares/vigil/internal/engine"
	"github.com/mpsoares/vigil/internal/model"
)

// SplitEntry records one generated work-item report file.
type SplitEntry struct {
	Key            string
	FileName       string
	FilePath       string
	Priority       string
	FindingsCount  int
	PackagesCount  int
	QuickWins      int
	MajorUpgrades  int
	HasKEV         bool
	SeverityCounts model.SeverityCounts
}

// SplitSummary summarizes all work-item reports written to --output-dir.
type SplitSummary struct {
	OutputDir string
	IndexPath string
	Entries   []SplitEntry
}

var (
	monorepoContainers = map[string]bool{
		"services":      true,
		"apps":          true,
		"packages":      true,
		"nugetpackages": true,
		"src":           true,
		"libs":          true,
		"modules":       true,
		"microservices": true,
	}
	nonSlugRe = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)
)

// DeriveServiceGroup maps a relative project path to a logical team/service owner key.
// Examples:
//   - "Services/Billing/Billing.Api/Billing.Api.csproj" -> "Services/Billing"
//   - "NugetPackages/Platform/Core/Core.csproj"         -> "NugetPackages/Platform"
//   - "Connectors/Plugins/Foo/Foo.csproj"               -> "Connectors"
//   - "App.csproj"                                      -> "root"
func DeriveServiceGroup(projectPath string) string {
	norm := strings.TrimPrefix(strings.ReplaceAll(projectPath, "\\", "/"), "./")
	segs := strings.Split(norm, "/")
	if len(segs) <= 1 {
		return "root"
	}
	first := strings.ToLower(segs[0])
	if monorepoContainers[first] && len(segs) >= 3 {
		return segs[0] + "/" + segs[1]
	}
	return segs[0]
}

// WriteSplitReports generates one focused work-item report per service or per package
// inside outDir, plus an executive index digest file.
func WriteSplitReports(report model.AssessmentReport, splitBy, format, outDir string, opts RenderOptions) (SplitSummary, error) {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return SplitSummary{}, fmt.Errorf("create output directory %q: %w", outDir, err)
	}

	ext := formatFileExt(format)
	grouped := groupFindingsForSplit(report.Findings, splitBy)

	keys := make([]string, 0, len(grouped))
	for k := range grouped {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	usedSlugs := make(map[string]int)
	entries := make([]SplitEntry, 0, len(keys))

	for _, key := range keys {
		subFindings := grouped[key]
		subReport := buildScopedReport(report, key, subFindings)
		plan := BuildActionPlan(subReport)

		data, err := renderFormatted(subReport, format, opts)
		if err != nil {
			return SplitSummary{}, fmt.Errorf("render split report %q: %w", key, err)
		}

		slug := safeFileSlug(key)
		if n := usedSlugs[slug]; n > 0 {
			slug = fmt.Sprintf("%s-%d", slug, n+1)
		}
		usedSlugs[slug]++

		fileName := slug + ext
		filePath := filepath.Join(outDir, fileName)
		if err := WriteFileAtomic(filePath, data); err != nil {
			return SplitSummary{}, fmt.Errorf("write split report %q: %w", filePath, err)
		}

		maxSev := model.SeverityUnknown
		hasKEV := false
		for _, f := range subFindings {
			if model.SeverityRank(f.Severity.Normalized) > model.SeverityRank(maxSev) {
				maxSev = f.Severity.Normalized
			}
			if f.ThreatIntel != nil && f.ThreatIntel.KnownExploited {
				hasKEV = true
			}
		}

		entries = append(entries, SplitEntry{
			Key:            key,
			FileName:       fileName,
			FilePath:       filePath,
			Priority:       priorityTier(hasKEV, maxSev),
			FindingsCount:  len(subFindings),
			PackagesCount:  plan.TotalPackages,
			QuickWins:      len(plan.QuickWins),
			MajorUpgrades:  len(plan.MajorUpgrades),
			HasKEV:         hasKEV,
			SeverityCounts: subReport.Metrics.BySeverity,
		})
	}

	// Sort index entries by priority (P0 -> P1 -> P2 -> P3), then KEV, then Critical/High counts
	sort.Slice(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		if a.Priority != b.Priority {
			return a.Priority < b.Priority
		}
		if a.HasKEV != b.HasKEV {
			return a.HasKEV
		}
		if a.SeverityCounts.Critical != b.SeverityCounts.Critical {
			return a.SeverityCounts.Critical > b.SeverityCounts.Critical
		}
		if a.SeverityCounts.High != b.SeverityCounts.High {
			return a.SeverityCounts.High > b.SeverityCounts.High
		}
		return a.Key < b.Key
	})

	indexName := "index.md"
	var indexBytes []byte
	if format == "html" {
		indexName = "index.html"
		indexBytes = buildSplitIndexHTML(report, splitBy, entries)
	} else {
		indexBytes = buildSplitIndexMD(report, splitBy, entries)
	}
	indexPath := filepath.Join(outDir, indexName)
	if err := WriteFileAtomic(indexPath, indexBytes); err != nil {
		return SplitSummary{}, fmt.Errorf("write split index %q: %w", indexPath, err)
	}

	return SplitSummary{
		OutputDir: outDir,
		IndexPath: indexPath,
		Entries:   entries,
	}, nil
}

func groupFindingsForSplit(findings []model.Finding, splitBy string) map[string][]model.Finding {
	out := make(map[string][]model.Finding)
	if splitBy == "package" {
		for _, f := range findings {
			k := fmt.Sprintf("%s/%s@%s", f.Package.Ecosystem, f.Package.Name, f.Package.ResolvedVersion)
			out[k] = append(out[k], f)
		}
		return out
	}

	// splitBy == "service"
	for _, f := range findings {
		locsBySvc := make(map[string][]model.FindingLocation)
		for _, loc := range f.Locations {
			svc := DeriveServiceGroup(loc.ProjectPath)
			locsBySvc[svc] = append(locsBySvc[svc], loc)
		}
		for svc, locs := range locsBySvc {
			clone := f
			clone.Locations = locs
			testOnly := len(locs) > 0
			for _, l := range locs {
				if !l.IsTestProject {
					testOnly = false
					break
				}
			}
			clone.TestOnly = testOnly
			out[svc] = append(out[svc], clone)
		}
	}
	return out
}

func buildScopedReport(base model.AssessmentReport, scopeKey string, findings []model.Finding) model.AssessmentReport {
	sub := base
	sub.Metadata.TargetPath = scopeKey
	sub.Findings = findings
	sub.Metrics = engine.ComputeMetrics(findings, len(findings))
	return sub
}

func renderFormatted(report model.AssessmentReport, format string, opts RenderOptions) ([]byte, error) {
	switch format {
	case "json":
		return FormatJSON(report)
	case "action-md":
		return FormatActionMarkdown(report), nil
	case "pr-comment":
		return FormatPRComment(report), nil
	case "html":
		return FormatHTML(report), nil
	case "markdown":
		return FormatMarkdown(report, opts), nil
	case "sarif":
		return FormatSARIF(report)
	case "csv":
		return FormatCSV(report)
	default:
		return FormatTableWithOptions(report, opts), nil
	}
}

func formatFileExt(format string) string {
	switch format {
	case "json":
		return ".json"
	case "html":
		return ".html"
	case "sarif":
		return ".sarif"
	case "csv":
		return ".csv"
	case "table":
		return ".txt"
	default:
		return ".md"
	}
}

func safeFileSlug(key string) string {
	s := strings.ToLower(strings.TrimSpace(key))
	s = strings.ReplaceAll(s, "/", "-")
	s = strings.ReplaceAll(s, "\\", "-")
	s = strings.ReplaceAll(s, "@", "-")
	s = nonSlugRe.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-.")
	if s == "" {
		return "item"
	}
	if len(s) > 90 {
		s = s[:90]
	}
	return s
}

func buildSplitIndexMD(report model.AssessmentReport, splitBy string, entries []SplitEntry) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "# vigil Remediation Work-Item Index (split by %s)\n\n", splitBy)
	fmt.Fprintf(&b, "- **Target:** `%s`\n", mdEscape(report.Metadata.TargetPath))
	fmt.Fprintf(&b, "- **Timestamp (UTC):** `%s`\n", mdEscape(report.Metadata.ScanTimestamp))
	fmt.Fprintf(&b, "- **Work Items Generated:** `%d` (covering `%d` findings across `%d` packages)\n\n",
		len(entries), len(report.Findings), report.Metrics.AffectedPackageVersions)

	if len(entries) == 0 {
		fmt.Fprintf(&b, "No findings matched the active scope/filters; zero work items generated.\n")
		return b.Bytes()
	}

	fmt.Fprintf(&b, "| Priority | Work Item Scope | Crit | High | Med | Low | KEV | Quick Wins | Major | Report File |\n")
	fmt.Fprintf(&b, "| --- | --- | ---: | ---: | ---: | ---: | :---: | ---: | ---: | --- |\n")
	for _, e := range entries {
		kev := ""
		if e.HasKEV {
			kev = "**YES**"
		}
		fmt.Fprintf(&b, "| **%s** | `%s` | %d | %d | %d | %d | %s | %d | %d | [%s](%s) |\n",
			e.Priority, mdEscape(e.Key),
			e.SeverityCounts.Critical, e.SeverityCounts.High, e.SeverityCounts.Medium, e.SeverityCounts.Low,
			kev, e.QuickWins, e.MajorUpgrades, e.FileName, e.FileName)
	}
	return b.Bytes()
}

func buildSplitIndexHTML(report model.AssessmentReport, splitBy string, entries []SplitEntry) []byte {
	var b bytes.Buffer
	b.WriteString(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>vigil Work-Item Digest</title></head>`)
	b.WriteString(`<body style="margin:0;padding:20px;background:#f4f6f8;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#1f2937;font-size:14px;">`)
	b.WriteString(`<div style="max-width:960px;margin:0 auto;background:#ffffff;border:1px solid #d1d5db;border-radius:8px;overflow:hidden;">`)
	fmt.Fprintf(&b, `<div style="background:#0f172a;color:#f8fafc;padding:18px 24px;"><h1 style="margin:0;font-size:20px;">vigil Remediation Digest (split by %s)</h1><div style="font-size:13px;color:#cbd5e1;margin-top:4px;">Target: <code>%s</code> &nbsp;|&nbsp; %s &nbsp;|&nbsp; %d work items</div></div>`,
		escHTML(splitBy), escHTML(report.Metadata.TargetPath), escHTML(report.Metadata.ScanTimestamp), len(entries))
	b.WriteString(`<div style="padding:20px 24px;">`)
	b.WriteString(`<table width="100%" cellpadding="8" cellspacing="0" style="border-collapse:collapse;font-size:13px;">`)
	b.WriteString(`<tr style="background:#f8fafc;border-bottom:2px solid #cbd5e1;text-align:left;"><th>Priority</th><th>Scope</th><th>Crit</th><th>High</th><th>KEV</th><th>Quick Wins</th><th>Major</th><th>Report</th></tr>`)
	for _, e := range entries {
		kev := ""
		if e.HasKEV {
			kev = `<span style="background:#7f1d1d;color:#fff;padding:2px 6px;border-radius:3px;font-size:11px;font-weight:700;">KEV</span>`
		}
		fmt.Fprintf(&b, `<tr style="border-bottom:1px solid #e2e8f0;"><td><strong>%s</strong></td><td><code>%s</code></td><td>%d</td><td>%d</td><td>%s</td><td>%d</td><td>%d</td><td><a href="%s" style="color:#2563eb;text-decoration:none;font-weight:600;">%s</a></td></tr>`,
			escHTML(e.Priority), escHTML(e.Key), e.SeverityCounts.Critical, e.SeverityCounts.High, kev, e.QuickWins, e.MajorUpgrades, escHTML(e.FileName), escHTML(e.FileName))
	}
	b.WriteString(`</table></div></div></body></html>` + "\n")
	return b.Bytes()
}

package org

import (
	"bytes"
	"fmt"
	"html"
	"strings"

	"github.com/mpsoares/vigil/internal/branding"
	"github.com/mpsoares/vigil/internal/model"
)

// RenderOrgDashboardHTML renders a self-contained, zero-script executive HTML dashboard
// ranking repositories by security risk and visualizing historical vulnerability trends via inline SVG.
func RenderOrgDashboardHTML(rep OrgReport) []byte {
	var b bytes.Buffer
	b.WriteString(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>vigil Organization Security Dashboard</title>
</head>
<body style="margin:0;padding:24px;background:#f4f6f8;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#1f2937;font-size:14px;line-height:1.5;">
<div style="max-width:1120px;margin:0 auto;background:#ffffff;border:1px solid #d1d5db;border-radius:10px;overflow:hidden;">
`)

	// Header
	b.WriteString(`<div style="background:#0f172a;color:#f8fafc;padding:22px 28px;">`)
	b.WriteString(branding.LogoHTML())
	fmt.Fprintf(&b, `<h1 style="margin:0 0 6px 0;font-size:22px;font-weight:700;">vigil Organization Security Dashboard</h1>`)
	fmt.Fprintf(&b, `<div style="font-size:13px;color:#cbd5e1;">Scope: <code style="background:#1e293b;padding:2px 6px;border-radius:4px;">%s</code> &nbsp;|&nbsp; Scanned (UTC): %s &nbsp;|&nbsp; Repositories: %d</div>`,
		html.EscapeString(rep.Scope), html.EscapeString(rep.ScanTimestamp), rep.TotalRepos)
	b.WriteString(`</div><div style="padding:22px 28px;">`)

	// KPI strip
	b.WriteString(`<table role="presentation" width="100%" cellpadding="0" cellspacing="8" style="border-collapse:separate;margin:0 -8px 18px -8px;"><tr>`)
	writeOrgKPI(&b, "Repositories", fmt.Sprintf("%d", rep.TotalRepos), "#0f172a", "#f8fafc")
	writeOrgKPI(&b, "Policy Failing", fmt.Sprintf("%d", rep.FailingRepos), "#dc2626", "#fef2f2")
	writeOrgKPI(&b, "Critical", fmt.Sprintf("%d", rep.TotalCritical), "#dc2626", "#fef2f2")
	writeOrgKPI(&b, "High", fmt.Sprintf("%d", rep.TotalHigh), "#ea580c", "#fff7ed")
	writeOrgKPI(&b, "CISA KEV", fmt.Sprintf("%d", rep.TotalKEV), "#991b1b", "#fef2f2")
	writeOrgKPI(&b, "Malicious", fmt.Sprintf("%d", rep.TotalMalicious), "#7f1d1d", "#fef2f2")
	writeOrgKPI(&b, "License Fails", fmt.Sprintf("%d", rep.LicenseViolations), "#6b21a8", "#faf5ff")
	writeOrgKPI(&b, "Avg Coverage", fmt.Sprintf("%.1f%%", rep.AvgCoverage), "#15803d", "#f0fdf4")
	b.WriteString(`</tr></table>`)

	// Delta banner
	if rep.Delta != nil {
		d := rep.Delta
		fmt.Fprintf(&b, `<div style="background:#eff6ff;border-left:4px solid #2563eb;padding:10px 14px;margin-bottom:18px;border-radius:4px;color:#1e40af;font-size:13px;"><strong>Trend vs. Previous Run (%s):</strong> Critical %s &nbsp;|&nbsp; High %s &nbsp;|&nbsp; Total Findings %s &nbsp;|&nbsp; KEV %s &nbsp;|&nbsp; Failing Repos %s</div>`,
			html.EscapeString(d.PreviousTimestamp),
			fmtSigned(d.DeltaCritical), fmtSigned(d.DeltaHigh), fmtSigned(d.DeltaTotal),
			fmtSigned(d.DeltaKEV), fmtSigned(d.DeltaFailingRepos))
	}

	// Historical trend SVG chart
	if len(rep.History) >= 2 {
		writeTrendSVG(&b, rep.History)
	}

	// Repository risk ranking table
	b.WriteString(`<h2 style="margin:8px 0 10px 0;font-size:16px;color:#0f172a;">Repository Risk Ranking</h2>`)
	b.WriteString(`<table width="100%" cellpadding="8" cellspacing="0" style="border-collapse:collapse;border:1px solid #e2e8f0;font-size:13px;">`)
	b.WriteString(`<thead><tr style="background:#f8fafc;color:#334155;text-align:left;border-bottom:2px solid #cbd5e1;">`)
	b.WriteString(`<th>Repository</th><th>Status</th><th>Policy</th><th align="right">Crit</th><th align="right">High</th><th align="right">Med</th><th align="right">KEV</th><th align="right">Mal</th><th align="right">Lic</th><th align="right">Coverage</th><th>Reports</th>`)
	b.WriteString(`</tr></thead><tbody>`)

	for _, r := range rep.Repos {
		nameCell := html.EscapeString(r.Name)
		if r.WebURL != "" {
			nameCell = fmt.Sprintf(`<a href="%s" style="color:#1d4ed8;text-decoration:none;font-weight:600;">%s</a>`, html.EscapeString(r.WebURL), nameCell)
		} else {
			nameCell = fmt.Sprintf(`<strong>%s</strong>`, nameCell)
		}
		if r.Error != "" {
			nameCell += fmt.Sprintf(`<div style="font-size:11px;color:#b91c1c;">%s</div>`, html.EscapeString(r.Error))
		}
		polBadge := badgeHTML(string(r.PolicyStatus), r.PolicyStatus == model.PolicyPass)
		var links []string
		if r.HTMLReport != "" {
			links = append(links, fmt.Sprintf(`<a href="%s" style="color:#2563eb;">HTML</a>`, html.EscapeString(r.HTMLReport)))
		}
		if r.JSONReport != "" {
			links = append(links, fmt.Sprintf(`<a href="%s" style="color:#475569;">JSON</a>`, html.EscapeString(r.JSONReport)))
		}
		fmt.Fprintf(&b, `<tr style="border-bottom:1px solid #e2e8f0;"><td>%s</td><td>%s</td><td>%s</td><td align="right" style="font-weight:700;color:%s;">%d</td><td align="right" style="font-weight:600;color:%s;">%d</td><td align="right">%d</td><td align="right">%d</td><td align="right">%d</td><td align="right">%d</td><td align="right">%.1f%%</td><td>%s</td></tr>`,
			nameCell,
			html.EscapeString(string(r.AssessmentStatus)),
			polBadge,
			numColor(r.Critical, "#dc2626"), r.Critical,
			numColor(r.High, "#ea580c"), r.High,
			r.Medium, r.KEVCount, r.MaliciousCount, r.LicenseViolations,
			r.CoveragePercent,
			strings.Join(links, " · "),
		)
	}
	b.WriteString(`</tbody></table>`)
	b.WriteString(`</div></div></body></html>`)
	return b.Bytes()
}

func writeOrgKPI(b *bytes.Buffer, label, val, fg, bg string) {
	fmt.Fprintf(b, `<td style="background:%s;border:1px solid #e2e8f0;border-radius:6px;padding:10px;text-align:center;"><div style="font-size:11px;text-transform:uppercase;color:#475569;font-weight:600;">%s</div><div style="font-size:20px;font-weight:700;color:%s;margin-top:2px;">%s</div></td>`,
		bg, html.EscapeString(label), fg, html.EscapeString(val))
}

func badgeHTML(text string, ok bool) string {
	bg, fg := "#fee2e2", "#991b1b"
	if ok {
		bg, fg = "#dcfce7", "#166534"
	} else if text == string(model.PolicyNotEvaluated) {
		bg, fg = "#f1f5f9", "#475569"
	}
	return fmt.Sprintf(`<span style="display:inline-block;padding:2px 8px;border-radius:999px;background:%s;color:%s;font-size:11px;font-weight:700;text-transform:uppercase;">%s</span>`,
		bg, fg, html.EscapeString(text))
}

func numColor(n int, active string) string {
	if n > 0 {
		return active
	}
	return "#64748b"
}

func fmtSigned(n int) string {
	if n > 0 {
		return fmt.Sprintf("+%d", n)
	}
	return fmt.Sprintf("%d", n)
}

func writeTrendSVG(b *bytes.Buffer, pts []TrendPoint) {
	const w, h, pad = 760, 140, 20
	maxVal := 1
	for _, p := range pts {
		if p.Critical+p.High > maxVal {
			maxVal = p.Critical + p.High
		}
	}
	var critPts, highPts []string
	n := len(pts)
	for i, p := range pts {
		x := pad + (i*(w-2*pad))/(n-1)
		yc := h - pad - (p.Critical*(h-2*pad))/maxVal
		yh := h - pad - ((p.Critical+p.High)*(h-2*pad))/maxVal
		critPts = append(critPts, fmt.Sprintf("%d,%d", x, yc))
		highPts = append(highPts, fmt.Sprintf("%d,%d", x, yh))
	}

	b.WriteString(`<div style="margin-bottom:18px;padding:12px 16px;border:1px solid #e2e8f0;border-radius:6px;background:#f8fafc;">`)
	fmt.Fprintf(b, `<div style="font-size:13px;font-weight:700;color:#0f172a;margin-bottom:6px;">Historical Vulnerability Trend (%d snapshots) &mdash; <span style="color:#dc2626;">Critical</span> &amp; <span style="color:#ea580c;">Critical+High</span></div>`, n)
	fmt.Fprintf(b, `<svg viewBox="0 0 %d %d" width="100%%" height="%d" xmlns="http://www.w3.org/2000/svg" style="background:#ffffff;border:1px solid #e2e8f0;border-radius:4px;">`, w, h, h)
	fmt.Fprintf(b, `<polyline fill="none" stroke="#ea580c" stroke-width="2.5" points="%s" />`, strings.Join(highPts, " "))
	fmt.Fprintf(b, `<polyline fill="none" stroke="#dc2626" stroke-width="2.5" points="%s" />`, strings.Join(critPts, " "))
	b.WriteString(`</svg></div>`)
}

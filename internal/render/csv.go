package render

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"strconv"
	"strings"

	"github.com/mpsoares/vigil/internal/model"
)

// FormatCSV renders findings as deterministic RFC 4180 CSV for spreadsheet/BI triage.
func FormatCSV(report model.AssessmentReport) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)

	includeLicenses := report.Licenses != nil
	header := []string{
		"severity",
		"cvss_score",
		"ecosystem",
		"package",
		"version",
		"local_alias",
		"relationship",
		"is_dev",
		"is_optional",
		"advisory_id",
		"aliases",
		"recommended_fix",
		"is_fixable",
		"known_exploited",
		"epss_score",
		"epss_percentile",
		"locations",
		"summary",
	}
	if includeLicenses {
		header = append(header, "license", "license_tier")
	}
	if err := w.Write(header); err != nil {
		return nil, fmt.Errorf("write CSV header: %w", err)
	}

	for _, f := range report.Findings {
		scoreStr := ""
		if f.Severity.RawScore != nil {
			scoreStr = fmt.Sprintf("%.1f", *f.Severity.RawScore)
		}
		devStr := ""
		if f.DependencyContext.IsDev != nil {
			devStr = strconv.FormatBool(*f.DependencyContext.IsDev)
		}
		optStr := ""
		if f.DependencyContext.IsOptional != nil {
			optStr = strconv.FormatBool(*f.DependencyContext.IsOptional)
		}
		locs := make([]string, 0, len(f.Locations))
		for _, l := range f.Locations {
			locs = append(locs, fmt.Sprintf("%s [%s]", l.ProjectPath, l.Context))
		}
		kevStr := "false"
		epssStr := ""
		epssPctStr := ""
		if f.ThreatIntel != nil {
			kevStr = strconv.FormatBool(f.ThreatIntel.KnownExploited)
			if f.ThreatIntel.EPSSScore != nil {
				epssStr = fmt.Sprintf("%.5f", *f.ThreatIntel.EPSSScore)
			}
			if f.ThreatIntel.EPSSPercentile != nil {
				epssPctStr = fmt.Sprintf("%.5f", *f.ThreatIntel.EPSSPercentile)
			}
		}
		row := []string{
			string(f.Severity.Normalized),
			scoreStr,
			string(f.Package.Ecosystem),
			f.Package.Name,
			f.Package.ResolvedVersion,
			f.Package.LocalAlias,
			string(f.DependencyContext.Relationship),
			devStr,
			optStr,
			f.Advisory.ID,
			strings.Join(f.Advisory.Aliases, ";"),
			f.RecommendedFix,
			strconv.FormatBool(f.IsFixable),
			kevStr,
			epssStr,
			epssPctStr,
			strings.Join(locs, "; "),
			SanitizeTerminalText(f.Advisory.Summary),
		}
		if includeLicenses {
			row = append(row, f.Package.License, f.Package.LicenseTier)
		}
		if err := w.Write(row); err != nil {
			return nil, fmt.Errorf("write CSV row: %w", err)
		}
	}

	w.Flush()
	if err := w.Error(); err != nil {
		return nil, fmt.Errorf("flush CSV: %w", err)
	}
	return buf.Bytes(), nil
}

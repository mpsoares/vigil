package render

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/mpsoares/vigil/internal/model"
)

// FormatJSON renders an AssessmentReport as deterministic, indented UTF-8 JSON without HTML escaping.
func FormatJSON(report model.AssessmentReport) ([]byte, error) {
	normalized := ensureNonNilSlices(report)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(normalized); err != nil {
		return nil, fmt.Errorf("encode JSON report: %w", err)
	}
	return buf.Bytes(), nil
}

func ensureNonNilSlices(r model.AssessmentReport) model.AssessmentReport {
	if r.Metadata.EffectiveOptions.ExcludePaths == nil {
		r.Metadata.EffectiveOptions.ExcludePaths = []string{}
	}
	if r.Metadata.EffectiveOptions.ExcludePackages == nil {
		r.Metadata.EffectiveOptions.ExcludePackages = []string{}
	}
	if r.Metadata.AssessedFiles == nil {
		r.Metadata.AssessedFiles = []model.InventoryFile{}
	}
	if r.Coverage.Items == nil {
		r.Coverage.Items = []model.CoverageItem{}
	}
	if r.Coverage.UnresolvedItems == nil {
		r.Coverage.UnresolvedItems = []model.UnresolvedItem{}
	}
	if r.Coverage.ExcludedPackages == nil {
		r.Coverage.ExcludedPackages = []model.ExcludedPackageItem{}
	}
	if r.Coverage.ExcludedAdvisories == nil {
		r.Coverage.ExcludedAdvisories = []string{}
	}
	if r.Findings == nil {
		r.Findings = []model.Finding{}
	} else {
		findings := make([]model.Finding, len(r.Findings))
		for i, f := range r.Findings {
			if f.Locations == nil {
				f.Locations = []model.FindingLocation{}
			}
			if f.Advisory.Aliases == nil {
				f.Advisory.Aliases = []string{}
			}
			if f.Advisory.References == nil {
				f.Advisory.References = []model.AdvisoryReference{}
			}
			if f.Advisory.Sources == nil {
				f.Advisory.Sources = []string{}
			}
			if f.Remediation == nil {
				f.Remediation = []model.RemediationCandidate{}
			}
			if f.Limitations == nil {
				f.Limitations = []string{}
			}
			findings[i] = f
		}
		r.Findings = findings
	}
	if r.OperationalErrors == nil {
		r.OperationalErrors = []model.OperationalError{}
	}
	return r
}

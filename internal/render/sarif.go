package render

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/mpsoares/vigil/internal/model"
)

// FormatSARIF renders an AssessmentReport as SARIF 2.1.0 JSON for GitHub Code Scanning,
// Azure DevOps Advanced Security, and IDE SARIF viewers.
func FormatSARIF(report model.AssessmentReport) ([]byte, error) {
	type sarifMessage struct {
		Text string `json:"text"`
	}
	type sarifRule struct {
		ID               string         `json:"id"`
		Name             string         `json:"name,omitempty"`
		ShortDescription sarifMessage   `json:"shortDescription"`
		HelpURI          string         `json:"helpUri,omitempty"`
		Properties       map[string]any `json:"properties,omitempty"`
	}
	type sarifArtifactLocation struct {
		URI string `json:"uri"`
	}
	type sarifPhysicalLocation struct {
		ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	}
	type sarifLocation struct {
		PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
	}
	type sarifResult struct {
		RuleID     string          `json:"ruleId"`
		Level      string          `json:"level"`
		Message    sarifMessage    `json:"message"`
		Locations  []sarifLocation `json:"locations"`
		Properties map[string]any  `json:"properties,omitempty"`
	}

	ruleMap := make(map[string]sarifRule)
	results := make([]sarifResult, 0, len(report.Findings))

	for _, f := range report.Findings {
		if _, exists := ruleMap[f.Advisory.ID]; !exists {
			helpURI := ""
			for _, ref := range f.Advisory.References {
				if ref.URL != "" {
					helpURI = ref.URL
					break
				}
			}
			props := map[string]any{
				"tags":                append([]string{"security", string(f.Package.Ecosystem)}, f.Advisory.Aliases...),
				"precision":           "high",
				"normalized-severity": string(f.Severity.Normalized),
			}
			if f.Severity.RawScore != nil {
				props["security-severity"] = fmt.Sprintf("%.1f", *f.Severity.RawScore)
			} else {
				props["security-severity"] = defaultSecuritySeverity(f.Severity.Normalized)
			}
			summary := f.Advisory.Summary
			if summary == "" {
				summary = "Vulnerability advisory " + f.Advisory.ID
			}
			ruleMap[f.Advisory.ID] = sarifRule{
				ID:               f.Advisory.ID,
				Name:             f.Advisory.ID,
				ShortDescription: sarifMessage{Text: summary},
				HelpURI:          helpURI,
				Properties:       props,
			}
		}

		locs := make([]sarifLocation, 0, len(f.Locations))
		for _, loc := range f.Locations {
			uri := loc.InventoryPath
			if uri == "" {
				uri = loc.ProjectPath
			}
			locs = append(locs, sarifLocation{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: uri},
				},
			})
		}

		msg := fmt.Sprintf("%s package %s@%s matches advisory %s (%s)",
			f.Package.Ecosystem, f.Package.Name, f.Package.ResolvedVersion, f.Advisory.ID, strings.ToUpper(string(f.Severity.Normalized)))
		if f.RecommendedFix != "" {
			msg += fmt.Sprintf(". Recommended upgrade: >= %s.", f.RecommendedFix)
		}
		if f.Advisory.Summary != "" {
			msg += " " + f.Advisory.Summary
		}

		resProps := map[string]any{
			"ecosystem":       string(f.Package.Ecosystem),
			"package":         f.Package.Name,
			"resolvedVersion": f.Package.ResolvedVersion,
			"relationship":    string(f.DependencyContext.Relationship),
			"isFixable":       f.IsFixable,
		}
		if f.RecommendedFix != "" {
			resProps["recommendedFix"] = f.RecommendedFix
		}
		if f.DependencyContext.IsDev != nil {
			resProps["isDev"] = *f.DependencyContext.IsDev
		}
		if f.IsMalicious {
			resProps["isMalicious"] = true
		}
		if f.Reachability != nil {
			resProps["reachabilityStatus"] = f.Reachability.Status
			if len(f.Reachability.Evidence) > 0 {
				resProps["reachabilityEvidence"] = f.Reachability.Evidence
			}
		}
		if f.ThreatIntel != nil {
			resProps["knownExploited"] = f.ThreatIntel.KnownExploited
			if f.ThreatIntel.EPSSScore != nil {
				resProps["epssScore"] = *f.ThreatIntel.EPSSScore
			}
			if f.ThreatIntel.EPSSPercentile != nil {
				resProps["epssPercentile"] = *f.ThreatIntel.EPSSPercentile
			}
		}

		results = append(results, sarifResult{
			RuleID:     f.Advisory.ID,
			Level:      sarifLevel(f.Severity.Normalized),
			Message:    sarifMessage{Text: msg},
			Locations:  locs,
			Properties: resProps,
		})
	}

	if report.Licenses != nil && len(report.Licenses.PolicyViolations) > 0 {
		const licRuleID = "vigil/license-policy"
		ruleMap[licRuleID] = sarifRule{
			ID:               licRuleID,
			Name:             "LicensePolicyViolation",
			ShortDescription: sarifMessage{Text: "Package license violates configured license policy gate"},
			Properties: map[string]any{
				"tags":              []string{"license", "compliance"},
				"precision":         "high",
				"security-severity": "7.0",
			},
		}
		for _, v := range report.Licenses.PolicyViolations {
			locs := make([]sarifLocation, 0, len(v.Projects))
			for _, proj := range v.Projects {
				locs = append(locs, sarifLocation{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: proj},
					},
				})
			}
			reason := v.Reason
			if reason == "" {
				reason = fmt.Sprintf("disallowed tier %q", v.Tier)
			}
			results = append(results, sarifResult{
				RuleID: licRuleID,
				Level:  "error",
				Message: sarifMessage{
					Text: fmt.Sprintf("%s package %s@%s has license %q (%s): %s",
						v.Ecosystem, v.Package, v.ResolvedVersion, v.License, v.Tier, reason),
				},
				Locations: locs,
				Properties: map[string]any{
					"ecosystem":       string(v.Ecosystem),
					"package":         v.Package,
					"resolvedVersion": v.ResolvedVersion,
					"license":         v.License,
					"licenseTier":     v.Tier,
				},
			})
		}
	}

	if len(report.SupplyChainSignals) > 0 {
		const sigRuleID = "vigil/supply-chain-signal"
		ruleMap[sigRuleID] = sarifRule{
			ID:               sigRuleID,
			Name:             "SupplyChainSignal",
			ShortDescription: sarifMessage{Text: "Package supply-chain or maintenance health risk signal"},
			Properties: map[string]any{
				"tags":              []string{"supply-chain", "security"},
				"precision":         "medium",
				"security-severity": "6.0",
			},
		}
		for _, sig := range report.SupplyChainSignals {
			locs := make([]sarifLocation, 0, len(sig.Projects))
			for _, proj := range sig.Projects {
				locs = append(locs, sarifLocation{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: proj},
					},
				})
			}
			results = append(results, sarifResult{
				RuleID: sigRuleID,
				Level:  sarifLevel(sig.Severity),
				Message: sarifMessage{
					Text: fmt.Sprintf("[%s] %s package %s@%s: %s",
						strings.ToUpper(sig.Kind), sig.Ecosystem, sig.Package, sig.ResolvedVersion, sig.Message),
				},
				Locations: locs,
				Properties: map[string]any{
					"kind":            sig.Kind,
					"ecosystem":       string(sig.Ecosystem),
					"package":         sig.Package,
					"resolvedVersion": sig.ResolvedVersion,
				},
			})
		}
	}

	ruleIDs := make([]string, 0, len(ruleMap))
	for id := range ruleMap {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)
	rules := make([]sarifRule, 0, len(ruleIDs))
	for _, id := range ruleIDs {
		rules = append(rules, ruleMap[id])
	}

	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           "vigil",
						"version":        report.Metadata.ToolVersion,
						"informationUri": "https://api.osv.dev/v1",
						"rules":          rules,
					},
				},
				"results": results,
				"properties": map[string]any{
					"assessmentStatus": report.AssessmentStatus,
					"policyStatus":     report.PolicyStatus,
					"scanTimestamp":    report.Metadata.ScanTimestamp,
					"coveragePercent":  report.Coverage.CoveragePercent,
				},
			},
		},
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, fmt.Errorf("encode SARIF report: %w", err)
	}
	return buf.Bytes(), nil
}

func sarifLevel(sev model.SeverityLevel) string {
	switch sev {
	case model.SeverityCritical, model.SeverityHigh:
		return "error"
	case model.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

func defaultSecuritySeverity(sev model.SeverityLevel) string {
	switch sev {
	case model.SeverityCritical:
		return "9.0"
	case model.SeverityHigh:
		return "7.5"
	case model.SeverityMedium:
		return "5.0"
	case model.SeverityLow:
		return "2.5"
	default:
		return "0.0"
	}
}

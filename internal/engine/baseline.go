package engine

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/mpsoares/vigil/internal/model"
)

// LoadBaseline reads and validates a prior vigil JSON AssessmentReport.
func LoadBaseline(path string) (model.AssessmentReport, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return model.AssessmentReport{}, fmt.Errorf("read baseline %q: %w", path, err)
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})

	// Validate structure has required AssessmentReport keys so arbitrary JSON is rejected cleanly.
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return model.AssessmentReport{}, fmt.Errorf("malformed baseline JSON %q: %w", path, err)
	}
	if _, hasFindings := probe["findings"]; !hasFindings {
		return model.AssessmentReport{}, fmt.Errorf("invalid baseline report %q: missing 'findings' array", path)
	}
	if _, hasMeta := probe["metadata"]; !hasMeta {
		return model.AssessmentReport{}, fmt.Errorf("invalid baseline report %q: missing 'metadata' object", path)
	}

	var report model.AssessmentReport
	if err := json.Unmarshal(raw, &report); err != nil {
		return model.AssessmentReport{}, fmt.Errorf("decode baseline report %q: %w", path, err)
	}
	if report.Findings == nil {
		return model.AssessmentReport{}, fmt.Errorf("invalid baseline report %q: 'findings' must be a JSON array", path)
	}
	return report, nil
}

// ApplyBaseline classifies each current finding as "new" or "existing" against a baseline report
// using the composite key (advisoryID, ecosystem, packageName, resolvedVersion, projectPath),
// detects existing findings newly added to CISA KEV, and computes resolved baseline findings.
func ApplyBaseline(current []model.Finding, baseline model.AssessmentReport, baselinePath string) ([]model.Finding, *model.BaselineSummary) {
	type baseInfo struct {
		knownExploited bool
	}
	baseKeys := make(map[string]baseInfo)
	for _, bf := range baseline.Findings {
		isKEV := bf.ThreatIntel != nil && bf.ThreatIntel.KnownExploited
		for _, k := range findingCompositeKeys(bf) {
			prev := baseKeys[k]
			baseKeys[k] = baseInfo{knownExploited: prev.knownExploited || isKEV}
		}
	}

	currentKeys := make(map[string]bool)
	out := make([]model.Finding, len(current))
	copy(out, current)

	summary := &model.BaselineSummary{
		BaselinePath: baselinePath,
	}

	for i := range out {
		keys := findingCompositeKeys(out[i])
		allExisting := len(keys) > 0
		wasKEV := false
		for _, k := range keys {
			currentKeys[k] = true
			if bi, ok := baseKeys[k]; ok {
				if bi.knownExploited {
					wasKEV = true
				}
			} else {
				allExisting = false
			}
		}

		if allExisting {
			out[i].BaselineStatus = "existing"
			summary.ExistingCount++
			nowKEV := out[i].ThreatIntel != nil && out[i].ThreatIntel.KnownExploited
			if nowKEV && !wasKEV {
				out[i].NewlyKEV = true
				summary.NewlyKEVCount++
			}
		} else {
			out[i].BaselineStatus = "new"
			summary.NewCount++
		}
	}

	// Identify resolved baseline findings (baseline findings where none of their composite keys remain).
	var resolved []model.ResolvedFindingSummary
	for _, bf := range baseline.Findings {
		keys := findingCompositeKeys(bf)
		stillPresent := false
		for _, k := range keys {
			if currentKeys[k] {
				stillPresent = true
				break
			}
		}
		if !stillPresent {
			projSet := make(map[string]bool)
			for _, l := range bf.Locations {
				if l.ProjectPath != "" {
					projSet[l.ProjectPath] = true
				}
			}
			projs := make([]string, 0, len(projSet))
			for p := range projSet {
				projs = append(projs, p)
			}
			sort.Strings(projs)
			resolved = append(resolved, model.ResolvedFindingSummary{
				AdvisoryID:      bf.Advisory.ID,
				Ecosystem:       bf.Package.Ecosystem,
				Package:         bf.Package.Name,
				ResolvedVersion: bf.Package.ResolvedVersion,
				Severity:        bf.Severity.Normalized,
				Projects:        projs,
			})
		}
	}

	sort.Slice(resolved, func(i, j int) bool {
		a, b := resolved[i], resolved[j]
		if a.AdvisoryID != b.AdvisoryID {
			return a.AdvisoryID < b.AdvisoryID
		}
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Package != b.Package {
			return a.Package < b.Package
		}
		return a.ResolvedVersion < b.ResolvedVersion
	})

	summary.ResolvedCount = len(resolved)
	summary.ResolvedFindings = resolved
	return out, summary
}

func findingCompositeKeys(f model.Finding) []string {
	eco := strings.ToLower(strings.TrimSpace(string(f.Package.Ecosystem)))
	pkgName := strings.TrimSpace(f.Package.Name)
	if f.Package.Ecosystem == model.EcosystemNuGet {
		pkgName = strings.ToLower(pkgName)
	}
	ver := strings.TrimSpace(f.Package.ResolvedVersion)
	advID := strings.ToUpper(strings.TrimSpace(f.Advisory.ID))

	if len(f.Locations) == 0 {
		return []string{advID + "|" + eco + "|" + pkgName + "|" + ver + "|"}
	}
	seen := make(map[string]bool, len(f.Locations))
	keys := make([]string, 0, len(f.Locations))
	for _, loc := range f.Locations {
		proj := strings.ReplaceAll(strings.TrimSpace(loc.ProjectPath), "\\", "/")
		k := advID + "|" + eco + "|" + pkgName + "|" + ver + "|" + proj
		if !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

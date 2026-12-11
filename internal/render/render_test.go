package render

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mpsoares/vigil/internal/model"
	"github.com/mpsoares/vigil/internal/version"
)

func sampleReport() model.AssessmentReport {
	score := 9.8
	return model.AssessmentReport{
		Metadata: model.ReportMetadata{
			SchemaVersion:  version.SchemaVersion,
			ToolVersion:    version.Version,
			ScanTimestamp:  "2026-12-11T15:00:00Z",
			TargetPath:     ".",
			AdvisorySource: "OSV (https://api.osv.dev/v1)",
			EffectiveOptions: model.EffectiveOptions{
				Ecosystem:      "all",
				Format:         "json",
				FailOn:         "high",
				TimeoutSeconds: 30,
			},
			AssessedFiles: []model.InventoryFile{
				{
					Path:      "package-lock.json",
					SHA256:    strings.Repeat("a", 64),
					Kind:      "package-lock.json",
					Ecosystem: model.EcosystemNPM,
				},
			},
			ScopeDisclaimer:    "Scanned local resolved inventories only.",
			AssessmentBoundary: "Findings indicate version matches against published advisories without reachability analysis.",
		},
		AssessmentStatus: model.AssessmentComplete,
		PolicyStatus:     model.PolicyFail,
		Metrics: model.Metrics{
			UniqueAdvisories:        1,
			AffectedPackageVersions: 1,
			AffectedOccurrences:     1,
		},
		Coverage: model.CoverageSummary{
			Discovered: 1,
			Assessed:   1,
			Items: []model.CoverageItem{
				{ProjectPath: "package.json", InventoryPath: "package-lock.json", Ecosystem: "npm", Status: model.CoverageAssessed},
			},
		},
		Findings: []model.Finding{
			{
				Package: model.FindingPackage{
					Ecosystem:       model.EcosystemNPM,
					Name:            "lodash",
					ResolvedVersion: "4.17.20",
				},
				Locations: []model.FindingLocation{
					{
						ProjectPath:       "package.json",
						Context:           ".",
						InventoryPath:     "package-lock.json",
						DependencyContext: model.DepDirect,
						IsDev:             model.BoolPtr(false),
						IsOptional:        model.BoolPtr(false),
					},
				},
				DependencyContext: model.FindingDependencyContext{
					Relationship: model.DepDirect,
					IsDev:        model.BoolPtr(false),
					IsOptional:   model.BoolPtr(false),
				},
				Advisory: model.FindingAdvisory{
					ID:          "GHSA-35jh-r3h4-6jhm",
					Aliases:     []string{"CVE-2021-23337"},
					Summary:     "Malicious \x1b[31mANSI\x1b[0m \x1b]0;pwned\x07 title\x00",
					RetrievedAt: "2026-12-11T15:00:00Z",
				},
				Severity: model.SeverityInfo{
					Normalized: model.SeverityCritical,
					RawScore:   &score,
					Vector:     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
					Source:     "CVSS_V3 (GHSA-35jh-r3h4-6jhm)",
				},
				Remediation: []model.RemediationCandidate{
					{Type: "fixed", Version: "4.17.21", RangeType: "SEMVER", AdvisoryID: "GHSA-35jh-r3h4-6jhm"},
				},
				Limitations: []string{"Published remediation candidates are sourced from OSV affected ranges; compatibility and transitive resolution are unverified."},
			},
		},
	}
}

func TestFormatJSON_DeterministicAndValid(t *testing.T) {
	rep := sampleReport()
	b1, err := FormatJSON(rep)
	if err != nil {
		t.Fatalf("FormatJSON failed: %v", err)
	}
	b2, err := FormatJSON(rep)
	if err != nil {
		t.Fatalf("FormatJSON second run failed: %v", err)
	}
	if !bytes.Equal(b1, b2) {
		t.Errorf("JSON output was not byte-identical across runs")
	}

	var parsed map[string]any
	if err := json.Unmarshal(b1, &parsed); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	// Verify empty arrays are serialized as [] rather than null
	if strings.Contains(string(b1), ": null") {
		t.Errorf("JSON output contains null instead of empty arrays:\n%s", string(b1))
	}
}

func TestFormatTable_StripsUntrustedANSIAndRespectsNoColor(t *testing.T) {
	rep := sampleReport()
	out := string(FormatTable(rep, false))

	if strings.Contains(out, "\x1b") || strings.Contains(out, "\x07") || strings.Contains(out, "\x00") {
		t.Errorf("table output with useColor=false still contains ANSI or control chars:\n%q", out)
	}
	if !strings.Contains(out, "Malicious ANSI  title") && !strings.Contains(out, "Malicious ANSI title") {
		t.Errorf("expected sanitized summary text in table output, got:\n%s", out)
	}
	if !strings.Contains(out, "GHSA-35jh-r3h4-6jhm") || !strings.Contains(out, "fixed: 4.17.21") {
		t.Errorf("expected advisory and remediation in table output:\n%s", out)
	}
	if !strings.Contains(out, strings.Repeat("a", 64)) {
		t.Errorf("expected SHA-256 snapshot hash in table output")
	}
}

func TestFormatTable_CleanRunQualifiesNoVulnerabilities(t *testing.T) {
	rep := sampleReport()
	rep.Findings = nil
	rep.Metrics = model.Metrics{}
	rep.PolicyStatus = model.PolicyPass
	out := string(FormatTable(rep, false))
	if !strings.Contains(out, "No known vulnerabilities found") || !strings.Contains(out, "api.osv.dev") || !strings.Contains(out, "2026-12-11T15:00:00Z") {
		t.Errorf("clean table output must qualify 'No known vulnerabilities found' with scope, source, and timestamp:\n%s", out)
	}
}

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "report.json")
	data := []byte(`{"ok":true}` + "\n")

	if err := WriteFileAtomic(outPath, data); err != nil {
		t.Fatalf("WriteFileAtomic failed: %v", err)
	}
	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Errorf("file contents mismatch: got %q, want %q", string(got), string(data))
	}

	// Ensure no leftover .tmp files
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "report.json" {
		t.Errorf("expected only report.json in dir, got %+v", entries)
	}

	// Unwritable/missing parent dir should fail cleanly
	if err := WriteFileAtomic(filepath.Join(dir, "nonexistent", "out.json"), data); err == nil {
		t.Errorf("expected error for missing parent directory")
	}
}

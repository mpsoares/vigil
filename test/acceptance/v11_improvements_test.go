package acceptance

import (
	"encoding/csv"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAcceptance_V11_Filters_Grouping_Policy_And_Formats(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "package.json"), `{
  "name": "app",
  "dependencies": { "prod-pkg": "1.0.0" },
  "devDependencies": { "dev-pkg": "2.0.0" }
}`)
	mustWrite(t, filepath.Join(root, "package-lock.json"), `{
  "name": "app",
  "lockfileVersion": 3,
  "packages": {
    "": { "dependencies": { "prod-pkg": "1.0.0" }, "devDependencies": { "dev-pkg": "2.0.0" } },
    "node_modules/prod-pkg": { "version": "1.0.0" },
    "node_modules/dev-pkg": { "version": "2.0.0", "dev": true }
  }
}`)

	srv, _, _ := startMockOSV(t, mockOSVSpec{
		batchMatches: map[string][]string{
			"npm:prod-pkg@1.0.0": {"GHSA-PROD-MED-FIX", "GHSA-PROD-HIGH-NOFIX"},
			"npm:dev-pkg@2.0.0":  {"GHSA-DEV-CRIT-FIX"},
		},
		vulns: map[string]map[string]any{
			"GHSA-PROD-MED-FIX": {
				"id": "GHSA-PROD-MED-FIX", "summary": "Medium fixable prod",
				"database_specific": map[string]string{"severity": "MEDIUM"},
				"affected": []map[string]any{{
					"package": map[string]string{"ecosystem": "npm", "name": "prod-pkg"},
					"ranges":  []map[string]any{{"type": "SEMVER", "events": []map[string]string{{"fixed": "1.0.1"}}}},
				}},
			},
			"GHSA-PROD-HIGH-NOFIX": {
				"id": "GHSA-PROD-HIGH-NOFIX", "summary": "High unfixable prod",
				"database_specific": map[string]string{"severity": "HIGH"},
			},
			"GHSA-DEV-CRIT-FIX": {
				"id": "GHSA-DEV-CRIT-FIX", "summary": "Critical fixable dev",
				"severity": []map[string]string{{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
				"affected": []map[string]any{{
					"package": map[string]string{"ecosystem": "npm", "name": "dev-pkg"},
					"ranges":  []map[string]any{{"type": "SEMVER", "events": []map[string]string{{"fixed": "2.1.0"}}}},
				}},
			},
		},
	})

	ts := time.Date(2026, 12, 11, 15, 0, 0, 0, time.UTC)

	// 1. --min-severity high --fixable-only: only GHSA-DEV-CRIT-FIX displayed, total=3, filteredOut=2
	code, out, _ := runCLI(t, srv, nil, ts, "scan", root, "--format", "json", "--min-severity", "high", "--fixable-only")
	if code != 1 {
		t.Fatalf("expected exit 1, got %d", code)
	}
	rep := decodeReport(t, out)
	if len(rep.Findings) != 1 || rep.Findings[0].Advisory.ID != "GHSA-DEV-CRIT-FIX" {
		t.Errorf("expected only GHSA-DEV-CRIT-FIX, got %+v", rep.Findings)
	}
	if rep.Metrics.TotalFindings != 3 || rep.Metrics.DisplayedFindings != 1 || rep.Metrics.FilteredOutFindings != 2 {
		t.Errorf("unexpected filter metrics: %+v", rep.Metrics)
	}

	// 2. --ignore-dev-in-policy + --fail-on-fixable-only -> only high/crit prod+fixable can fail (none!) -> exit 0
	codePass, _, _ := runCLI(t, srv, nil, ts, "scan", root, "--format", "json", "--fail-on", "high", "--ignore-dev-in-policy", "--fail-on-fixable-only")
	if codePass != 0 {
		t.Fatalf("expected exit 0 when ignoring dev and unfixable in policy, got %d", codePass)
	}

	// 3. --prod-only --fixable-only --filter-affects-policy -> only medium prod fixable remains -> passes --fail-on high (exit 0)
	codeFiltPol, outFiltPol, _ := runCLI(t, srv, nil, ts, "scan", root, "--format", "json", "--prod-only", "--fixable-only", "--filter-affects-policy", "--fail-on", "high")
	if codeFiltPol != 0 {
		t.Fatalf("expected exit 0 with --filter-affects-policy, got %d", codeFiltPol)
	}
	repFP := decodeReport(t, outFiltPol)
	if len(repFP.Findings) != 1 || repFP.Findings[0].Advisory.ID != "GHSA-PROD-MED-FIX" {
		t.Errorf("expected GHSA-PROD-MED-FIX, got %+v", repFP.Findings)
	}

	// 4. --format sarif produces valid SARIF 2.1.0
	codeS, outS, _ := runCLI(t, srv, nil, ts, "scan", root, "--format", "sarif")
	if codeS != 1 {
		t.Fatalf("expected exit 1 for sarif, got %d", codeS)
	}
	var sarif map[string]any
	if err := json.Unmarshal([]byte(outS), &sarif); err != nil || sarif["version"] != "2.1.0" {
		t.Errorf("invalid SARIF output: err=%v version=%v", err, sarif["version"])
	}

	// 5. --format markdown --group-by package
	codeM, outM, _ := runCLI(t, srv, nil, ts, "scan", root, "--format", "markdown", "--group-by", "package")
	if codeM != 1 || !strings.Contains(outM, "# pkg-assess Vulnerability Report") || !strings.Contains(outM, "`>= 2.1.0`") {
		t.Errorf("unexpected markdown output (exit=%d):\n%s", codeM, outM)
	}

	// 6. --format csv
	codeC, outC, _ := runCLI(t, srv, nil, ts, "scan", root, "--format", "csv")
	if codeC != 1 {
		t.Fatalf("expected exit 1 for csv, got %d", codeC)
	}
	rows, err := csv.NewReader(strings.NewReader(outC)).ReadAll()
	if err != nil || len(rows) != 4 { // header + 3 findings
		t.Errorf("unexpected CSV output: err=%v rows=%d", err, len(rows))
	}
}

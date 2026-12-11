package acceptance

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/mpsoares/vigil/internal/cli"
	"github.com/mpsoares/vigil/internal/enrich"
	"github.com/mpsoares/vigil/internal/model"
)

func TestAcceptance_V13_LocalSource_And_KEV_EPSS_Enrichment(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "package.json"), `{"name":"app","dependencies":{"pkg-kev":"1.0.0","pkg-low-epss":"1.0.0"}}`)
	mustWrite(t, filepath.Join(root, "package-lock.json"), `{
  "name": "app",
  "lockfileVersion": 3,
  "packages": {
    "": { "dependencies": { "pkg-kev": "1.0.0", "pkg-low-epss": "1.0.0" } },
    "node_modules/pkg-kev": { "version": "1.0.0" },
    "node_modules/pkg-low-epss": { "version": "1.0.0" }
  }
}`)

	localFeed := filepath.Join(t.TempDir(), "advisories.json")
	mustWrite(t, localFeed, `[
  {
    "id": "LOCAL-KEV-1",
    "aliases": ["CVE-2026-5001"],
    "summary": "Actively exploited medium flaw",
    "database_specific": {"severity": "MEDIUM"},
    "affected": [{"package": {"ecosystem": "npm", "name": "pkg-kev"}, "versions": ["1.0.0"]}]
  },
  {
    "id": "LOCAL-NORMAL-2",
    "aliases": ["CVE-2026-5002"],
    "summary": "Low EPSS flaw",
    "database_specific": {"severity": "MEDIUM"},
    "affected": [{"package": {"ecosystem": "npm", "name": "pkg-low-epss"}, "versions": ["1.0.0"]}]
  }
]`)

	kevSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vulnerabilities": []map[string]string{
				{"cveID": "CVE-2026-5001", "dateAdded": "2026-03-01", "dueDate": "2026-03-22", "knownRansomwareCampaignUse": "Known"},
			},
		})
	}))
	defer kevSrv.Close()

	epssSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]string{
				{"cve": "CVE-2026-5001", "epss": "0.91000", "percentile": "0.99000", "date": "2026-12-11"},
				{"cve": "CVE-2026-5002", "epss": "0.00500", "percentile": "0.20000", "date": "2026-12-11"},
			},
		})
	}))
	defer epssSrv.Close()

	deps := cli.ScanDependencies{
		EnricherFactory: func(opts cli.Options, verboseLog func(string, ...any)) []enrich.Enricher {
			var out []enrich.Enricher
			for _, e := range opts.Enrichments {
				if e == "kev" {
					k := enrich.NewKEVEnricher(5*time.Second, verboseLog)
					k.FeedURL = kevSrv.URL
					out = append(out, k)
				}
				if e == "epss" {
					ep := enrich.NewEPSSEnricher(5*time.Second, verboseLog)
					ep.BaseURL = epssSrv.URL
					out = append(out, ep)
				}
			}
			return out
		},
	}

	var stdout, stderr bytes.Buffer
	app := &cli.App{
		Stdout:      &stdout,
		Stderr:      &stderr,
		ScanHandler: cli.NewDefaultScanHandler(deps),
	}

	// Offline local source + KEV + EPSS + --fail-on high (mediums wouldn't fail) + --fail-on-kev (MUST fail -> exit 1!) + --kev-only
	code := app.Run(context.Background(), []string{
		"scan", root,
		"--source", "local:" + localFeed,
		"--enrich", "all",
		"--kev-only",
		"--fail-on", "high",
		"--fail-on-kev",
		"--format", "json",
	})
	if code != 1 {
		t.Fatalf("expected exit 1 due to --fail-on-kev, got %d\nstderr:\n%s\nstdout:\n%s", code, stderr.String(), stdout.String())
	}

	rep := decodeReport(t, stdout.String())
	if rep.AssessmentStatus != model.AssessmentComplete || rep.PolicyStatus != model.PolicyFail {
		t.Errorf("unexpected statuses: assessment=%s policy=%s", rep.AssessmentStatus, rep.PolicyStatus)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].Advisory.ID != "LOCAL-KEV-1" {
		t.Fatalf("expected only LOCAL-KEV-1 with --kev-only, got %+v", rep.Findings)
	}
	if rep.Findings[0].ThreatIntel == nil || !rep.Findings[0].ThreatIntel.KnownExploited || rep.Findings[0].ThreatIntel.EPSSScore == nil || *rep.Findings[0].ThreatIntel.EPSSScore < 0.9 {
		t.Errorf("expected KEV + EPSS threatIntel populated, got %+v", rep.Findings[0].ThreatIntel)
	}
	if rep.Metrics.KnownExploitedFindings != 1 {
		t.Errorf("expected KnownExploitedFindings=1, got %d", rep.Metrics.KnownExploitedFindings)
	}
}

package acceptance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mpsoares/vigil/internal/advisory"
	"github.com/mpsoares/vigil/internal/cli"
	"github.com/mpsoares/vigil/internal/model"
	"github.com/mpsoares/vigil/internal/restore"
)

type mockOSVSpec struct {
	batchMatches  map[string][]string            // key: "Ecosystem:Name@Version" -> vuln IDs
	paginated     map[string]map[string][]string // key: "Ecosystem:Name@Version" -> token -> vuln IDs
	vulns         map[string]map[string]any      // vuln ID -> full OSV JSON map
	failHydrate   map[string]int                 // vuln ID -> HTTP status code
	batch429Count int32
}

func startMockOSV(t *testing.T, spec mockOSVSpec) (*httptest.Server, *int32, *int32) {
	t.Helper()
	var batchCalls int32
	var pageCalls int32
	var attempts int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
			curAttempt := atomic.AddInt32(&attempts, 1)
			if spec.batch429Count > 0 && curAttempt <= spec.batch429Count {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			atomic.AddInt32(&batchCalls, 1)

			var req struct {
				Queries []struct {
					Package struct {
						Ecosystem string `json:"ecosystem"`
						Name      string `json:"name"`
					} `json:"package"`
					Version string `json:"version"`
				} `json:"queries"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if len(req.Queries) > 500 {
				t.Errorf("OSV querybatch chunk size exceeded 500: %d", len(req.Queries))
			}

			type stub struct {
				ID       string `json:"id"`
				Modified string `json:"modified,omitempty"`
			}
			type entry struct {
				Vulns         []stub `json:"vulns"`
				NextPageToken string `json:"next_page_token,omitempty"`
			}
			results := make([]entry, len(req.Queries))
			for i, q := range req.Queries {
				key := fmt.Sprintf("%s:%s@%s", q.Package.Ecosystem, q.Package.Name, q.Version)
				for _, id := range spec.batchMatches[key] {
					results[i].Vulns = append(results[i].Vulns, stub{ID: id, Modified: "2026-01-01T00:00:00Z"})
				}
				if pages, ok := spec.paginated[key]; ok {
					if _, hasP2 := pages["page-2"]; hasP2 {
						results[i].NextPageToken = "page-2"
					}
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/query":
			atomic.AddInt32(&pageCalls, 1)
			var req struct {
				Package struct {
					Ecosystem string `json:"ecosystem"`
					Name      string `json:"name"`
				} `json:"package"`
				Version   string `json:"version"`
				PageToken string `json:"page_token"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			key := fmt.Sprintf("%s:%s@%s", req.Package.Ecosystem, req.Package.Name, req.Version)
			ids := spec.paginated[key][req.PageToken]
			vulns := make([]map[string]string, 0, len(ids))
			for _, id := range ids {
				vulns = append(vulns, map[string]string{"id": id})
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"vulns": vulns})

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/vulns/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
			if status, fail := spec.failHydrate[id]; fail {
				w.WriteHeader(status)
				return
			}
			rec, ok := spec.vulns[id]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(rec)

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &batchCalls, &pageCalls
}

type fakeRestoreRunner struct {
	calls []string
	fn    func(csprojPath string) error
}

func (f *fakeRestoreRunner) Restore(_ context.Context, csprojPath string) (restore.Telemetry, error) {
	f.calls = append(f.calls, csprojPath)
	if f.fn != nil {
		if err := f.fn(csprojPath); err != nil {
			return restore.Telemetry{DotnetVersion: "9.0.321", ExitCode: 1}, err
		}
	}
	return restore.Telemetry{DotnetVersion: "9.0.321", ExitCode: 0}, nil
}

func runCLI(t *testing.T, srv *httptest.Server, runner restore.Runner, fixedClock time.Time, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	deps := cli.ScanDependencies{
		ProviderFactory: func(opts cli.Options, verboseLog func(string, ...any)) advisory.AdvisoryProvider {
			p := advisory.NewOSVProvider(time.Duration(opts.TimeoutSeconds)*time.Second, verboseLog)
			p.BaseURL = srv.URL + "/v1"
			p.RetryBaseDelay = time.Millisecond
			if !fixedClock.IsZero() {
				p.Clock = func() time.Time { return fixedClock }
			}
			return p
		},
		RestoreFactory: func(_ cli.Options, _ func(string, ...any)) restore.Runner {
			return runner
		},
	}
	if !fixedClock.IsZero() {
		deps.Clock = func() time.Time { return fixedClock }
	}
	app := &cli.App{
		Stdout:      &stdout,
		Stderr:      &stderr,
		ScanHandler: cli.NewDefaultScanHandler(deps),
	}
	code := app.Run(context.Background(), args)
	return code, stdout.String(), stderr.String()
}

func decodeReport(t *testing.T, raw string) model.AssessmentReport {
	t.Helper()
	var rep model.AssessmentReport
	if err := json.Unmarshal([]byte(raw), &rep); err != nil {
		t.Fatalf("failed to decode JSON report: %v\nraw:\n%s", err, raw)
	}
	return rep
}

func mustWrite(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// 1. Mixed Repo: NuGet (project.assets.json) + npm (package-lock.json v3) in one combined assessment.
func TestAcceptance01_MixedRepo(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "backend", "Api.csproj"), `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>`)
	mustWrite(t, filepath.Join(root, "backend", "obj", "project.assets.json"), `{
  "version": 3,
  "targets": { "net8.0": { "Newtonsoft.Json/12.0.1": { "type": "package" } } },
  "projectFileDependencyGroups": { "net8.0": ["Newtonsoft.Json >= 12.0.1"] }
}`)
	mustWrite(t, filepath.Join(root, "frontend", "package.json"), `{"name":"frontend","dependencies":{"lodash":"4.17.20"}}`)
	mustWrite(t, filepath.Join(root, "frontend", "package-lock.json"), `{
  "name": "frontend",
  "lockfileVersion": 3,
  "packages": {
    "": { "dependencies": { "lodash": "4.17.20" } },
    "node_modules/lodash": { "version": "4.17.20" }
  }
}`)

	srv, _, _ := startMockOSV(t, mockOSVSpec{
		batchMatches: map[string][]string{
			"NuGet:Newtonsoft.Json@12.0.1": {"GHSA-5crp-9r3c-p9vr"},
			"npm:lodash@4.17.20":           {"GHSA-35jh-r3h4-6jhm"},
		},
		vulns: map[string]map[string]any{
			"GHSA-5crp-9r3c-p9vr": {
				"id": "GHSA-5crp-9r3c-p9vr", "summary": "Newtonsoft.Json DoS",
				"severity": []map[string]string{{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}},
			},
			"GHSA-35jh-r3h4-6jhm": {
				"id": "GHSA-35jh-r3h4-6jhm", "summary": "Lodash command injection",
				"severity": []map[string]string{{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
			},
		},
	})

	code, out, _ := runCLI(t, srv, nil, time.Date(2026, 12, 11, 15, 0, 0, 0, time.UTC), "scan", root, "--format", "json")
	if code != 1 {
		t.Fatalf("expected exit 1 (policy fail on critical/high), got %d\nout:\n%s", code, out)
	}
	rep := decodeReport(t, out)
	if rep.AssessmentStatus != model.AssessmentComplete || rep.PolicyStatus != model.PolicyFail {
		t.Errorf("unexpected statuses: assessment=%s policy=%s", rep.AssessmentStatus, rep.PolicyStatus)
	}
	if rep.Coverage.Assessed != 2 || len(rep.Metadata.AssessedFiles) != 2 {
		t.Errorf("expected 2 assessed mixed inventories, got assessed=%d files=%d", rep.Coverage.Assessed, len(rep.Metadata.AssessedFiles))
	}
	if rep.Metrics.UniqueAdvisories != 2 || rep.Metrics.AffectedPackageVersions != 2 {
		t.Errorf("unexpected metrics: %+v", rep.Metrics)
	}
}

// 2. Direct & Transitive: Both direct and transitive vulnerable packages are detected and labeled accurately.
func TestAcceptance02_DirectAndTransitive(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "App.csproj"), `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>`)
	mustWrite(t, filepath.Join(root, "obj", "project.assets.json"), `{
  "version": 3,
  "targets": {
    "net8.0": {
      "DirectPkg/1.0.0": { "type": "package" },
      "TransitivePkg/2.0.0": { "type": "package" }
    }
  },
  "projectFileDependencyGroups": { "net8.0": ["DirectPkg >= 1.0.0"] }
}`)
	srv, _, _ := startMockOSV(t, mockOSVSpec{
		batchMatches: map[string][]string{
			"NuGet:DirectPkg@1.0.0":     {"GHSA-DIRECT-1"},
			"NuGet:TransitivePkg@2.0.0": {"GHSA-TRANS-1"},
		},
		vulns: map[string]map[string]any{
			"GHSA-DIRECT-1": {"id": "GHSA-DIRECT-1", "summary": "Direct vuln", "database_specific": map[string]string{"severity": "HIGH"}},
			"GHSA-TRANS-1":  {"id": "GHSA-TRANS-1", "summary": "Transitive vuln", "database_specific": map[string]string{"severity": "MEDIUM"}},
		},
	})

	code, out, _ := runCLI(t, srv, nil, time.Now(), "scan", root, "--format", "json")
	if code != 1 {
		t.Fatalf("expected exit 1, got %d", code)
	}
	rep := decodeReport(t, out)
	if len(rep.Findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(rep.Findings))
	}
	if rep.Findings[0].Package.Name != "DirectPkg" || rep.Findings[0].DependencyContext.Relationship != model.DepDirect {
		t.Errorf("expected direct finding first, got %+v", rep.Findings[0])
	}
	if rep.Findings[1].Package.Name != "TransitivePkg" || rep.Findings[1].DependencyContext.Relationship != model.DepTransitive {
		t.Errorf("expected transitive finding second, got %+v", rep.Findings[1])
	}
}

// 3. Contexts & Aliases: Multi-TFM .csproj (net8.0;net9.0), npm workspaces, scoped packages (@scope/pkg), and npm aliases.
func TestAcceptance03_ContextsAndAliases(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "Multi.csproj"), `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFrameworks>net8.0;net9.0</TargetFrameworks></PropertyGroup></Project>`)
	mustWrite(t, filepath.Join(root, "obj", "project.assets.json"), `{
  "version": 3,
  "targets": {
    "net8.0": { "Newtonsoft.Json/12.0.1.0": { "type": "package" } },
    "net9.0": { "Newtonsoft.Json/12.0.1": { "type": "package" } }
  },
  "projectFileDependencyGroups": {
    "net8.0": ["Newtonsoft.Json >= 12.0.1"],
    "net9.0": ["Newtonsoft.Json >= 12.0.1"]
  }
}`)
	mustWrite(t, filepath.Join(root, "package.json"), `{"name":"root","workspaces":["packages/*"],"dependencies":{"my-alias":"npm:lodash@4.17.20"}}`)
	mustWrite(t, filepath.Join(root, "packages", "web", "package.json"), `{"name":"@ws/web","dependencies":{"@scope/pkg":"1.2.3"}}`)
	mustWrite(t, filepath.Join(root, "package-lock.json"), `{
  "name": "root",
  "lockfileVersion": 3,
  "packages": {
    "": { "dependencies": { "my-alias": "npm:lodash@4.17.20" } },
    "packages/web": { "name": "@ws/web", "dependencies": { "@scope/pkg": "1.2.3" } },
    "node_modules/@ws/web": { "resolved": "packages/web", "link": true },
    "node_modules/my-alias": { "name": "lodash", "version": "4.17.20" },
    "node_modules/@scope/pkg": { "version": "1.2.3" }
  }
}`)

	srv, _, _ := startMockOSV(t, mockOSVSpec{
		batchMatches: map[string][]string{
			"NuGet:Newtonsoft.Json@12.0.1": {"GHSA-NG-1"},
			"npm:lodash@4.17.20":           {"GHSA-NPM-ALIAS"},
			"npm:@scope/pkg@1.2.3":         {"GHSA-NPM-SCOPE"},
		},
		vulns: map[string]map[string]any{
			"GHSA-NG-1":      {"id": "GHSA-NG-1", "summary": "NuGet vuln", "database_specific": map[string]string{"severity": "HIGH"}},
			"GHSA-NPM-ALIAS": {"id": "GHSA-NPM-ALIAS", "summary": "Aliased vuln", "database_specific": map[string]string{"severity": "HIGH"}},
			"GHSA-NPM-SCOPE": {"id": "GHSA-NPM-SCOPE", "summary": "Scoped vuln", "database_specific": map[string]string{"severity": "MEDIUM"}},
		},
	})

	code, out, _ := runCLI(t, srv, nil, time.Now(), "scan", root, "--format", "json")
	if code != 1 {
		t.Fatalf("expected exit 1, got %d", code)
	}
	rep := decodeReport(t, out)
	if len(rep.Findings) != 3 {
		t.Fatalf("expected 3 findings, got %d", len(rep.Findings))
	}

	byPkg := map[string]model.Finding{}
	for _, f := range rep.Findings {
		byPkg[f.Package.Name] = f
	}
	if len(byPkg["Newtonsoft.Json"].Locations) != 2 {
		t.Errorf("expected 2 TFMs for Newtonsoft.Json, got %+v", byPkg["Newtonsoft.Json"].Locations)
	}
	if byPkg["lodash"].Package.LocalAlias != "my-alias" {
		t.Errorf("expected localAlias 'my-alias' on canonical 'lodash', got %+v", byPkg["lodash"].Package)
	}
	if len(byPkg["@scope/pkg"].Locations) != 1 || byPkg["@scope/pkg"].Locations[0].Context != "packages/web" {
		t.Errorf("expected workspace context packages/web for @scope/pkg, got %+v", byPkg["@scope/pkg"].Locations)
	}
}

// 4. Dev & Optional: devDependencies and optionalDependencies are scanned and flagged accurately.
func TestAcceptance04_DevAndOptional(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "package.json"), `{"name":"app","devDependencies":{"dev-pkg":"1.0.0"},"optionalDependencies":{"opt-pkg":"2.0.0"}}`)
	mustWrite(t, filepath.Join(root, "package-lock.json"), `{
  "name": "app",
  "lockfileVersion": 3,
  "packages": {
    "": { "devDependencies": { "dev-pkg": "1.0.0" }, "optionalDependencies": { "opt-pkg": "2.0.0" } },
    "node_modules/dev-pkg": { "version": "1.0.0", "dev": true },
    "node_modules/opt-pkg": { "version": "2.0.0", "optional": true }
  }
}`)
	srv, _, _ := startMockOSV(t, mockOSVSpec{
		batchMatches: map[string][]string{
			"npm:dev-pkg@1.0.0": {"GHSA-DEV-1"},
			"npm:opt-pkg@2.0.0": {"GHSA-OPT-1"},
		},
		vulns: map[string]map[string]any{
			"GHSA-DEV-1": {"id": "GHSA-DEV-1", "summary": "Dev vuln", "database_specific": map[string]string{"severity": "LOW"}},
			"GHSA-OPT-1": {"id": "GHSA-OPT-1", "summary": "Opt vuln", "database_specific": map[string]string{"severity": "LOW"}},
		},
	})

	code, out, _ := runCLI(t, srv, nil, time.Now(), "scan", root, "--format", "json", "--fail-on", "high")
	if code != 0 {
		t.Fatalf("expected exit 0 under --fail-on high for LOW findings, got %d", code)
	}
	rep := decodeReport(t, out)
	if len(rep.Findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(rep.Findings))
	}
	for _, f := range rep.Findings {
		if f.Package.Name == "dev-pkg" && (f.DependencyContext.IsDev == nil || !*f.DependencyContext.IsDev) {
			t.Errorf("expected isDev=true for dev-pkg, got %+v", f.DependencyContext)
		}
		if f.Package.Name == "opt-pkg" && (f.DependencyContext.IsOptional == nil || !*f.DependencyContext.IsOptional) {
			t.Errorf("expected isOptional=true for opt-pkg, got %+v", f.DependencyContext)
		}
	}
}

// 5. Coverage Gaps: Missing inventories, malformed JSON, packages.config, yarn.lock, and git+ deps appear without aborting valid siblings.
func TestAcceptance05_CoverageGaps(t *testing.T) {
	root := t.TempDir()
	// Valid sibling with git+ dep
	mustWrite(t, filepath.Join(root, "valid-npm", "package.json"), `{"name":"valid","dependencies":{"ok-pkg":"1.0.0","git-dep":"git+https://github.com/a/b.git"}}`)
	mustWrite(t, filepath.Join(root, "valid-npm", "package-lock.json"), `{
  "name": "valid",
  "lockfileVersion": 3,
  "packages": {
    "": { "dependencies": { "ok-pkg": "1.0.0", "git-dep": "git+https://github.com/a/b.git" } },
    "node_modules/ok-pkg": { "version": "1.0.0" },
    "node_modules/git-dep": { "version": "1.0.0", "resolved": "git+https://github.com/a/b.git" }
  }
}`)
	// Missing inventory
	mustWrite(t, filepath.Join(root, "missing-nuget", "Unrestored.csproj"), `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>`)
	// Malformed JSON
	mustWrite(t, filepath.Join(root, "malformed-npm", "package.json"), `{"name":"bad"}`)
	mustWrite(t, filepath.Join(root, "malformed-npm", "package-lock.json"), `{bad json`)
	// Supported v2.0 inputs (packages.config, yarn.lock) + unsupported npm lockfile v1
	mustWrite(t, filepath.Join(root, "legacy", "packages.config"), `<packages/>`)
	mustWrite(t, filepath.Join(root, "yarn-proj", "package.json"), `{"name":"y"}`)
	mustWrite(t, filepath.Join(root, "yarn-proj", "yarn.lock"), `# yarn`)
	mustWrite(t, filepath.Join(root, "v1-npm", "package.json"), `{"name":"v1"}`)
	mustWrite(t, filepath.Join(root, "v1-npm", "package-lock.json"), `{"name":"v1","lockfileVersion":1,"dependencies":{}}`)

	srv, _, _ := startMockOSV(t, mockOSVSpec{
		batchMatches: map[string][]string{"npm:ok-pkg@1.0.0": {"GHSA-OK-1"}},
		vulns: map[string]map[string]any{
			"GHSA-OK-1": {"id": "GHSA-OK-1", "summary": "Valid sibling vuln", "database_specific": map[string]string{"severity": "LOW"}},
		},
	})

	code, out, _ := runCLI(t, srv, nil, time.Now(), "scan", root, "--format", "json")
	if code != 2 {
		t.Fatalf("expected exit 2 due to malformed JSON parse failure (partial), got %d", code)
	}
	rep := decodeReport(t, out)
	if rep.AssessmentStatus != model.AssessmentPartial {
		t.Errorf("expected partial assessmentStatus, got %s", rep.AssessmentStatus)
	}
	if rep.Coverage.Assessed != 3 || rep.Coverage.Unassessed != 1 || rep.Coverage.Failed != 1 || rep.Coverage.Unsupported != 1 {
		t.Errorf("unexpected coverage counts: %+v", rep.Coverage)
	}
	if len(rep.Coverage.UnresolvedItems) != 1 || rep.Coverage.UnresolvedItems[0].Name != "git-dep" {
		t.Errorf("expected unresolved git-dep item, got %+v", rep.Coverage.UnresolvedItems)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].Package.Name != "ok-pkg" {
		t.Errorf("valid sibling must still be assessed and produce finding, got %+v", rep.Findings)
	}
}

// 6. Deduplication: Advisories sharing CVE/GHSA aliases merge; distinct advisories affecting same package remain separate.
func TestAcceptance06_Deduplication(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "package.json"), `{"name":"app","dependencies":{"lodash":"4.17.20"}}`)
	mustWrite(t, filepath.Join(root, "package-lock.json"), `{
  "name": "app",
  "lockfileVersion": 3,
  "packages": {
    "": { "dependencies": { "lodash": "4.17.20" } },
    "node_modules/lodash": { "version": "4.17.20" }
  }
}`)
	srv, _, _ := startMockOSV(t, mockOSVSpec{
		batchMatches: map[string][]string{
			"npm:lodash@4.17.20": {"GHSA-MERGE-1", "OSV-MERGE-2", "GHSA-DISTINCT-3"},
		},
		vulns: map[string]map[string]any{
			"GHSA-MERGE-1":    {"id": "GHSA-MERGE-1", "aliases": []string{"CVE-2021-23337"}, "summary": "Same text", "database_specific": map[string]string{"severity": "HIGH"}},
			"OSV-MERGE-2":     {"id": "OSV-MERGE-2", "aliases": []string{"CVE-2021-23337"}, "summary": "Same text", "database_specific": map[string]string{"severity": "LOW"}},
			"GHSA-DISTINCT-3": {"id": "GHSA-DISTINCT-3", "aliases": []string{"CVE-2020-8203"}, "summary": "Same text", "database_specific": map[string]string{"severity": "MEDIUM"}},
		},
	})

	code, out, _ := runCLI(t, srv, nil, time.Now(), "scan", root, "--format", "json")
	if code != 1 {
		t.Fatalf("expected exit 1, got %d", code)
	}
	rep := decodeReport(t, out)
	if rep.Metrics.UniqueAdvisories != 2 || len(rep.Findings) != 2 {
		t.Fatalf("expected 2 merged findings (1 merged + 1 distinct), got %d (metrics=%+v)", len(rep.Findings), rep.Metrics)
	}
}

// 7. Provider Resilience: >500 chunking, next_page_token pagination, HTTP 429 retry, and partial hydration failure -> partial + exit 2.
func TestAcceptance07_ProviderResilience(t *testing.T) {
	root := t.TempDir()
	pkgs := map[string]any{"": map[string]any{}}
	for i := 0; i < 520; i++ {
		pkgs[fmt.Sprintf("node_modules/p-%03d", i)] = map[string]any{"version": "1.0.0"}
	}
	lockBytes, _ := json.Marshal(map[string]any{"name": "big", "lockfileVersion": 3, "packages": pkgs})
	mustWrite(t, filepath.Join(root, "package.json"), `{"name":"big"}`)
	mustWrite(t, filepath.Join(root, "package-lock.json"), string(lockBytes))

	srv, batchCalls, pageCalls := startMockOSV(t, mockOSVSpec{
		batch429Count: 1,
		batchMatches: map[string][]string{
			"npm:p-000@1.0.0": {"GHSA-PAGE-1"},
			"npm:p-001@1.0.0": {"GHSA-BROKEN-HYDRATE"},
		},
		paginated: map[string]map[string][]string{
			"npm:p-000@1.0.0": {"page-2": {"GHSA-PAGE-2"}},
		},
		vulns: map[string]map[string]any{
			"GHSA-PAGE-1": {"id": "GHSA-PAGE-1", "summary": "Page 1", "database_specific": map[string]string{"severity": "LOW"}},
			"GHSA-PAGE-2": {"id": "GHSA-PAGE-2", "summary": "Page 2", "database_specific": map[string]string{"severity": "LOW"}},
		},
		failHydrate: map[string]int{
			"GHSA-BROKEN-HYDRATE": http.StatusInternalServerError,
		},
	})

	code, out, _ := runCLI(t, srv, nil, time.Now(), "scan", root, "--format", "json")
	if code != 2 {
		t.Fatalf("expected exit 2 on partial hydration failure (never false clean 0), got %d", code)
	}
	if atomic.LoadInt32(batchCalls) != 2 {
		t.Errorf("expected 2 querybatch chunks for 520 packages, got %d", *batchCalls)
	}
	if atomic.LoadInt32(pageCalls) != 1 {
		t.Errorf("expected 1 pagination call via /v1/query, got %d", *pageCalls)
	}
	rep := decodeReport(t, out)
	if rep.AssessmentStatus != model.AssessmentPartial {
		t.Errorf("expected partial status, got %s", rep.AssessmentStatus)
	}
	if len(rep.Findings) != 2 {
		t.Errorf("expected 2 collected findings from page 1 + page 2, got %d", len(rep.Findings))
	}
}

// 8. Withdrawn & Unknown: Withdrawn OSV records excluded; unknown severities respect --fail-on-unknown.
func TestAcceptance08_WithdrawnAndUnknown(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "package.json"), `{"name":"app","dependencies":{"pkg-a":"1.0.0"}}`)
	mustWrite(t, filepath.Join(root, "package-lock.json"), `{
  "name": "app",
  "lockfileVersion": 3,
  "packages": {
    "": { "dependencies": { "pkg-a": "1.0.0" } },
    "node_modules/pkg-a": { "version": "1.0.0" }
  }
}`)
	srv, _, _ := startMockOSV(t, mockOSVSpec{
		batchMatches: map[string][]string{"npm:pkg-a@1.0.0": {"GHSA-WITHDRAWN", "GHSA-UNKNOWN"}},
		vulns: map[string]map[string]any{
			"GHSA-WITHDRAWN": {"id": "GHSA-WITHDRAWN", "summary": "Retracted", "withdrawn": "2026-01-01T00:00:00Z", "database_specific": map[string]string{"severity": "CRITICAL"}},
			"GHSA-UNKNOWN":   {"id": "GHSA-UNKNOWN", "summary": "No score", "severity": []map[string]string{{"type": "CVSS_V3", "score": "UNPARSEABLE"}}},
		},
	})

	// Without --fail-on-unknown -> pass (0)
	code, out, _ := runCLI(t, srv, nil, time.Now(), "scan", root, "--format", "json")
	if code != 0 {
		t.Fatalf("expected exit 0 without --fail-on-unknown, got %d", code)
	}
	rep := decodeReport(t, out)
	if rep.Metadata.WithdrawnFiltered != 1 || len(rep.Findings) != 1 || rep.Findings[0].Severity.Normalized != model.SeverityUnknown {
		t.Errorf("unexpected withdrawn/unknown result: withdrawn=%d findings=%+v", rep.Metadata.WithdrawnFiltered, rep.Findings)
	}

	// With --fail-on-unknown -> policy fail (1)
	code2, out2, _ := runCLI(t, srv, nil, time.Now(), "scan", root, "--format", "json", "--fail-on-unknown")
	if code2 != 1 {
		t.Fatalf("expected exit 1 with --fail-on-unknown, got %d", code2)
	}
	rep2 := decodeReport(t, out2)
	if rep2.PolicyStatus != model.PolicyFail {
		t.Errorf("expected policyStatus=fail, got %s", rep2.PolicyStatus)
	}
}

// 9. Non-Mutation Default: Default scan writes zero files inside scanned repo and spawns zero dotnet processes.
func TestAcceptance09_NonMutationDefault(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "Unrestored.csproj"), `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>`)
	mustWrite(t, filepath.Join(root, "package.json"), `{"name":"app","dependencies":{"pkg":"1.0.0"}}`)
	mustWrite(t, filepath.Join(root, "package-lock.json"), `{"name":"app","lockfileVersion":3,"packages":{"":{},"node_modules/pkg":{"version":"1.0.0"}}}`)

	before := snapshotTree(t, root)
	runner := &fakeRestoreRunner{}
	srv, _, _ := startMockOSV(t, mockOSVSpec{})

	code, _, _ := runCLI(t, srv, runner, time.Now(), "scan", root, "--format", "json")
	if code != 0 {
		t.Fatalf("expected exit 0, got %d", code)
	}
	if len(runner.calls) != 0 {
		t.Errorf("default scan must spawn zero dotnet processes, got %d calls", len(runner.calls))
	}
	after := snapshotTree(t, root)
	if before != after {
		t.Errorf("default scan mutated target directory:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

// 10. Opt-In Restore: --allow-restore invokes dotnet restore only when project.assets.json is missing and reports failures cleanly.
func TestAcceptance10_OptInRestore(t *testing.T) {
	root := t.TempDir()
	// Project A already has project.assets.json -> must NOT invoke restore
	mustWrite(t, filepath.Join(root, "Existing", "Existing.csproj"), `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>`)
	mustWrite(t, filepath.Join(root, "Existing", "obj", "project.assets.json"), `{"version":3,"targets":{"net8.0":{"SafePkg/1.0.0":{"type":"package"}}}}`)

	// Project B lacks project.assets.json -> MUST invoke restore
	missingProj := filepath.Join(root, "Missing", "Missing.csproj")
	mustWrite(t, missingProj, `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>`)

	// Case 10a: restore succeeds and generates project.assets.json
	runnerOK := &fakeRestoreRunner{
		fn: func(csprojPath string) error {
			assets := filepath.Join(filepath.Dir(csprojPath), "obj", "project.assets.json")
			mustWrite(t, assets, `{"version":3,"targets":{"net8.0":{"RestoredPkg/1.0.0":{"type":"package"}}}}`)
			return nil
		},
	}
	srv, _, _ := startMockOSV(t, mockOSVSpec{})
	code, out, _ := runCLI(t, srv, runnerOK, time.Now(), "scan", root, "--allow-restore", "--format", "json")
	if code != 0 {
		t.Fatalf("expected exit 0 after successful opt-in restore, got %d\n%s", code, out)
	}
	if len(runnerOK.calls) != 1 || filepath.Clean(runnerOK.calls[0]) != filepath.Clean(missingProj) {
		t.Errorf("expected restore invoked ONLY for Missing.csproj, got %v", runnerOK.calls)
	}

	// Case 10b: restore fails -> clean subprocess failure reported and exit 2
	rootFail := t.TempDir()
	failProj := filepath.Join(rootFail, "Broken.csproj")
	mustWrite(t, failProj, `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>`)
	runnerFail := &fakeRestoreRunner{
		fn: func(_ string) error { return errors.New("dotnet restore exited with code 1: NU1101") },
	}
	codeFail, outFail, _ := runCLI(t, srv, runnerFail, time.Now(), "scan", rootFail, "--allow-restore", "--format", "json")
	if codeFail != 2 {
		t.Fatalf("expected exit 2 when restore fails, got %d", codeFail)
	}
	repFail := decodeReport(t, outFail)
	if repFail.Coverage.Failed != 1 || len(repFail.OperationalErrors) == 0 {
		t.Errorf("expected failed coverage item and operational error, got coverage=%+v errs=%+v", repFail.Coverage, repFail.OperationalErrors)
	}
}

// 11. Format Parity & Determinism: table and json reflect identical counts/findings, repeated runs produce byte-identical JSON.
func TestAcceptance11_FormatParityAndDeterminism(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "package.json"), `{"name":"app","dependencies":{"lodash":"4.17.20","excluded-pkg":"1.0.0"}}`)
	mustWrite(t, filepath.Join(root, "package-lock.json"), `{
  "name": "app",
  "lockfileVersion": 3,
  "packages": {
    "": { "dependencies": { "lodash": "4.17.20", "excluded-pkg": "1.0.0" } },
    "node_modules/lodash": { "version": "4.17.20" },
    "node_modules/excluded-pkg": { "version": "1.0.0" }
  }
}`)
	srv, _, _ := startMockOSV(t, mockOSVSpec{
		batchMatches: map[string][]string{
			"npm:lodash@4.17.20":     {"GHSA-35jh-r3h4-6jhm"},
			"npm:excluded-pkg@1.0.0": {"GHSA-SHOULD-NOT-APPEAR"},
		},
		vulns: map[string]map[string]any{
			"GHSA-35jh-r3h4-6jhm": {
				"id": "GHSA-35jh-r3h4-6jhm", "summary": "Command injection",
				"severity": []map[string]string{{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
			},
		},
	})

	ts1 := time.Date(2026, 12, 11, 15, 0, 0, 0, time.UTC)
	ts2 := time.Date(2026, 12, 11, 16, 30, 0, 0, time.UTC)

	code1, json1, _ := runCLI(t, srv, nil, ts1, "scan", root, "--format", "json", "--exclude-package", "npm:excluded-pkg")
	code2, json2, _ := runCLI(t, srv, nil, ts2, "scan", root, "--format", "json", "--exclude-package", "npm:excluded-pkg")
	codeT, tableOut, _ := runCLI(t, srv, nil, ts1, "scan", root, "--format", "table", "--no-color", "--exclude-package", "npm:excluded-pkg")

	if code1 != 1 || code2 != 1 || codeT != 1 {
		t.Fatalf("expected exit 1 across formats/runs, got %d, %d, %d", code1, code2, codeT)
	}

	// Verify byte-identical JSON once timestamps are normalized
	norm1 := strings.ReplaceAll(json1, "2026-12-11T15:00:00Z", "TS")
	norm2 := strings.ReplaceAll(json2, "2026-12-11T16:30:00Z", "TS")
	if norm1 != norm2 {
		t.Errorf("JSON output is not deterministic across repeated runs:\nrun1:\n%s\nrun2:\n%s", norm1, norm2)
	}

	rep := decodeReport(t, json1)
	if len(rep.Coverage.ExcludedPackages) != 1 || rep.Coverage.ExcludedPackages[0].Name != "excluded-pkg" {
		t.Errorf("expected excluded-pkg in coverage report, got %+v", rep.Coverage.ExcludedPackages)
	}

	// Verify table parity with JSON (counts, finding ID, package, excluded package, SHA-256 hash)
	for _, want := range []string{
		"Unique Advisories:         1",
		"Affected Package Versions: 1",
		"Affected Occurrences:      1",
		"GHSA-35jh-r3h4-6jhm",
		"lodash",
		"4.17.20",
		"excluded-pkg",
		rep.Metadata.AssessedFiles[0].SHA256,
	} {
		if !strings.Contains(tableOut, want) {
			t.Errorf("table output missing %q for JSON parity:\n%s", want, tableOut)
		}
	}

	// Also verify --output atomic file write
	outFile := filepath.Join(t.TempDir(), "report.json")
	codeOut, stdoutEmpty, _ := runCLI(t, srv, nil, ts1, "scan", root, "--format", "json", "--exclude-package", "npm:excluded-pkg", "--output", outFile)
	if codeOut != 1 || stdoutEmpty != "" {
		t.Fatalf("expected exit 1 and empty stdout with --output, got code=%d stdout=%q", codeOut, stdoutEmpty)
	}
	written, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	repOut := decodeReport(t, string(written))
	if repOut.Metadata.EffectiveOptions.Output != outFile {
		t.Errorf("expected effectiveOptions.output=%q, got %q", outFile, repOut.Metadata.EffectiveOptions.Output)
	}
	repOut.Metadata.EffectiveOptions.Output = ""
	reEncoded, err := json.MarshalIndent(repOut, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(reEncoded)) != strings.TrimSpace(json1) {
		t.Errorf("--output file report differs from stdout JSON beyond effectiveOptions.output")
	}
}

// 12. Exit Code Precedence: Policy failure + partial scan error exits 2 while still outputting collected findings.
func TestAcceptance12_ExitCodePrecedence(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "package.json"), `{"name":"app","dependencies":{"lodash":"4.17.20"}}`)
	mustWrite(t, filepath.Join(root, "package-lock.json"), `{
  "name": "app",
  "lockfileVersion": 3,
  "packages": {
    "": { "dependencies": { "lodash": "4.17.20" } },
    "node_modules/lodash": { "version": "4.17.20" }
  }
}`)
	srv, _, _ := startMockOSV(t, mockOSVSpec{
		batchMatches: map[string][]string{
			"npm:lodash@4.17.20": {"GHSA-CRIT-OK", "GHSA-HYDRATE-FAIL"},
		},
		vulns: map[string]map[string]any{
			"GHSA-CRIT-OK": {
				"id": "GHSA-CRIT-OK", "summary": "Critical vuln",
				"severity": []map[string]string{{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
			},
		},
		failHydrate: map[string]int{
			"GHSA-HYDRATE-FAIL": http.StatusServiceUnavailable,
		},
	})

	code, out, _ := runCLI(t, srv, nil, time.Now(), "scan", root, "--format", "json", "--fail-on", "high")
	if code != 2 {
		t.Fatalf("expected exit 2 (operational error precedence over policy failure), got %d", code)
	}
	rep := decodeReport(t, out)
	if rep.AssessmentStatus != model.AssessmentPartial {
		t.Errorf("expected assessmentStatus=partial, got %s", rep.AssessmentStatus)
	}
	if rep.PolicyStatus != model.PolicyFail {
		t.Errorf("expected policyStatus=fail on collected critical finding, got %s", rep.PolicyStatus)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].Advisory.ID != "GHSA-CRIT-OK" {
		t.Errorf("expected collected critical finding still emitted, got %+v", rep.Findings)
	}
}

func snapshotTree(t *testing.T, root string) string {
	t.Helper()
	var lines []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		info, err := d.Info()
		if err != nil {
			return err
		}
		lines = append(lines, fmt.Sprintf("%s|%t|%d|%d", filepath.ToSlash(rel), d.IsDir(), info.Size(), info.ModTime().UnixNano()))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

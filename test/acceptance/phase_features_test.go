package acceptance

import (
	"bytes"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mpsoares/vigil/internal/cli"
	"github.com/mpsoares/vigil/internal/model"
)

func TestPhase2_LocalDiskCache_ZeroNetworkOnSecondRun_And_ZeroRepoMutation(t *testing.T) {
	repo := t.TempDir()
	cacheDir := t.TempDir()

	if err := os.WriteFile(filepath.Join(repo, "package.json"), []byte(`{
  "name": "cache-demo",
  "dependencies": { "lodash": "4.17.20" }
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "package-lock.json"), []byte(`{
  "name": "cache-demo",
  "lockfileVersion": 3,
  "packages": {
    "": { "dependencies": { "lodash": "4.17.20" } },
    "node_modules/lodash": { "version": "4.17.20" }
  }
}`), 0o600); err != nil {
		t.Fatal(err)
	}

	beforeSnap := snapshotTree(t, repo)

	srv, batchCalls, _ := startMockOSV(t, mockOSVSpec{
		batchMatches: map[string][]string{
			"npm:lodash@4.17.20": {"GHSA-cache-demo"},
		},
		vulns: map[string]map[string]any{
			"GHSA-cache-demo": {
				"id":                "GHSA-cache-demo",
				"aliases":           []string{"CVE-2026-9999"},
				"summary":           "Cached vuln",
				"database_specific": map[string]any{"severity": "HIGH"},
				"affected": []map[string]any{{
					"package": map[string]any{"ecosystem": "npm", "name": "lodash"},
					"ranges":  []map[string]any{{"type": "SEMVER", "events": []map[string]any{{"introduced": "0"}, {"fixed": "4.17.21"}}}},
				}},
			},
		},
	})

	t1 := time.Date(2026, 8, 1, 10, 0, 0, 0, time.UTC)

	// First scan populates cache via HTTP
	code1, _, err1 := runCLI(t, srv, nil, t1, "scan", repo, "--no-tui", "--format", "json", "--cache-dir", cacheDir, "--cache-ttl", "2h")
	if code1 != model.ExitPolicyFailure {
		t.Fatalf("expected exit 1 on first scan, got %d stderr=%s", code1, err1)
	}
	if atomic.LoadInt32(batchCalls) != 1 {
		t.Fatalf("expected 1 OSV batch call on first run, got %d", atomic.LoadInt32(batchCalls))
	}

	// Second scan within TTL hits cache -> 0 new OSV calls
	code2, out2, err2 := runCLI(t, srv, nil, t1.Add(30*time.Minute), "scan", repo, "--no-tui", "--format", "json", "--cache-dir", cacheDir, "--cache-ttl", "2h")
	if code2 != model.ExitPolicyFailure {
		t.Fatalf("expected exit 1 on second scan, got %d stderr=%s", code2, err2)
	}
	if atomic.LoadInt32(batchCalls) != 1 {
		t.Fatalf("expected 0 additional OSV calls on cached run, got total=%d", atomic.LoadInt32(batchCalls))
	}

	r2 := decodeReport(t, out2)
	if len(r2.Findings) != 1 || r2.Findings[0].Advisory.ID != "GHSA-cache-demo" {
		t.Fatalf("unexpected findings from cached run: %+v", r2.Findings)
	}

	// Advance clock beyond TTL -> refetches from OSV
	code3, _, err3 := runCLI(t, srv, nil, t1.Add(3*time.Hour), "scan", repo, "--no-tui", "--format", "json", "--cache-dir", cacheDir, "--cache-ttl", "2h")
	if code3 != model.ExitPolicyFailure {
		t.Fatalf("expected exit 1 on post-TTL scan, got %d stderr=%s", code3, err3)
	}
	if atomic.LoadInt32(batchCalls) != 2 {
		t.Fatalf("expected 2 total OSV calls after TTL expiry, got %d", atomic.LoadInt32(batchCalls))
	}

	// Verify VIGIL_CACHE_DIR env var is honored by ParseArgs
	t.Setenv("VIGIL_CACHE_DIR", cacheDir)
	parsed, err := cli.ParseArgs([]string{"scan", repo, "--no-tui"})
	if err != nil || parsed.CacheDir != cacheDir {
		t.Fatalf("expected VIGIL_CACHE_DIR=%q to populate Options.CacheDir, got %q err=%v", cacheDir, parsed.CacheDir, err)
	}

	// Verify target repo was never mutated
	afterSnap := snapshotTree(t, repo)
	if beforeSnap != afterSnap {
		t.Fatalf("scanned target repo was mutated!\nbefore:\n%s\nafter:\n%s", beforeSnap, afterSnap)
	}
}

func TestPhase3_VigilYAML_AutoDiscovery_CLIPrecedence_And_ExpiringSuppressions(t *testing.T) {
	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "package.json"), []byte(`{
  "name": "cfg-demo",
  "dependencies": { "lodash": "4.17.20" }
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "package-lock.json"), []byte(`{
  "name": "cfg-demo",
  "lockfileVersion": 3,
  "packages": {
    "": { "dependencies": { "lodash": "4.17.20" } },
    "node_modules/lodash": { "version": "4.17.20" }
  }
}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Write vigil.yaml with policy.fail_on=critical and an expiring suppression for CVE-2026-3001
	yamlCfg := `policy:
  fail_on: critical
suppressions:
  - id: CVE-2026-3001
    package: lodash
    reason: "WAF mitigates exploit; upgrade in sprint 14"
    author: "sec@example.com"
    expires: "2026-08-15"
`
	if err := os.WriteFile(filepath.Join(repo, "vigil.yaml"), []byte(yamlCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	srv, _, _ := startMockOSV(t, mockOSVSpec{
		batchMatches: map[string][]string{
			"npm:lodash@4.17.20": {"GHSA-cfg-1"},
		},
		vulns: map[string]map[string]any{
			"GHSA-cfg-1": {
				"id":                "GHSA-cfg-1",
				"aliases":           []string{"CVE-2026-3001"},
				"summary":           "High vuln with expiring suppression",
				"database_specific": map[string]any{"severity": "HIGH"},
				"affected": []map[string]any{{
					"package": map[string]any{"ecosystem": "npm", "name": "lodash"},
					"ranges":  []map[string]any{{"type": "SEMVER", "events": []map[string]any{{"introduced": "0"}, {"fixed": "4.17.21"}}}},
				}},
			},
		},
	})

	// 1. Before expiry (2026-08-01): suppression is active -> policy passes (exit 0), finding listed in suppressedFindings
	beforeExp := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	code1, out1, err1 := runCLI(t, srv, nil, beforeExp, "scan", repo, "--no-tui", "--format", "json")
	if code1 != model.ExitOK {
		t.Fatalf("expected exit 0 with active suppression, got %d stderr=%s", code1, err1)
	}
	r1 := decodeReport(t, out1)
	if len(r1.Findings) != 0 || len(r1.SuppressedFindings) != 1 || len(r1.ExpiredSuppressions) != 0 {
		t.Fatalf("unexpected active-suppression report: active=%d suppressed=%d expired=%d", len(r1.Findings), len(r1.SuppressedFindings), len(r1.ExpiredSuppressions))
	}
	if r1.Metadata.EffectiveOptions.FailOn != "critical" {
		t.Errorf("expected fail_on=critical from vigil.yaml, got %q", r1.Metadata.EffectiveOptions.FailOn)
	}

	// 2. After expiry (2026-08-20) with default vigil.yaml (fail_on: critical):
	// HIGH finding is no longer suppressed AND expired warning is emitted; policy still passes under fail_on: critical.
	afterExp := time.Date(2026, 8, 20, 12, 0, 0, 0, time.UTC)
	code2, out2, _ := runCLI(t, srv, nil, afterExp, "scan", repo, "--no-tui", "--format", "json")
	if code2 != model.ExitOK {
		t.Fatalf("expected exit 0 because vigil.yaml fail_on=critical and vuln is HIGH, got %d", code2)
	}
	r2 := decodeReport(t, out2)
	if len(r2.Findings) != 1 || len(r2.ExpiredSuppressions) != 1 {
		t.Fatalf("expected 1 active finding and 1 expired suppression warning, got active=%d expired=%d", len(r2.Findings), len(r2.ExpiredSuppressions))
	}

	// 3. CLI flag --fail-on high overrides vigil.yaml's policy.fail_on: critical -> exit 1!
	code3, out3, _ := runCLI(t, srv, nil, afterExp, "scan", repo, "--no-tui", "--format", "json", "--fail-on", "high")
	if code3 != model.ExitPolicyFailure {
		t.Fatalf("expected CLI --fail-on high to override vigil.yaml and exit 1, got %d", code3)
	}
	r3 := decodeReport(t, out3)
	if r3.Metadata.EffectiveOptions.FailOn != "high" {
		t.Errorf("expected effective fail_on=high, got %q", r3.Metadata.EffectiveOptions.FailOn)
	}

	// 4. Invalid explicit --config returns exit code 2
	badCfg := filepath.Join(t.TempDir(), "broken.yaml")
	_ = os.WriteFile(badCfg, []byte("suppressions:\n  - id: GHSA-1\n    reason: missing-expiry\n"), 0o600)
	code4, _, _ := runCLI(t, srv, nil, afterExp, "scan", repo, "--no-tui", "--config", badCfg)
	if code4 != model.ExitOperationalError {
		t.Fatalf("expected exit 2 on invalid config, got %d", code4)
	}
}

func TestPhase4_BaselineDiff_NewExistingResolved_FailOnNewOnly_And_InvalidBaseline(t *testing.T) {
	repo := t.TempDir()
	baseFile := filepath.Join(t.TempDir(), "baseline.json")

	// Initial repo has old-pkg@1.0.0 and resolved-pkg@1.0.0
	_ = os.WriteFile(filepath.Join(repo, "package.json"), []byte(`{
  "name": "diff-app",
  "dependencies": { "old-pkg": "1.0.0", "resolved-pkg": "1.0.0" }
}`), 0o600)
	_ = os.WriteFile(filepath.Join(repo, "package-lock.json"), []byte(`{
  "name": "diff-app",
  "lockfileVersion": 3,
  "packages": {
    "": { "dependencies": { "old-pkg": "1.0.0", "resolved-pkg": "1.0.0" } },
    "node_modules/old-pkg": { "version": "1.0.0" },
    "node_modules/resolved-pkg": { "version": "1.0.0" }
  }
}`), 0o600)

	srv, _, _ := startMockOSV(t, mockOSVSpec{
		batchMatches: map[string][]string{
			"npm:old-pkg@1.0.0":      {"GHSA-OLD-1"},
			"npm:resolved-pkg@1.0.0": {"GHSA-RES-1"},
			"npm:new-pkg@1.0.0":      {"GHSA-NEW-1"},
		},
		vulns: map[string]map[string]any{
			"GHSA-OLD-1": {
				"id":                "GHSA-OLD-1",
				"summary":           "Old existing vuln",
				"database_specific": map[string]any{"severity": "HIGH"},
			},
			"GHSA-RES-1": {
				"id":                "GHSA-RES-1",
				"summary":           "Resolved vuln",
				"database_specific": map[string]any{"severity": "HIGH"},
			},
			"GHSA-NEW-1": {
				"id":                "GHSA-NEW-1",
				"summary":           "Newly introduced vuln",
				"database_specific": map[string]any{"severity": "HIGH"},
			},
		},
	})

	now := time.Date(2026, 9, 1, 10, 0, 0, 0, time.UTC)

	// Step 1: Capture baseline report
	code1, _, err1 := runCLI(t, srv, nil, now, "scan", repo, "--no-tui", "--format", "json", "--output", baseFile)
	if code1 != model.ExitPolicyFailure {
		t.Fatalf("expected exit 1 on baseline scan, got %d stderr=%s", code1, err1)
	}

	// Step 2: Remove resolved-pkg (keep only old-pkg) -> --fail-on-new-only should PASS (exit 0)!
	_ = os.WriteFile(filepath.Join(repo, "package.json"), []byte(`{
  "name": "diff-app",
  "dependencies": { "old-pkg": "1.0.0" }
}`), 0o600)
	_ = os.WriteFile(filepath.Join(repo, "package-lock.json"), []byte(`{
  "name": "diff-app",
  "lockfileVersion": 3,
  "packages": {
    "": { "dependencies": { "old-pkg": "1.0.0" } },
    "node_modules/old-pkg": { "version": "1.0.0" }
  }
}`), 0o600)

	code2, out2, err2 := runCLI(t, srv, nil, now, "scan", repo, "--no-tui", "--format", "json", "--baseline", baseFile, "--fail-on-new-only")
	if code2 != model.ExitOK {
		t.Fatalf("expected exit 0 with --fail-on-new-only when only existing vuln remains, got %d stderr=%s", code2, err2)
	}
	r2 := decodeReport(t, out2)
	if r2.BaselineSummary == nil || r2.BaselineSummary.NewCount != 0 || r2.BaselineSummary.ExistingCount != 1 || r2.BaselineSummary.ResolvedCount != 1 {
		t.Fatalf("unexpected baselineSummary on step 2: %+v", r2.BaselineSummary)
	}

	// Step 3: Introduce new-pkg@1.0.0 -> --fail-on-new-only should FAIL (exit 1)!
	_ = os.WriteFile(filepath.Join(repo, "package.json"), []byte(`{
  "name": "diff-app",
  "dependencies": { "old-pkg": "1.0.0", "new-pkg": "1.0.0" }
}`), 0o600)
	_ = os.WriteFile(filepath.Join(repo, "package-lock.json"), []byte(`{
  "name": "diff-app",
  "lockfileVersion": 3,
  "packages": {
    "": { "dependencies": { "old-pkg": "1.0.0", "new-pkg": "1.0.0" } },
    "node_modules/old-pkg": { "version": "1.0.0" },
    "node_modules/new-pkg": { "version": "1.0.0" }
  }
}`), 0o600)

	code3, out3, _ := runCLI(t, srv, nil, now, "scan", repo, "--no-tui", "--format", "json", "--baseline", baseFile, "--fail-on-new-only")
	if code3 != model.ExitPolicyFailure {
		t.Fatalf("expected exit 1 with --fail-on-new-only when new vuln added, got %d", code3)
	}
	r3 := decodeReport(t, out3)
	if r3.BaselineSummary == nil || r3.BaselineSummary.NewCount != 1 || r3.BaselineSummary.ExistingCount != 1 || r3.BaselineSummary.ResolvedCount != 1 {
		t.Fatalf("unexpected baselineSummary on step 3: %+v", r3.BaselineSummary)
	}

	// Step 4: Table output includes [NEW] and [EXISTING] badges
	code4, tblOut, _ := runCLI(t, srv, nil, now, "scan", repo, "--no-tui", "--format", "table", "--baseline", baseFile)
	if code4 != model.ExitPolicyFailure {
		t.Fatalf("expected exit 1 on table diff scan, got %d", code4)
	}
	if !bytes.Contains([]byte(tblOut), []byte("[NEW]")) || !bytes.Contains([]byte(tblOut), []byte("[EXISTING]")) {
		t.Errorf("expected [NEW] and [EXISTING] badges in table output:\n%s", tblOut)
	}

	// Step 5: Corrupt/missing baseline returns exit code 2
	code5, _, _ := runCLI(t, srv, nil, now, "scan", repo, "--no-tui", "--baseline", filepath.Join(t.TempDir(), "missing.json"))
	if code5 != model.ExitOperationalError {
		t.Fatalf("expected exit 2 on missing baseline, got %d", code5)
	}
}

func TestPhase5_CycloneDX_SBOM_Export_MixedRepo(t *testing.T) {
	repo := t.TempDir()
	// Create NuGet project + npm project (both vulnerable and clean packages must appear in SBOM)
	apiDir := filepath.Join(repo, "api")
	_ = os.MkdirAll(filepath.Join(apiDir, "obj"), 0o755)
	_ = os.WriteFile(filepath.Join(apiDir, "Api.csproj"), []byte(`<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>`), 0o600)
	_ = os.WriteFile(filepath.Join(apiDir, "obj", "project.assets.json"), []byte(`{
  "version": 3,
  "targets": {
    "net8.0": {
      "CleanDirect/1.0.0": { "type": "package", "dependencies": { "CleanTrans": "2.0.0" } },
      "CleanTrans/2.0.0": { "type": "package" }
    }
  },
  "projectFileDependencyGroups": { "net8.0": ["CleanDirect >= 1.0.0"] },
  "project": { "frameworks": { "net8.0": { "targetAlias": "net8.0", "dependencies": { "CleanDirect": {} } } } }
}`), 0o600)

	webDir := filepath.Join(repo, "web")
	_ = os.MkdirAll(webDir, 0o755)
	_ = os.WriteFile(filepath.Join(webDir, "package.json"), []byte(`{"name":"web","dependencies":{"@org/ui":"1.2.0"}}`), 0o600)
	_ = os.WriteFile(filepath.Join(webDir, "package-lock.json"), []byte(`{
  "name": "web",
  "lockfileVersion": 3,
  "packages": {
    "": { "dependencies": { "@org/ui": "1.2.0" } },
    "node_modules/@org/ui": { "version": "1.2.0" }
  }
}`), 0o600)

	srv, _, _ := startMockOSV(t, mockOSVSpec{})
	outFile := filepath.Join(t.TempDir(), "sbom.cdx.json")

	code, _, errOut := runCLI(t, srv, nil, time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC),
		"scan", repo, "--no-tui", "--format", "cyclonedx-json", "--output", outFile)
	if code != model.ExitOK {
		t.Fatalf("expected exit 0 for clean SBOM export, got %d stderr=%s", code, errOut)
	}
	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read sbom output: %v", err)
	}
	s := string(raw)
	for _, want := range []string{
		`"bomFormat": "CycloneDX"`,
		`"specVersion": "1.5"`,
		`"pkg:nuget/CleanDirect@1.0.0"`,
		`"pkg:nuget/CleanTrans@2.0.0"`,
		`"pkg:npm/%40org/ui@1.2.0"`,
	} {
		if !bytes.Contains(raw, []byte(want)) {
			t.Errorf("CycloneDX SBOM missing %s:\n%s", want, s)
		}
	}
}

func TestPhase6_OptInLicenses_ZeroNetworkExtraction_PolicyGate_And_Overrides(t *testing.T) {
	repo := t.TempDir()
	nugetCache := t.TempDir()

	// Create local cached .nuspec for WeakLib (MPL-2.0); intentionally omit MissingNuspecPkg to verify UNKNOWN fallback.
	weakDir := filepath.Join(nugetCache, "weaklib", "1.0.0")
	_ = os.MkdirAll(weakDir, 0o755)
	_ = os.WriteFile(filepath.Join(weakDir, "weaklib.nuspec"), []byte(`<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
  <metadata>
    <id>WeakLib</id>
    <version>1.0.0</version>
    <license type="expression">MPL-2.0</license>
  </metadata>
</package>`), 0o600)

	// NuGet project pointing packageFolders to local nugetCache
	apiDir := filepath.Join(repo, "api")
	_ = os.MkdirAll(filepath.Join(apiDir, "obj"), 0o755)
	_ = os.WriteFile(filepath.Join(apiDir, "Api.csproj"), []byte(`<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>`), 0o600)
	cacheSlash := filepath.ToSlash(nugetCache)
	_ = os.WriteFile(filepath.Join(apiDir, "obj", "project.assets.json"), []byte(`{
  "version": 3,
  "targets": {
    "net8.0": {
      "WeakLib/1.0.0": { "type": "package" },
      "MissingNuspecPkg/2.0.0": { "type": "package" }
    }
  },
  "libraries": {
    "WeakLib/1.0.0": { "type": "package", "path": "weaklib/1.0.0" },
    "MissingNuspecPkg/2.0.0": { "type": "package", "path": "missingnuspecpkg/2.0.0" }
  },
  "packageFolders": { "`+cacheSlash+`": {} },
  "projectFileDependencyGroups": { "net8.0": ["WeakLib >= 1.0.0", "MissingNuspecPkg >= 2.0.0"] },
  "project": { "frameworks": { "net8.0": { "targetAlias": "net8.0", "dependencies": { "WeakLib": {}, "MissingNuspecPkg": {} } } } }
}`), 0o600)

	// npm project with MIT, compound (MIT OR GPL-3.0), and strong-copyleft GPL-3.0-only
	webDir := filepath.Join(repo, "web")
	_ = os.MkdirAll(webDir, 0o755)
	_ = os.WriteFile(filepath.Join(webDir, "package.json"), []byte(`{
  "name": "web",
  "dependencies": { "mit-lib": "1.0.0", "dual-lib": "1.0.0", "gpl-lib": "1.0.0" }
}`), 0o600)
	_ = os.WriteFile(filepath.Join(webDir, "package-lock.json"), []byte(`{
  "name": "web",
  "lockfileVersion": 3,
  "packages": {
    "": { "dependencies": { "mit-lib": "1.0.0", "dual-lib": "1.0.0", "gpl-lib": "1.0.0" } },
    "node_modules/mit-lib": { "version": "1.0.0", "license": "MIT" },
    "node_modules/dual-lib": { "version": "1.0.0", "license": "(MIT OR GPL-3.0-only)" },
    "node_modules/gpl-lib": { "version": "1.0.0", "license": "GPL-3.0-only" }
  }
}`), 0o600)

	srv, _, _ := startMockOSV(t, mockOSVSpec{})
	now := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)

	// 1. Default scan (without --licenses): Licenses section is omitted (nil)
	code0, out0, err0 := runCLI(t, srv, nil, now, "scan", repo, "--no-tui", "--format", "json")
	if code0 != model.ExitOK {
		t.Fatalf("expected exit 0 without --licenses, got %d stderr=%s", code0, err0)
	}
	r0 := decodeReport(t, out0)
	if r0.Licenses != nil {
		t.Fatalf("expected report.Licenses == nil when --licenses is not enabled")
	}

	// 2. With --licenses: all 5 packages classified cleanly (2 permissive, 1 weak-copyleft, 1 strong-copyleft, 1 unknown)
	code1, out1, err1 := runCLI(t, srv, nil, now, "scan", repo, "--no-tui", "--format", "json", "--licenses")
	if code1 != model.ExitOK {
		t.Fatalf("expected exit 0 with --licenses (no fail gate), got %d stderr=%s", code1, err1)
	}
	r1 := decodeReport(t, out1)
	if r1.Licenses == nil {
		t.Fatalf("expected populated Licenses inventory")
	}
	bt := r1.Licenses.ByTier
	if r1.Licenses.TotalPackages != 5 || bt.Permissive != 2 || bt.WeakCopyleft != 1 || bt.StrongCopyleft != 1 || bt.Unknown != 1 {
		t.Fatalf("unexpected license tier counts: total=%d byTier=%+v pkgs=%+v", r1.Licenses.TotalPackages, bt, r1.Licenses.Packages)
	}

	// 3. With --fail-on-license strong-copyleft -> fails policy (exit 1) on gpl-lib
	code2, out2, _ := runCLI(t, srv, nil, now, "scan", repo, "--no-tui", "--format", "json", "--fail-on-license", "strong-copyleft")
	if code2 != model.ExitPolicyFailure {
		t.Fatalf("expected exit 1 on strong-copyleft policy violation, got %d", code2)
	}
	r2 := decodeReport(t, out2)
	if r2.Licenses == nil || len(r2.Licenses.PolicyViolations) != 1 || r2.Licenses.PolicyViolations[0].Package != "gpl-lib" {
		t.Fatalf("expected 1 policy violation for gpl-lib, got %+v", r2.Licenses)
	}

	// 4. With vigil.yaml allowing gpl-lib -> passes policy (exit 0)!
	cfgPath := filepath.Join(t.TempDir(), "lic-allow.yaml")
	_ = os.WriteFile(cfgPath, []byte(`licenses:
  enabled: true
  fail_on: [strong-copyleft]
  allow:
    - package: npm:gpl-lib
      reason: "Approved internal CLI tool"
`), 0o600)
	code3, out3, err3 := runCLI(t, srv, nil, now, "scan", repo, "--no-tui", "--format", "json", "--config", cfgPath)
	if code3 != model.ExitOK {
		t.Fatalf("expected exit 0 when gpl-lib is allowlisted in vigil.yaml, got %d stderr=%s", code3, err3)
	}
	r3 := decodeReport(t, out3)
	if r3.Licenses == nil || len(r3.Licenses.PolicyViolations) != 0 {
		t.Fatalf("expected 0 license violations with allowlist, got %+v", r3.Licenses)
	}

	// 5. CycloneDX with --licenses emits license IDs
	code4, cdxOut, _ := runCLI(t, srv, nil, now, "scan", repo, "--no-tui", "--format", "cyclonedx-json", "--licenses")
	if code4 != model.ExitOK {
		t.Fatalf("expected exit 0 for CycloneDX + licenses, got %d", code4)
	}
	if !bytes.Contains([]byte(cdxOut), []byte(`"MPL-2.0"`)) || !bytes.Contains([]byte(cdxOut), []byte(`"GPL-3.0-only"`)) {
		t.Errorf("expected CycloneDX SBOM to include MPL-2.0 and GPL-3.0-only licenses:\n%s", cdxOut)
	}
}

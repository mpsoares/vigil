package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mpsoares/vigil/internal/cache"
	"github.com/mpsoares/vigil/internal/config"
	"github.com/mpsoares/vigil/internal/model"
)

func TestInitCommand_Scaffold_NoOverwrite_And_Force(t *testing.T) {
	repo := t.TempDir()
	_ = os.WriteFile(filepath.Join(repo, "App.csproj"), []byte(`<Project Sdk="Microsoft.NET.Sdk"></Project>`), 0o600)

	var out, errBuf bytes.Buffer
	app := &App{Stdout: &out, Stderr: &errBuf}
	code := app.Run(context.Background(), []string{"init", repo})
	if code != model.ExitOK {
		t.Fatalf("vigil init failed with %d: stderr=%s", code, errBuf.String())
	}

	cfgPath := filepath.Join(repo, ".vigil.yaml")
	cfg, err := config.LoadFile(cfgPath)
	if err != nil {
		t.Fatalf("generated .vigil.yaml failed validation: %v", err)
	}
	if cfg.Ecosystem != "nuget" {
		t.Errorf("expected detected ecosystem=nuget, got %q", cfg.Ecosystem)
	}

	// Second call without --force refuses overwrite (exit 2)
	out.Reset()
	errBuf.Reset()
	code2 := app.Run(context.Background(), []string{"init", repo})
	if code2 != model.ExitOperationalError {
		t.Fatalf("expected exit 2 when .vigil.yaml already exists, got %d", code2)
	}

	// With --force succeeds
	out.Reset()
	errBuf.Reset()
	code3 := app.Run(context.Background(), []string{"init", repo, "--force"})
	if code3 != model.ExitOK {
		t.Fatalf("expected exit 0 with --force, got %d stderr=%s", code3, errBuf.String())
	}
}

func TestCacheCommand_InfoAndClean(t *testing.T) {
	dir := t.TempDir()
	st := cache.New(dir, 1*time.Hour)
	_ = st.Set("osv", "pkg@1.0.0", map[string]string{"id": "GHSA-1"})

	var out, errBuf bytes.Buffer
	app := &App{Stdout: &out, Stderr: &errBuf}

	// vigil cache info --format json
	code := app.Run(context.Background(), []string{"cache", "info", "--cache-dir", dir, "--format", "json"})
	if code != model.ExitOK {
		t.Fatalf("cache info failed: %d stderr=%s", code, errBuf.String())
	}
	var payload struct {
		Info cache.Info `json:"info"`
	}
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatalf("invalid cache info JSON: %v\n%s", err, out.String())
	}
	if payload.Info.TotalEntries != 1 || payload.Info.ValidEntries != 1 {
		t.Fatalf("unexpected cache info: %+v", payload.Info)
	}

	// vigil cache clean
	out.Reset()
	errBuf.Reset()
	code2 := app.Run(context.Background(), []string{"cache", "clean", "--cache-dir", dir})
	if code2 != model.ExitOK || !strings.Contains(out.String(), "removed 1 entries") {
		t.Fatalf("cache clean failed: code=%d out=%q err=%q", code2, out.String(), errBuf.String())
	}
}

func TestFailFast_DoesNotOverwriteExistingOutputFile(t *testing.T) {
	dir := t.TempDir()
	outFile := filepath.Join(dir, "existing-report.json")
	sentinel := `{"keep":"original-report"}`
	if err := os.WriteFile(outFile, []byte(sentinel), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	app := &App{
		Stdout:      &stdout,
		Stderr:      &stderr,
		ScanHandler: NewDefaultScanHandler(ScanDependencies{}),
	}

	// Missing explicit --config must fail fast (exit 2) and NOT overwrite existing-report.json!
	code := app.Run(context.Background(), []string{
		"scan", dir, "--no-tui", "--format", "json",
		"--config", filepath.Join(dir, "nonexistent.yaml"),
		"--output", outFile,
	})
	if code != model.ExitOperationalError {
		t.Fatalf("expected exit 2, got %d", code)
	}
	got, err := os.ReadFile(outFile)
	if err != nil || string(got) != sentinel {
		t.Fatalf("existing --output file was modified on fail-fast error! got=%q err=%v", string(got), err)
	}
	if stdout.Len() != 0 {
		t.Errorf("expected empty stdout on fail-fast pre-scan error, got %q", stdout.String())
	}
}

func TestApplyConfig_Precedence_Filters_EnrichNone_And_NoCache(t *testing.T) {
	t.Setenv("VIGIL_CACHE_DIR", "/env/cache")
	opts, err := ParseArgs([]string{"scan", ".", "--no-tui", "--enrich", "kev", "--enrich", "none", "--no-cache"})
	if err != nil {
		t.Fatalf("ParseArgs failed: %v", err)
	}
	if len(opts.Enrichments) != 0 {
		t.Fatalf("expected --enrich none to clear prior enrichments, got %v", opts.Enrichments)
	}
	if !opts.NoCache || opts.CacheDir != "" {
		t.Fatalf("expected --no-cache to clear VIGIL_CACHE_DIR, got noCache=%v cacheDir=%q", opts.NoCache, opts.CacheDir)
	}

	cfg := &config.File{
		CacheDir: "/yaml/cache",
		Baseline: "base.json",
		Filters: config.FilterConfig{
			MinSeverity:         "high",
			ProdOnly:            model.BoolPtr(true),
			ExcludeTestProjects: model.BoolPtr(true),
			QuickWinsOnly:       model.BoolPtr(true),
		},
		Licenses: config.LicenseConfig{
			Enabled: model.BoolPtr(false),
			FailOn:  []string{"strong-copyleft"},
		},
	}
	if err := opts.ApplyConfig(cfg, ".vigil.yaml"); err != nil {
		t.Fatalf("ApplyConfig failed: %v", err)
	}
	if opts.CacheDir != "" {
		t.Errorf("expected --no-cache to prevent yaml cache_dir, got %q", opts.CacheDir)
	}
	if opts.Baseline != "base.json" || !opts.ProdOnly || !opts.ExcludeTestProjects || !opts.QuickWinsOnly || opts.MinSeverity != model.SeverityHigh {
		t.Errorf("expected yaml filters and baseline applied, got %+v", opts)
	}
	if opts.Licenses {
		t.Errorf("expected explicit licenses.enabled: false to stay false even when fail_on is set")
	}
}

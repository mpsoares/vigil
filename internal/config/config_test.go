package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDiscoverAndLoad_AutoDiscovery_And_Validation(t *testing.T) {
	dir := t.TempDir()
	// No config file -> nil, nil
	cfg, path, err := DiscoverAndLoad(dir, "")
	if err != nil || cfg != nil || path != "" {
		t.Fatalf("expected nil config when absent, got cfg=%+v path=%q err=%v", cfg, path, err)
	}

	// Create .vigil.yaml
	dotPath := filepath.Join(dir, ".vigil.yaml")
	content := `ecosystem: nuget
sources: [osv, ghsa]
enrich: [kev]
exclude_paths: ["vendor/**"]
policy:
  fail_on: critical
  ignore_dev_in_policy: true
suppressions:
  - id: CVE-2025-0001
    package: Newtonsoft.Json
    reason: "Compensating control in place"
    author: "alice@example.com"
    expires: "2026-12-31"
`
	if err := os.WriteFile(dotPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, path, err = DiscoverAndLoad(dir, "")
	if err != nil {
		t.Fatalf("DiscoverAndLoad failed: %v", err)
	}
	if path != dotPath {
		t.Errorf("expected %q, got %q", dotPath, path)
	}
	if cfg.Ecosystem != "nuget" || cfg.Policy.FailOn != "critical" || len(cfg.Suppressions) != 1 {
		t.Errorf("unexpected parsed config: %+v", cfg)
	}

	// Invalid expires date -> error
	badPath := filepath.Join(dir, "bad.yaml")
	badYAML := `suppressions:
  - id: GHSA-1
    reason: "test"
    expires: "12/31/2026"
`
	if err := os.WriteFile(badPath, []byte(badYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := DiscoverAndLoad(dir, badPath); err == nil {
		t.Fatalf("expected validation error for malformed expires date")
	}

	// Missing explicit config -> error
	if _, _, err := DiscoverAndLoad(dir, filepath.Join(dir, "missing.yaml")); err == nil {
		t.Fatalf("expected error for missing explicit config path")
	}
}

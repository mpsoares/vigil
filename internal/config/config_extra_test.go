package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadFile_StrictValidation_BOM_Empty_And_Truncated(t *testing.T) {
	dir := t.TempDir()

	// Unknown field rejected by KnownFields(true)
	typo := filepath.Join(dir, "typo.yaml")
	_ = os.WriteFile(typo, []byte("ecosystm: nuget\n"), 0o600)
	if _, err := LoadFile(typo); err == nil {
		t.Fatalf("expected error on unknown YAML key")
	}

	// Invalid source caught directly in LoadFile (centralized validation)
	badSrc := filepath.Join(dir, "badsrc.yaml")
	_ = os.WriteFile(badSrc, []byte("sources:\n  - osvv\n"), 0o600)
	if _, err := LoadFile(badSrc); err == nil {
		t.Fatalf("expected validation error for invalid source in LoadFile")
	}

	// Invalid exclude_packages caught directly in LoadFile
	badPkg := filepath.Join(dir, "badpkg.yaml")
	_ = os.WriteFile(badPkg, []byte("exclude_packages:\n  - missingcolon\n"), 0o600)
	if _, err := LoadFile(badPkg); err == nil {
		t.Fatalf("expected validation error for invalid exclude_packages")
	}

	// Truncated/malformed YAML must NOT be swallowed as empty file
	trunc := filepath.Join(dir, "trunc.yaml")
	_ = os.WriteFile(trunc, []byte("policy:\n  fail_on: \"unterminated\n"), 0o600)
	if _, err := LoadFile(trunc); err == nil {
		t.Fatalf("expected parse error for truncated YAML")
	}

	// Completely empty file succeeds
	empty := filepath.Join(dir, "empty.yaml")
	_ = os.WriteFile(empty, []byte(""), 0o600)
	if _, err := LoadFile(empty); err != nil {
		t.Fatalf("expected empty YAML file to load cleanly, got %v", err)
	}

	// UTF-8 BOM-prefixed valid YAML succeeds
	bom := filepath.Join(dir, "bom.yaml")
	_ = os.WriteFile(bom, append([]byte{0xEF, 0xBB, 0xBF}, []byte("ecosystem: npm\n")...), 0o600)
	cfg, err := LoadFile(bom)
	if err != nil || cfg.Ecosystem != "npm" {
		t.Fatalf("expected BOM YAML to load cleanly, got cfg=%+v err=%v", cfg, err)
	}
}

func TestDiscoverAndLoad_MonorepoAncestor_And_DualFileWarning(t *testing.T) {
	repo := t.TempDir()
	_ = os.MkdirAll(filepath.Join(repo, ".git"), 0o755)
	nested := filepath.Join(repo, "services", "orders")
	_ = os.MkdirAll(nested, 0o755)

	rootCfg := filepath.Join(repo, ".vigil.yaml")
	_ = os.WriteFile(rootCfg, []byte("ecosystem: nuget\npolicy:\n  fail_on: critical\n"), 0o600)

	// Scanning nested subdirectory inherits root .vigil.yaml up to .git boundary
	cfg, p, warns, err := DiscoverAndLoadWithWarnings(nested, "")
	if err != nil || cfg == nil || p != rootCfg || len(warns) != 0 {
		t.Fatalf("expected ancestor .vigil.yaml discovery, got cfg=%+v path=%q warns=%v err=%v", cfg, p, warns, err)
	}

	// Dual vigil.yaml + .vigil.yaml in same dir emits explicit warning
	dual := filepath.Join(repo, "vigil.yaml")
	_ = os.WriteFile(dual, []byte("ecosystem: npm\n"), 0o600)
	cfg2, p2, warns2, err2 := DiscoverAndLoadWithWarnings(repo, "")
	if err2 != nil || p2 != dual || cfg2.Ecosystem != "npm" || len(warns2) != 1 {
		t.Fatalf("expected dual-file warning picking vigil.yaml, got path=%q warns=%v err=%v", p2, warns2, err2)
	}
}

func TestCommentPreserving_AppendSuppression_And_SaveConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, ".vigil.yaml")
	initial := `# Top repo comment that must stay
ecosystem: all
policy:
  # Keep this inline policy comment
  fail_on: high
`
	if err := os.WriteFile(cfgPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	// Append suppression via yaml.Node
	err := AppendSuppression(cfgPath, SuppressionRule{
		ID:      "CVE-2026-4242",
		Package: "npm:lodash",
		Reason:  "Mitigated by input filter",
		Author:  "sec@example.com",
		Expires: "2027-01-15",
	})
	if err != nil {
		t.Fatalf("AppendSuppression failed: %v", err)
	}

	// Update config field via SaveConfigPreservingComments
	err = SaveConfigPreservingComments(cfgPath, File{
		Ecosystem: "npm",
		Policy:    PolicyConfig{FailOn: "critical"},
	})
	if err != nil {
		t.Fatalf("SaveConfigPreservingComments failed: %v", err)
	}

	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, "# Top repo comment that must stay") || !strings.Contains(text, "# Keep this inline policy comment") {
		t.Errorf("expected existing user YAML comments to be preserved:\n%s", text)
	}

	loaded, err := LoadFile(cfgPath)
	if err != nil {
		t.Fatalf("reloading edited config failed: %v\ncontent:\n%s", err, text)
	}
	if loaded.Ecosystem != "npm" || loaded.Policy.FailOn != "critical" || len(loaded.Suppressions) != 1 || loaded.Suppressions[0].ID != "CVE-2026-4242" {
		t.Fatalf("unexpected reloaded config: %+v", loaded)
	}
}

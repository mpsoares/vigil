package inventory

import (
	"os"
	"path/filepath"
	"testing"
)

// npm leaves dev and optional unset when production requires a package, even if
// a manifest also lists it under devDependencies or optionalDependencies.
func TestNPM_ManifestDoesNotOverrideLockfileProductionPath(t *testing.T) {
	for _, tc := range []struct {
		name     string
		manifest string
		packages string
		context  string
	}{
		{
			name:     "direct-dev-also-required-by-production",
			manifest: `{"dependencies":{"parent":"1.0.0"},"devDependencies":{"shared":"1.0.0"}}`,
			packages: `"":{"dependencies":{"parent":"1.0.0"},"devDependencies":{"shared":"1.0.0"}},`,
			context:  ".",
		},
		{
			name:     "direct-optional-also-required-by-production",
			manifest: `{"dependencies":{"parent":"1.0.0"},"optionalDependencies":{"shared":"1.0.0"}}`,
			packages: `"":{"dependencies":{"parent":"1.0.0"},"optionalDependencies":{"shared":"1.0.0"}},`,
			context:  ".",
		},
		{
			name:     "workspace-dev-also-required-by-production",
			manifest: `{"dependencies":{"parent":"1.0.0"}}`,
			packages: `"":{"dependencies":{"parent":"1.0.0"}},
				"packages/a":{"name":"a","version":"1.0.0","devDependencies":{"shared":"1.0.0"}},
				"node_modules/a":{"link":true,"resolved":"packages/a"},`,
			context: "packages/a",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			pkg, lock := filepath.Join(dir, "package.json"), filepath.Join(dir, "package-lock.json")
			if err := os.WriteFile(pkg, []byte(tc.manifest), 0o600); err != nil {
				t.Fatal(err)
			}
			data := `{"lockfileVersion":3,"packages":{` + tc.packages + `
				"node_modules/parent":{"version":"1.0.0","dependencies":{"shared":"1.0.0"}},
				"node_modules/shared":{"version":"1.0.0"}}}`
			if err := os.WriteFile(lock, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			result, err := ParseNPMLockfile(lock, pkg, "package.json", "package-lock.json", "package-lock.json")
			if err != nil {
				t.Fatal(err)
			}
			found := 0
			for _, occ := range result.Occurrences {
				if occ.Name != "shared" {
					continue
				}
				found++
				if occ.Context != tc.context || occ.IsDev == nil || *occ.IsDev || occ.IsOptional == nil || *occ.IsOptional {
					t.Errorf("context=%q dev=%v optional=%v; want context=%q dev=false optional=false",
						occ.Context, occ.IsDev != nil && *occ.IsDev, occ.IsOptional != nil && *occ.IsOptional, tc.context)
				}
			}
			if found != 1 {
				t.Fatalf("expected one occurrence of shared, got %d", found)
			}
		})
	}
}

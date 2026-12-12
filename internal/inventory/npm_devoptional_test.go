package inventory

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestNPM_DevAndOptionalClassification(t *testing.T) {
	for _, version := range []int{2, 3} {
		for _, tc := range []struct {
			name          string
			flags         string
			manifest      string
			dev, optional bool
		}{
			{"production", ``, `{}`, false, false},
			{"development", `,"dev":true`, `{}`, true, false},
			{"optional", `,"optional":true`, `{}`, false, true},
			{"development-optional", `,"dev":true,"optional":true`, `{}`, true, true},
			{"shared-development-production-optional", `,"devOptional":true`, `{}`, false, true},
			{"direct-development", `,"dev":true`, `{"devDependencies":{"shared":"1.0.0"}}`, true, false},
			{"direct-development-with-production-optional-path", `,"devOptional":true`, `{"devDependencies":{"shared":"1.0.0"}}`, false, true},
			{"direct-optional", `,"optional":true`, `{"optionalDependencies":{"shared":"1.0.0"}}`, false, true},
		} {
			t.Run(fmt.Sprintf("v%d/%s", version, tc.name), func(t *testing.T) {
				dir := t.TempDir()
				pkg, lock := filepath.Join(dir, "package.json"), filepath.Join(dir, "package-lock.json")
				if err := os.WriteFile(pkg, []byte(tc.manifest), 0o600); err != nil {
					t.Fatal(err)
				}
				data := fmt.Sprintf(`{"lockfileVersion":%d,"packages":{"node_modules/shared":{"version":"1.0.0"%s}}}`, version, tc.flags)
				if err := os.WriteFile(lock, []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
				result, err := ParseNPMLockfile(lock, pkg, "package.json", "package-lock.json", "package-lock.json")
				if err != nil {
					t.Fatal(err)
				}
				if len(result.Occurrences) != 1 {
					t.Fatalf("occurrences=%+v", result.Occurrences)
				}
				occ := result.Occurrences[0]
				if occ.IsDev == nil || *occ.IsDev != tc.dev || occ.IsOptional == nil || *occ.IsOptional != tc.optional {
					t.Fatalf("classification=%+v; want dev=%v optional=%v", occ, tc.dev, tc.optional)
				}
			})
		}
	}
}

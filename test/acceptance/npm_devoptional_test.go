package acceptance

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/mpsoares/vigil/internal/cli"
	"github.com/mpsoares/vigil/internal/model"
)

func TestAcceptance_NPMDevOptionalProductionFiltersAndPolicy(t *testing.T) {
	for _, version := range []int{2, 3} {
		for _, direct := range []bool{false, true} {
			t.Run(fmt.Sprintf("lock-v%d/direct=%v", version, direct), func(t *testing.T) {
				root := t.TempDir()
				manifest := `{"name":"app","dependencies":{"parent":"1.0.0"}}`
				if direct {
					// A direct dev dependency is also used by a production optional path.
					manifest = `{"name":"app","dependencies":{"parent":"1.0.0"},"devDependencies":{"shared":"1.0.0"}}`
				}
				mustWrite(t, filepath.Join(root, "package.json"), manifest)
				mustWrite(t, filepath.Join(root, "package-lock.json"), fmt.Sprintf(`{
					"lockfileVersion":%d,
					"packages":{
						"node_modules/parent":{"version":"1.0.0","optionalDependencies":{"shared":"1.0.0"}},
						"node_modules/shared":{"version":"1.0.0","devOptional":true},
						"node_modules/dev-only":{"version":"1.0.0","dev":true},
						"node_modules/optional-only":{"version":"1.0.0","optional":true}
					}
				}`, version))
				feed := filepath.Join(t.TempDir(), "advisories.json")
				mustWrite(t, feed, `[{"id":"LOCAL-SHARED","database_specific":{"severity":"HIGH"},"affected":[{"package":{"ecosystem":"npm","name":"shared"},"versions":["1.0.0"]}]}]`)
				for _, tc := range []struct {
					name     string
					flags    []string
					findings int
					code     int
				}{
					{"production", []string{"--prod-only", "--filter-affects-policy"}, 1, 1},
					{"ignore-dev-policy", []string{"--ignore-dev-in-policy"}, 1, 1},
					{"exclude-optional", []string{"--prod-only", "--exclude-optional", "--filter-affects-policy"}, 0, 0},
				} {
					t.Run(tc.name, func(t *testing.T) {
						var stdout, stderr bytes.Buffer
						app := &cli.App{Stdout: &stdout, Stderr: &stderr, ScanHandler: cli.NewDefaultScanHandler(cli.ScanDependencies{})}
						args := []string{"scan", root, "--no-tui", "--no-cache", "--source", "local:" + feed, "--format", "json"}
						code := app.Run(context.Background(), append(args, tc.flags...))
						if code != tc.code {
							t.Fatalf("exit=%d, want %d; stderr=%s", code, tc.code, stderr.String())
						}
						report := decodeReport(t, stdout.String())
						if report.AssessmentStatus != model.AssessmentComplete || len(report.Findings) != tc.findings {
							t.Fatalf("unexpected report: status=%s findings=%+v", report.AssessmentStatus, report.Findings)
						}
						if tc.findings > 0 {
							f := report.Findings[0]
							if f.DependencyContext.IsDev == nil || *f.DependencyContext.IsDev || f.DependencyContext.IsOptional == nil || !*f.DependencyContext.IsOptional {
								t.Errorf("shared production optional dependency misclassified: %+v", f.DependencyContext)
							}
						}
					})
				}
			})
		}
	}
}

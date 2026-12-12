package acceptance

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/mpsoares/vigil/internal/cli"
)

func TestAcceptance_NPMProductionRequiredSurvivesDevAndOptionalFilters(t *testing.T) {
	// shared-* are listed as dev/optional by the root but required by production,
	// so npm leaves them unflagged. only-* are the controls npm does flag.
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "package.json"), `{"name":"app",
		"dependencies":{"parent":"1.0.0"},
		"devDependencies":{"shared-dev":"1.0.0","only-dev":"1.0.0"},
		"optionalDependencies":{"shared-opt":"1.0.0","only-opt":"1.0.0"}}`)
	mustWrite(t, filepath.Join(root, "package-lock.json"), `{"name":"app","lockfileVersion":3,"packages":{
		"":{"name":"app",
			"dependencies":{"parent":"1.0.0"},
			"devDependencies":{"shared-dev":"1.0.0","only-dev":"1.0.0"},
			"optionalDependencies":{"shared-opt":"1.0.0","only-opt":"1.0.0"}},
		"node_modules/parent":{"version":"1.0.0","dependencies":{"shared-dev":"1.0.0","shared-opt":"1.0.0"}},
		"node_modules/shared-dev":{"version":"1.0.0"},
		"node_modules/shared-opt":{"version":"1.0.0"},
		"node_modules/only-dev":{"version":"1.0.0","dev":true},
		"node_modules/only-opt":{"version":"1.0.0","optional":true}
	}}`)

	all := []string{"only-dev", "only-opt", "shared-dev", "shared-opt"}
	for _, tc := range []struct {
		name       string
		vulnerable []string
		flags      []string
		want       []string
		code       int
	}{
		{"prod-only", all, []string{"--prod-only", "--filter-affects-policy"}, []string{"only-opt", "shared-dev", "shared-opt"}, 1},
		{"exclude-optional", all, []string{"--exclude-optional", "--filter-affects-policy"}, []string{"only-dev", "shared-dev", "shared-opt"}, 1},
		{"prod-only-and-exclude-optional", all, []string{"--prod-only", "--exclude-optional", "--filter-affects-policy"}, []string{"shared-dev", "shared-opt"}, 1},
		{"ignore-dev-policy-fails-for-production", []string{"shared-dev"}, []string{"--ignore-dev-in-policy"}, []string{"shared-dev"}, 1},
		{"ignore-dev-policy-passes-for-dev-only", []string{"only-dev"}, []string{"--ignore-dev-in-policy"}, []string{"only-dev"}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			advisories := make([]string, 0, len(tc.vulnerable))
			for _, name := range tc.vulnerable {
				advisories = append(advisories, fmt.Sprintf(`{"id":"LOCAL-%s","database_specific":{"severity":"HIGH"},"affected":[{"package":{"ecosystem":"npm","name":"%s"},"versions":["1.0.0"]}]}`, name, name))
			}
			feed := filepath.Join(t.TempDir(), "advisories.json")
			mustWrite(t, feed, "["+strings.Join(advisories, ",")+"]")

			var stdout, stderr bytes.Buffer
			app := &cli.App{Stdout: &stdout, Stderr: &stderr, ScanHandler: cli.NewDefaultScanHandler(cli.ScanDependencies{})}
			args := []string{"scan", root, "--no-tui", "--no-cache", "--source", "local:" + feed, "--format", "json"}
			code := app.Run(context.Background(), append(args, tc.flags...))
			if code != tc.code {
				t.Errorf("exit=%d, want %d; stderr=%s", code, tc.code, stderr.String())
			}
			got := []string{}
			for _, f := range decodeReport(t, stdout.String()).Findings {
				got = append(got, f.Package.Name)
			}
			sort.Strings(got)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("findings=%v, want %v", got, tc.want)
			}
		})
	}
}

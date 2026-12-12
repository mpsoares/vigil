package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/mpsoares/vigil/internal/advisory"
	"github.com/mpsoares/vigil/internal/fix"
)

type applyFixTestRunner struct {
	run   func([]string) error
	calls int
}

func (r *applyFixTestRunner) Run(_ context.Context, _ string, _ string, args ...string) (string, string, error) {
	r.calls++
	return "", "", r.run(args)
}

func TestApplyFixCommandFreshScanCannotBeHidden(t *testing.T) {
	for _, kind := range []string{"fixed", "stale-lock", "unfixable-survivor", "missing-inventory", "query-error"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			project := filepath.Join(root, "App.csproj")
			lock := filepath.Join(root, "packages.lock.json")
			feed := filepath.Join(t.TempDir(), "advisories.json")
			write := func(path, text string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			write(project, `<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Example" Version="1.0.0"/></ItemGroup></Project>`)
			inventory := func(version string) string {
				return fmt.Sprintf(`{"version":1,"dependencies":{"net10.0":{"Example":{"type":"Direct","resolved":%q}}}}`, version)
			}
			write(lock, inventory("1.0.0"))
			write(feed, `[{"id":"LOCAL-VERIFY","database_specific":{"severity":"HIGH"},"affected":[{"package":{"ecosystem":"NuGet","name":"Example"},"versions":["1.0.0"],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.0.0"},{"fixed":"1.0.1"}]}]}]}]`)
			before, _ := os.ReadFile(project)
			beforeLock, _ := os.ReadFile(lock)
			scans := 0
			runner := &applyFixTestRunner{run: func(args []string) error {
				if args[0] == "restore" && kind != "stale-lock" {
					write(lock, inventory("1.0.1"))
				}
				if args[0] == "build" {
					switch kind {
					case "unfixable-survivor":
						write(feed, `[{"id":"LOCAL-VERIFY","database_specific":{"severity":"HIGH"},"affected":[{"package":{"ecosystem":"NuGet","name":"Example"},"versions":["1.0.1"]}]}]`)
					case "missing-inventory":
						if err := os.Remove(lock); err != nil {
							return err
						}
					case "query-error":
						if err := os.Remove(feed); err != nil {
							return err
						}
					}
				}
				return nil
			}}
			deps := ScanDependencies{FixRunner: runner, ProviderFactory: func(opts Options, _ func(string, ...any)) advisory.AdvisoryProvider {
				scans++
				if scans > 1 && (!opts.NoCache || opts.AllowRestore || opts.Baseline != "") {
					t.Error("post-fix scan reused cache/restore/baseline settings")
				}
				return advisory.NewLocalOSVProvider(feed, nil)
			}}
			var stdout, stderr bytes.Buffer
			code := RunApplyFixCommand(context.Background(), []string{root, "--verify", "--rollback-on-failure", "--source", "local:" + feed, "--cache-dir", t.TempDir(), "--format", "json"}, deps, &stdout, &stderr)
			var result fix.Result
			if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
				t.Fatalf("invalid JSON: %s (%v); stderr=%s", stdout.String(), err, stderr.String())
			}
			want := 0
			if kind != "fixed" {
				want = 2
			}
			if code != want || len(result.VerifySteps) != 3 {
				t.Fatalf("code=%d want=%d result=%+v stderr=%s", code, want, result, stderr.String())
			}
			if kind == "fixed" || kind == "stale-lock" || kind == "unfixable-survivor" || kind == "query-error" {
				if scans != 2 {
					t.Fatalf("expected two provider lookups, got %d", scans)
				}
			}
			if kind != "fixed" {
				after, _ := os.ReadFile(project)
				afterLock, _ := os.ReadFile(lock)
				if !result.RolledBack || !bytes.Equal(before, after) || !bytes.Equal(beforeLock, afterLock) {
					t.Fatal("post-fix failure did not restore original files")
				}
			}
		})
	}
}

func TestApplyFixVerifyRejectsPartialInitialAssessment(t *testing.T) {
	root := t.TempDir()
	feed := filepath.Join(t.TempDir(), "advisory.json")
	write := func(path, value string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	project := filepath.Join(root, "App.csproj")
	original := `<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Example" Version="1.0.0"/></ItemGroup></Project>`
	write(project, original)
	write(filepath.Join(root, "packages.lock.json"), `{"version":1,"dependencies":{"net10.0":{"Example":{"type":"Direct","resolved":"1.0.0"}}}}`)
	write(filepath.Join(root, "package.json"), `{"name":"bad"}`)
	write(filepath.Join(root, "package-lock.json"), `{broken`)
	write(feed, `[{"id":"LOCAL-VERIFY","affected":[{"package":{"ecosystem":"NuGet","name":"Example"},"versions":["1.0.0"],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.0.0"},{"fixed":"1.0.1"}]}]}]}]`)
	runner := &applyFixTestRunner{run: func([]string) error { t.Fatal("verification started after partial assessment"); return nil }}
	var stdout, stderr bytes.Buffer
	code := RunApplyFixCommand(context.Background(), []string{root, "--verify", "--source", "local:" + feed}, ScanDependencies{FixRunner: runner}, &stdout, &stderr)
	after, _ := os.ReadFile(project)
	if code != 2 || runner.calls != 0 || string(after) != original {
		t.Fatalf("partial assessment permitted edits: exit=%d stderr=%s", code, stderr.String())
	}
}

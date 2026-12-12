package fix

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/mpsoares/vigil/internal/model"
)

type restoreWritingRunner struct {
	t    *testing.T
	root string
	fail string
}

func (r restoreWritingRunner) Run(_ context.Context, _ string, _ string, args ...string) (string, string, error) {
	if args[0] == "restore" {
		for _, p := range []string{"obj/project.assets.json", "obj/project.nuget.cache", "obj/App.csproj.nuget.dgspec.json", "obj/App.csproj.nuget.g.props", "obj/App.csproj.nuget.g.targets", "packages.lock.json"} {
			file := filepath.Join(r.root, filepath.FromSlash(p))
			if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
				r.t.Fatal(err)
			}
			if err := os.WriteFile(file, []byte("new restore output"), 0o600); err != nil {
				r.t.Fatal(err)
			}
		}
	}
	if args[0] == r.fail {
		return "", "failure", errors.New("verification failed")
	}
	return "", "", nil
}

func TestApplyRollbackRestoresRestoreOutputs(t *testing.T) {
	for _, fail := range []string{"restore", "build"} {
		t.Run(fail, func(t *testing.T) {
			root := t.TempDir()
			proj := filepath.Join(root, "App.csproj")
			original := `<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Example" Version="1.0.0"/></ItemGroup></Project>`
			if err := os.WriteFile(proj, []byte(original), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(root, "obj"), 0o755); err != nil {
				t.Fatal(err)
			}
			assets := filepath.Join(root, "obj", "project.assets.json")
			if err := os.WriteFile(assets, []byte(`{"version":3,"targets":{}}`), 0o600); err != nil {
				t.Fatal(err)
			}
			lock := filepath.Join(root, "packages.lock.json")
			if err := os.WriteFile(lock, []byte("original lock"), 0o600); err != nil {
				t.Fatal(err)
			}
			report := model.AssessmentReport{Metadata: model.ReportMetadata{TargetPath: root}, Findings: []model.Finding{{Package: model.FindingPackage{Ecosystem: model.EcosystemNuGet, Name: "Example", ResolvedVersion: "1.0.0"}, DependencyContext: model.FindingDependencyContext{Relationship: model.DepDirect}, RecommendedFix: "1.0.1", IsFixable: true, Locations: []model.FindingLocation{{ProjectPath: "App.csproj"}}}}}
			res, err := Apply(context.Background(), report, Options{RootDir: root, Verify: true, RollbackOnFailure: true, Runner: restoreWritingRunner{t: t, root: root, fail: fail}, Rescan: func(context.Context) (VerificationScan, error) { return cleanVerificationScan("App.csproj"), nil }})
			if err == nil || !res.RolledBack {
				t.Fatalf("expected rollback: %+v, %v", res, err)
			}
			for file, want := range map[string]string{proj: original, assets: `{"version":3,"targets":{}}`, lock: "original lock"} {
				got, readErr := os.ReadFile(file)
				if readErr != nil || string(got) != want {
					t.Errorf("%s not restored: %q, %v", file, got, readErr)
				}
			}
			for _, p := range []string{"obj/project.nuget.cache", "obj/App.csproj.nuget.dgspec.json", "obj/App.csproj.nuget.g.props", "obj/App.csproj.nuget.g.targets"} {
				if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(p))); !os.IsNotExist(err) {
					t.Errorf("new output %s not removed: %v", p, err)
				}
			}
		})
	}
}

func TestRestoreSnapshotCustomPathsAndReferences(t *testing.T) {
	root := t.TempDir()
	app := filepath.Join(root, "App", "App.csproj")
	lib := filepath.Join(root, "Library", "Library.csproj")
	write := func(path, contents string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(app, `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><BaseIntermediateOutputPath>custom/</BaseIntermediateOutputPath><NuGetLockFilePath>locks/custom.lock.json</NuGetLockFilePath></PropertyGroup><ItemGroup><ProjectReference Include="../Library/Library.csproj"/></ItemGroup></Project>`)
	write(lib, `<Project Sdk="Microsoft.NET.Sdk"/>`)
	assets := filepath.Join(root, "App", "custom", "project.assets.json")
	lock := filepath.Join(root, "App", "locks", "custom.lock.json")
	libAssets := filepath.Join(root, "Library", "obj", "project.assets.json")
	write(assets, `{"targets":{}}`)
	write(lock, "original lock")
	write(libAssets, `{"targets":{}}`)
	s, err := captureRestoreSnapshot(root, map[string]bool{app: true}, []string{app})
	if err != nil {
		t.Fatal(err)
	}
	write(assets, "new assets")
	write(lock, "new lock")
	write(libAssets, "new library assets")
	newLibOutput := filepath.Join(root, "Library", "obj", "Library.csproj.nuget.g.props")
	write(newLibOutput, "generated")
	if err := s.restore(); err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string]string{assets: `{"targets":{}}`, lock: "original lock", libAssets: `{"targets":{}}`} {
		got, err := os.ReadFile(file)
		if err != nil || string(got) != want {
			t.Errorf("%s: %q, %v", file, got, err)
		}
	}
	if _, err := os.Stat(newLibOutput); !os.IsNotExist(err) {
		t.Errorf("new referenced-project output was not removed: %v", err)
	}
}

func TestRestoreSnapshotReportsRollbackFailure(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "App.csproj")
	if err := os.WriteFile(file, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := captureRestoreSnapshot(root, nil, []string{file})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(file, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(file, "unexpected"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.restore(); err == nil {
		t.Fatal("rollback failure was ignored")
	}
}

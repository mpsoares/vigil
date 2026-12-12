package fix

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mpsoares/vigil/internal/model"
)

type fakeRunner struct {
	calls  []string
	failOn string
}

func (f *fakeRunner) Run(_ context.Context, _ string, binary string, args ...string) (string, string, error) {
	cmd := binary + " " + strings.Join(args, " ")
	f.calls = append(f.calls, cmd)
	if f.failOn != "" && strings.Contains(cmd, f.failOn) {
		return "", "build error CS1001", errors.New("exit status 1")
	}
	return "ok", "", nil
}

func TestApply_NuGetCPMUpdateAndTransitivePinWithVerify(t *testing.T) {
	root := t.TempDir()
	propsPath := filepath.Join(root, "Directory.Packages.props")
	csprojPath := filepath.Join(root, "App", "App.csproj")
	_ = os.MkdirAll(filepath.Dir(csprojPath), 0o755)

	origProps := `<Project>
  <!-- Keep my comment -->
  <PropertyGroup>
    <ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>
  </PropertyGroup>
  <ItemGroup>
    <PackageVersion Include="Newtonsoft.Json" Version="12.0.3" />
  </ItemGroup>
</Project>
`
	_ = os.WriteFile(propsPath, []byte(origProps), 0o644)
	_ = os.WriteFile(csprojPath, []byte(`<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Newtonsoft.Json" /></ItemGroup></Project>`), 0o644)

	report := model.AssessmentReport{
		Metadata: model.ReportMetadata{TargetPath: root},
		Findings: []model.Finding{
			{
				Package:           model.FindingPackage{Ecosystem: model.EcosystemNuGet, Name: "Newtonsoft.Json", ResolvedVersion: "12.0.3"},
				DependencyContext: model.FindingDependencyContext{Relationship: model.DepDirect},
				RecommendedFix:    "13.0.1",
				IsFixable:         true,
				Severity:          model.SeverityInfo{Normalized: model.SeverityHigh},
				Locations:         []model.FindingLocation{{ProjectPath: "App/App.csproj", Context: "net8.0"}},
			},
			{
				Package:           model.FindingPackage{Ecosystem: model.EcosystemNuGet, Name: "System.Text.Json", ResolvedVersion: "6.0.0"},
				DependencyContext: model.FindingDependencyContext{Relationship: model.DepTransitive},
				RecommendedFix:    "8.0.5",
				IsFixable:         true,
				Severity:          model.SeverityInfo{Normalized: model.SeverityHigh},
				Locations:         []model.FindingLocation{{ProjectPath: "App/App.csproj", Context: "net8.0"}},
			},
		},
	}

	runner := &fakeRunner{}
	res, err := Apply(context.Background(), report, Options{
		RootDir:       root,
		PinTransitive: true,
		Verify:        true,
		CreateBranch:  "fix/security-updates",
		Runner:        runner,
		Rescan:        func(context.Context) (VerificationScan, error) { return cleanVerificationScan("App/App.csproj"), nil },
	})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if res.BranchCreated != "fix/security-updates" {
		t.Fatalf("expected branch created, got %+v", res)
	}
	if len(res.Changes) != 2 {
		t.Fatalf("expected 2 changes, got %+v", res.Changes)
	}
	if len(res.VerifySteps) != 3 || !res.VerifySteps[0].Success || !res.VerifySteps[1].Success || !res.VerifySteps[2].Success {
		t.Fatalf("expected restore + build verify steps to succeed, got %+v", res.VerifySteps)
	}

	gotBytes, _ := os.ReadFile(propsPath)
	got := string(gotBytes)
	if !strings.Contains(got, "<!-- Keep my comment -->") {
		t.Fatalf("user XML comment was stripped:\n%s", got)
	}
	if !strings.Contains(got, `<PackageVersion Include="Newtonsoft.Json" Version="13.0.1" />`) {
		t.Fatalf("expected Newtonsoft.Json updated to 13.0.1:\n%s", got)
	}
	if !strings.Contains(got, `<PackageVersion Include="System.Text.Json" Version="8.0.5" /> <!-- vigil transitive pin -->`) {
		t.Fatalf("expected System.Text.Json transitive pin:\n%s", got)
	}
}

func TestApply_RollbackOnVerifyFailureAndNPM(t *testing.T) {
	root := t.TempDir()
	csprojPath := filepath.Join(root, "App.csproj")
	origCSProj := `<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Serilog" Version="2.10.0" />
  </ItemGroup>
</Project>
`
	_ = os.WriteFile(csprojPath, []byte(origCSProj), 0o644)

	pkgPath := filepath.Join(root, "package.json")
	_ = os.WriteFile(pkgPath, []byte(`{"name":"web","dependencies":{"lodash":"^4.17.20"}}`), 0o644)

	report := model.AssessmentReport{
		Metadata: model.ReportMetadata{TargetPath: root},
		Findings: []model.Finding{
			{
				Package:           model.FindingPackage{Ecosystem: model.EcosystemNuGet, Name: "Serilog", ResolvedVersion: "2.10.0"},
				DependencyContext: model.FindingDependencyContext{Relationship: model.DepDirect},
				RecommendedFix:    "2.12.0",
				IsFixable:         true,
				Severity:          model.SeverityInfo{Normalized: model.SeverityHigh},
				Locations:         []model.FindingLocation{{ProjectPath: "App.csproj", Context: "net8.0"}},
			},
			{
				Package:           model.FindingPackage{Ecosystem: model.EcosystemNPM, Name: "lodash", ResolvedVersion: "4.17.20"},
				DependencyContext: model.FindingDependencyContext{Relationship: model.DepDirect},
				RecommendedFix:    "4.17.21",
				IsFixable:         true,
				Severity:          model.SeverityInfo{Normalized: model.SeverityHigh},
				Locations:         []model.FindingLocation{{ProjectPath: "package.json", Context: "."}},
			},
		},
	}

	// Test rollback when dotnet build fails
	runner := &fakeRunner{failOn: "dotnet build"}
	// Verify the NuGet edit separately; mixed npm verification must now fail
	// before any file is written (covered by TestApplyVerifyMixedEditsAreAtomic).
	nugetReport := report
	nugetReport.Findings = report.Findings[:1]
	res, err := Apply(context.Background(), nugetReport, Options{
		RootDir:           root,
		Verify:            true,
		RollbackOnFailure: true,
		Runner:            runner,
		Rescan:            func(context.Context) (VerificationScan, error) { return cleanVerificationScan("App.csproj"), nil },
	})
	if err == nil || !res.RolledBack {
		t.Fatalf("expected rollback on build failure, got err=%v res=%+v", err, res)
	}
	afterCSProj, _ := os.ReadFile(csprojPath)
	if string(afterCSProj) != origCSProj {
		t.Fatalf("expected csproj rolled back to original")
	}

	// Test dry-run on npm + nuget without touching files
	dryRes, err := Apply(context.Background(), report, Options{RootDir: root, DryRun: true})
	if err != nil || len(dryRes.Changes) != 2 {
		t.Fatalf("expected 2 dry-run changes, got err=%v res=%+v", err, dryRes)
	}
}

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

func verificationFixture(t *testing.T, npm bool) (string, model.AssessmentReport) {
	t.Helper()
	root := t.TempDir()
	project := "App.csproj"
	eco := model.EcosystemNuGet
	name := "Example"
	content := `<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Example" Version="1.0.0"/></ItemGroup></Project>`
	if npm {
		project = "package.json"
		eco = model.EcosystemNPM
		name = "example"
		content = `{"dependencies":{"example":"1.0.0"}}`
	}
	if err := os.WriteFile(filepath.Join(root, project), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return root, model.AssessmentReport{Metadata: model.ReportMetadata{TargetPath: root}, AssessmentStatus: model.AssessmentComplete, Findings: []model.Finding{{Package: model.FindingPackage{Ecosystem: eco, Name: name, ResolvedVersion: "1.0.0"}, Advisory: model.FindingAdvisory{ID: "GHSA-original", Aliases: []string{"CVE-2026-1234"}}, DependencyContext: model.FindingDependencyContext{Relationship: model.DepDirect}, RecommendedFix: "1.0.1", IsFixable: true, Locations: []model.FindingLocation{{ProjectPath: project}}}}}
}

func TestApplyVerifyRejectsNPMBeforeWriting(t *testing.T) {
	root, report := verificationFixture(t, true)
	file := filepath.Join(root, "package.json")
	before, _ := os.ReadFile(file)
	runner := &fakeRunner{}
	res, err := Apply(context.Background(), report, Options{RootDir: root, Verify: true, Runner: runner})
	if err == nil || !strings.Contains(err.Error(), "npm") {
		t.Fatalf("expected unsupported verification error, got %+v %v", res, err)
	}
	after, _ := os.ReadFile(file)
	if string(before) != string(after) || len(runner.calls) != 0 {
		t.Fatal("unsupported verify modified files or ran commands")
	}
}

func TestApplyVerifyRequiresRescan(t *testing.T) {
	root, report := verificationFixture(t, false)
	before, _ := os.ReadFile(filepath.Join(root, "App.csproj"))
	runner := &fakeRunner{}
	_, err := Apply(context.Background(), report, Options{RootDir: root, Verify: true, Runner: runner})
	if err == nil {
		t.Fatal("verify succeeded without a post-fix scanner")
	}
	after, _ := os.ReadFile(filepath.Join(root, "App.csproj"))
	if string(before) != string(after) || len(runner.calls) != 0 {
		t.Fatal("missing verifier should fail before writes")
	}
}

func TestApplyVerifyMixedEditsAreAtomic(t *testing.T) {
	root, report := verificationFixture(t, false)
	npm := filepath.Join(root, "package.json")
	original := `{"dependencies":{"example":"1.0.0"}}`
	if err := os.WriteFile(npm, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	f := report.Findings[0]
	f.Package = model.FindingPackage{Ecosystem: model.EcosystemNPM, Name: "example", ResolvedVersion: "1.0.0"}
	f.Locations = []model.FindingLocation{{ProjectPath: "package.json"}}
	report.Findings = append(report.Findings, f)
	before, _ := os.ReadFile(filepath.Join(root, "App.csproj"))
	runner := &fakeRunner{}
	res, err := Apply(context.Background(), report, Options{RootDir: root, Verify: true, CreateBranch: "must-not-create", Runner: runner, Rescan: func(context.Context) (VerificationScan, error) {
		t.Fatal("unexpected rescan")
		return VerificationScan{}, nil
	}})
	after, _ := os.ReadFile(filepath.Join(root, "App.csproj"))
	afterNPM, _ := os.ReadFile(npm)
	if err == nil || string(before) != string(after) || string(afterNPM) != original || len(runner.calls) != 0 {
		t.Fatalf("mixed preflight was not atomic: %+v %v", res, err)
	}
}

func TestApplyVerifyRejectsDryRun(t *testing.T) {
	root, report := verificationFixture(t, false)
	if _, err := Apply(context.Background(), report, Options{RootDir: root, Verify: true, DryRun: true}); err == nil {
		t.Fatal("dry-run must not report successful verification")
	}
}

func cleanVerificationScan(project string) VerificationScan {
	return VerificationScan{Report: model.AssessmentReport{AssessmentStatus: model.AssessmentComplete, Coverage: model.CoverageSummary{Items: []model.CoverageItem{{ProjectPath: project, Status: model.CoverageAssessed}}}}}
}

func TestApplyVerifyRescanAndRollback(t *testing.T) {
	for _, kind := range []string{"clean", "unrelated", "other-project", "old-version", "same-advisory-new-version", "suppressed", "excluded-package", "excluded-advisory", "unresolved", "partial", "unassessed", "provider-error", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			root, report := verificationFixture(t, false)
			file := filepath.Join(root, "App.csproj")
			before, _ := os.ReadFile(file)
			runner := &fakeRunner{}
			calls := 0
			res, err := Apply(context.Background(), report, Options{RootDir: root, Verify: true, RollbackOnFailure: true, Runner: runner, Rescan: func(context.Context) (VerificationScan, error) {
				calls++
				if len(runner.calls) != 2 {
					t.Error("rescan ran before restore/build")
				}
				scan := cleanVerificationScan("App.csproj")
				switch kind {
				case "old-version":
					scan.Occurrences = []model.PackageOccurrence{{Ecosystem: model.EcosystemNuGet, Name: "Example", ResolvedVersion: "1.0.0", ProjectPath: "App.csproj"}}
				case "same-advisory-new-version":
					f := report.Findings[0]
					f.Package.ResolvedVersion = "1.0.1"
					f.Advisory = model.FindingAdvisory{ID: "CVE-2026-1234"}
					f.IsFixable = false
					scan.Report.Findings = []model.Finding{f}
				case "unrelated":
					f := report.Findings[0]
					f.Advisory = model.FindingAdvisory{ID: "OTHER"}
					f.Package.ResolvedVersion = "1.0.1"
					scan.Report.Findings = []model.Finding{f}
				case "other-project":
					f := report.Findings[0]
					f.Locations = []model.FindingLocation{{ProjectPath: "Other.csproj"}}
					scan.Report.Findings = []model.Finding{f}
				case "suppressed":
					f := report.Findings[0]
					f.Package.ResolvedVersion = "1.0.1"
					scan.Report.SuppressedFindings = []model.SuppressedFinding{{Finding: f}}
				case "excluded-package":
					scan.Report.Coverage.ExcludedPackages = []model.ExcludedPackageItem{{Ecosystem: model.EcosystemNuGet, Name: "Example", ProjectPath: "App.csproj"}}
				case "excluded-advisory":
					scan.Report.Coverage.ExcludedAdvisories = []string{"CVE-2026-1234"}
				case "unresolved":
					scan.Report.Coverage.UnresolvedItems = []model.UnresolvedItem{{Ecosystem: "NuGet", Name: "Example", ProjectPath: "App.csproj"}}
				case "partial":
					scan.Report.AssessmentStatus = model.AssessmentPartial
				case "unassessed":
					scan.Report.Coverage.Items[0].Status = model.CoverageUnassessed
				case "provider-error":
					return scan, errors.New("offline")
				case "cancelled":
					return scan, context.Canceled
				}
				return scan, nil
			}})
			wantPass := kind == "clean" || kind == "unrelated" || kind == "other-project"
			if (err == nil) != wantPass || calls != 1 {
				t.Fatalf("pass=%v calls=%d result=%+v err=%v", wantPass, calls, res, err)
			}
			if len(res.VerifySteps) != 3 || res.VerifySteps[2].Success != wantPass {
				t.Fatalf("missing rescan outcome: %+v", res.VerifySteps)
			}
			after, _ := os.ReadFile(file)
			if !wantPass && (!res.RolledBack || string(before) != string(after)) {
				t.Fatal("failed post-fix scan did not restore the manifest")
			}
		})
	}
}

func TestApplyVerifyFailureWithoutRollbackKeepsEdits(t *testing.T) {
	root, report := verificationFixture(t, false)
	res, err := Apply(context.Background(), report, Options{RootDir: root, Verify: true, Runner: &fakeRunner{}, Rescan: func(context.Context) (VerificationScan, error) {
		return VerificationScan{}, errors.New("scan unavailable")
	}})
	after, _ := os.ReadFile(filepath.Join(root, "App.csproj"))
	if err == nil || res.RolledBack || !strings.Contains(string(after), `Version="1.0.1"`) || !res.Changes[0].Applied {
		t.Fatalf("unexpected non-rollback outcome: %+v %v %s", res, err, after)
	}
}

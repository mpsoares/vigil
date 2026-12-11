package render

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mpsoares/vigil/internal/engine"
	"github.com/mpsoares/vigil/internal/model"
	"github.com/mpsoares/vigil/internal/semver"
)

func TestClassifyUpgrade_And_IsTestProject(t *testing.T) {
	if got := semver.ClassifyUpgrade("9.0.1", "9.0.21"); got != "patch" {
		t.Errorf("expected patch, got %q", got)
	}
	if got := semver.ClassifyUpgrade("1.5.2", "1.8.1"); got != "minor" {
		t.Errorf("expected minor, got %q", got)
	}
	if got := semver.ClassifyUpgrade("13.5.0", "14.15.0"); got != "major" {
		t.Errorf("expected major, got %q", got)
	}
	if !engine.IsTestProject("Services/Foo/Foo.Tests/Foo.Tests.csproj") {
		t.Errorf("expected Foo.Tests.csproj detected as test project")
	}
	if !engine.IsTestProject("Services/Notif/Notif.Angular.TestClient/package.json") {
		t.Errorf("expected Angular.TestClient detected as test project")
	}
	if engine.IsTestProject("Services/Billing/Billing.Api/Billing.Api.csproj") {
		t.Errorf("Billing.Api.csproj must not be classified as test project")
	}
}

func TestActionMarkdown_HTML_And_SplitReports(t *testing.T) {
	s10 := 10.0
	s88 := 8.8
	s99 := 9.9
	epss := 0.73

	rep := sampleReport()
	rep.Coverage.Discovered = 10
	rep.Coverage.Assessed = 8
	rep.Coverage.Unassessed = 2
	rep.Coverage.CoveragePercent = 80.0
	rep.Findings = []model.Finding{
		// Quick win (direct minor)
		{
			Package:           model.FindingPackage{Ecosystem: model.EcosystemNuGet, Name: "CoreWCF.Primitives", ResolvedVersion: "1.5.2"},
			Locations:         []model.FindingLocation{{ProjectPath: "Services/Billing/Billing.Api/Billing.Api.csproj", Context: "net8.0", InventoryPath: "Services/Billing/Billing.Api/obj/project.assets.json", DependencyContext: model.DepDirect}},
			DependencyContext: model.FindingDependencyContext{Relationship: model.DepDirect},
			Advisory:          model.FindingAdvisory{ID: "GHSA-CORE-1", Aliases: []string{"CVE-2026-1001"}, Summary: "Auth bypass <script>alert(1)</script>"},
			Severity:          model.SeverityInfo{Normalized: model.SeverityCritical, RawScore: &s10},
			ThreatIntel:       &model.ThreatIntel{KnownExploited: true, EPSSScore: &epss},
			RecommendedFix:    "1.8.1",
			UpgradeType:       "minor",
			IsFixable:         true,
		},
		// Major upgrade (direct major)
		{
			Package: model.FindingPackage{Ecosystem: model.EcosystemNuGet, Name: "Magick.NET-Q16-AnyCPU", ResolvedVersion: "13.5.0"},
			Locations: []model.FindingLocation{
				{ProjectPath: "Services/Media/Media.Api/Media.Api.csproj", Context: "net8.0", InventoryPath: "Services/Media/Media.Api/obj/project.assets.json", DependencyContext: model.DepDirect},
				{ProjectPath: "Services/Media/Media.Tests/Media.Tests.csproj", Context: "net8.0", InventoryPath: "Services/Media/Media.Tests/obj/project.assets.json", DependencyContext: model.DepDirect, IsTestProject: true},
			},
			DependencyContext: model.FindingDependencyContext{Relationship: model.DepDirect},
			Advisory:          model.FindingAdvisory{ID: "GHSA-MAGICK-1", Summary: "Heap buffer overflow"},
			Severity:          model.SeverityInfo{Normalized: model.SeverityHigh, RawScore: &s88},
			RecommendedFix:    "14.15.0",
			UpgradeType:       "major",
			IsFixable:         true,
		},
		// Transitive
		{
			Package:           model.FindingPackage{Ecosystem: model.EcosystemNuGet, Name: "Microsoft.AspNetCore.Server.Kestrel.Core", ResolvedVersion: "2.2.0"},
			Locations:         []model.FindingLocation{{ProjectPath: "Services/Billing/Billing.Api/Billing.Api.csproj", Context: "net8.0", InventoryPath: "Services/Billing/Billing.Api/obj/project.assets.json", DependencyContext: model.DepTransitive}},
			DependencyContext: model.FindingDependencyContext{Relationship: model.DepTransitive},
			Advisory:          model.FindingAdvisory{ID: "GHSA-KESTREL-1", Summary: "HTTP/2 reset DoS"},
			Severity:          model.SeverityInfo{Normalized: model.SeverityCritical, RawScore: &s99},
			RecommendedFix:    "2.3.6",
			UpgradeType:       "minor",
			IsFixable:         true,
		},
	}
	rep.Metrics = engine.ComputeMetrics(rep.Findings, len(rep.Findings))

	// 1. Action Markdown
	md := string(FormatActionMarkdown(rep))
	for _, want := range []string{
		"## 1. Quick Wins",
		"## 2. Planned Upgrades",
		"## 3. Transitive Dependencies",
		"CoreWCF.Primitives",
		"Services/Billing/Billing.Api/Billing.Api.csproj",
		"dotnet add",
		"## Definition of Done",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("action-md missing %q:\n%s", want, md)
		}
	}

	// 2. HTML (inline CSS + strict XSS escaping)
	htmlOut := string(FormatHTML(rep))
	if strings.Contains(htmlOut, "<script>") {
		t.Errorf("HTML output did not escape untrusted <script> tag!")
	}
	if !strings.Contains(htmlOut, "&lt;script&gt;alert(1)&lt;/script&gt;") || !strings.Contains(htmlOut, "CISA KEV") || !strings.Contains(htmlOut, "Quick Wins") {
		t.Errorf("HTML output missing expected escaped text or badges")
	}

	// 3. Split by service -> Billing + Media + index.md
	svcDir := filepath.Join(t.TempDir(), "by-service")
	sumSvc, err := WriteSplitReports(rep, "service", "action-md", svcDir, DefaultRenderOptions(false))
	if err != nil {
		t.Fatalf("WriteSplitReports(service) failed: %v", err)
	}
	if len(sumSvc.Entries) != 2 {
		t.Fatalf("expected 2 service work items (Billing, Media), got %d: %+v", len(sumSvc.Entries), sumSvc.Entries)
	}
	if _, err := os.Stat(sumSvc.IndexPath); err != nil {
		t.Errorf("index.md missing: %v", err)
	}

	// 4. Split by package -> 3 packages + index.html
	pkgDir := filepath.Join(t.TempDir(), "by-package")
	sumPkg, err := WriteSplitReports(rep, "package", "html", pkgDir, DefaultRenderOptions(false))
	if err != nil {
		t.Fatalf("WriteSplitReports(package) failed: %v", err)
	}
	if len(sumPkg.Entries) != 3 || !strings.HasSuffix(sumPkg.IndexPath, "index.html") {
		t.Fatalf("expected 3 HTML package work items + index.html, got %+v", sumPkg)
	}
}

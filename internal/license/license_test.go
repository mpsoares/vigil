package license

import (
	"testing"
	"time"

	"github.com/mpsoares/vigil/internal/config"
	"github.com/mpsoares/vigil/internal/model"
)

func TestClassify_SingleCompoundAndOverrides(t *testing.T) {
	cases := []struct {
		expr      string
		overrides map[string]string
		want      string
	}{
		{"MIT", nil, TierPermissive},
		{"Apache-2.0", nil, TierPermissive},
		{"Apache-2.0 WITH LLVM-exception", nil, TierPermissive},
		{"MPL-2.0", nil, TierWeakCopyleft},
		{"LGPL-3.0-only", nil, TierWeakCopyleft},
		{"GPL-3.0-or-later", nil, TierStrongCopyleft},
		{"AGPL-3.0", nil, TierStrongCopyleft},
		{"(MIT OR GPL-3.0)", nil, TierPermissive},
		{"(LGPL-2.1 OR GPL-3.0)", nil, TierWeakCopyleft},
		{"(MIT AND GPL-3.0)", nil, TierStrongCopyleft},
		{"(MIT AND MPL-2.0)", nil, TierWeakCopyleft},
		{"(MIT AND Proprietary-1.0)", nil, TierUnknown},
		{"(MIT OR Proprietary-1.0)", nil, TierPermissive},
		{"", nil, TierUnknown},
		{"SEE LICENSE IN LICENSE.txt", nil, TierUnknown},
		{"Custom-Internal-1.0", map[string]string{"Custom-Internal-1.0": "permissive"}, TierPermissive},
	}
	for _, tc := range cases {
		if got := Classify(tc.expr, tc.overrides); got != tc.want {
			t.Errorf("Classify(%q) = %q, want %q", tc.expr, got, tc.want)
		}
	}
}

func TestBuildInventory_PolicyAndAllowlist(t *testing.T) {
	occs := []model.PackageOccurrence{
		{Ecosystem: model.EcosystemNPM, Name: "mit-pkg", ResolvedVersion: "1.0.0", License: "MIT", DependencyContext: model.DepDirect, IsDev: model.BoolPtr(false), ProjectPath: "package.json"},
		{Ecosystem: model.EcosystemNPM, Name: "gpl-prod", ResolvedVersion: "2.0.0", License: "GPL-3.0", DependencyContext: model.DepTransitive, IsDev: model.BoolPtr(false), ProjectPath: "package.json"},
		{Ecosystem: model.EcosystemNPM, Name: "gpl-dev", ResolvedVersion: "3.0.0", License: "GPL-3.0", DependencyContext: model.DepDirect, IsDev: model.BoolPtr(true), ProjectPath: "package.json"},
		{Ecosystem: model.EcosystemNuGet, Name: "AllowedGPL", ResolvedVersion: "1.0.0", License: "GPL-3.0", DependencyContext: model.DepDirect, ProjectPath: "App.csproj"},
	}

	allow := []config.LicenseAllowRule{{Package: "AllowedGPL", Reason: "Internal build tool"}}
	_, sum := BuildInventory(occs, []string{"strong-copyleft"}, true, nil, allow)

	if sum.TotalPackages != 4 || sum.ByTier.Permissive != 1 || sum.ByTier.StrongCopyleft != 3 {
		t.Fatalf("unexpected tier summary: %+v", sum)
	}
	// gpl-dev ignored (ignoreDev=true), AllowedGPL allowed by allowlist -> only gpl-prod violates!
	if len(sum.PolicyViolations) != 1 || sum.PolicyViolations[0].Package != "gpl-prod" {
		t.Fatalf("expected only gpl-prod in PolicyViolations, got %+v", sum.PolicyViolations)
	}
}

func TestBuildInventoryWithPolicy_AllowDenySPDXAndExpiringExceptions(t *testing.T) {
	now := time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC)
	occs := []model.PackageOccurrence{
		{Ecosystem: model.EcosystemNPM, Name: "ok-dual", ResolvedVersion: "1.0.0", License: "(MIT OR GPL-3.0)", DependencyContext: model.DepDirect, IsDev: model.BoolPtr(false), ProjectPath: "package.json"},
		{Ecosystem: model.EcosystemNPM, Name: "bad-and", ResolvedVersion: "1.0.0", License: "(MIT AND SSPL-1.0)", DependencyContext: model.DepDirect, IsDev: model.BoolPtr(false), ProjectPath: "package.json"},
		{Ecosystem: model.EcosystemNPM, Name: "not-allowed", ResolvedVersion: "1.0.0", License: "BSD-3-Clause", DependencyContext: model.DepDirect, IsDev: model.BoolPtr(false), ProjectPath: "package.json"},
		{Ecosystem: model.EcosystemNPM, Name: "@internal/tool", ResolvedVersion: "1.0.0", License: "SSPL-1.0", DependencyContext: model.DepDirect, IsDev: model.BoolPtr(false), ProjectPath: "package.json"},
		{Ecosystem: model.EcosystemNuGet, Name: "Expired.Exception", ResolvedVersion: "1.0.0", License: "GPL-3.0", DependencyContext: model.DepDirect, ProjectPath: "App.csproj"},
	}

	_, sum := BuildInventoryWithPolicy(occs, PolicyOptions{
		AllowLicenses: []string{"MIT", "Apache-2.0"},
		DenyLicenses:  []string{"SSPL-1.0"},
		AllowRules: []config.LicenseAllowRule{
			{Package: "npm:@internal/*", Reason: "Internal waiver", Expires: "2026-12-31"},
			{Package: "nuget:Expired.Exception", Reason: "Old waiver", Expires: "2026-01-01"},
		},
		Now: now,
	})

	if len(sum.ExpiredExceptions) != 1 || sum.ExpiredExceptions[0].Package != "nuget:Expired.Exception" {
		t.Fatalf("expected 1 expired exception, got %+v", sum.ExpiredExceptions)
	}
	// ok-dual passes (MIT OR GPL-3.0 satisfies MIT), @internal/tool passes (active glob waiver).
	// bad-and, not-allowed, Expired.Exception must violate.
	if len(sum.PolicyViolations) != 3 {
		t.Fatalf("expected 3 license violations, got %+v", sum.PolicyViolations)
	}
}

func TestBuildInventoryWithPolicy_AllowTiers(t *testing.T) {
	occs := []model.PackageOccurrence{
		{Ecosystem: model.EcosystemNPM, Name: "mit-pkg", ResolvedVersion: "1.0.0", License: "MIT", DependencyContext: model.DepDirect, ProjectPath: "package.json"},
		{Ecosystem: model.EcosystemNPM, Name: "mpl-pkg", ResolvedVersion: "1.0.0", License: "MPL-2.0", DependencyContext: model.DepDirect, ProjectPath: "package.json"},
	}
	_, sum := BuildInventoryWithPolicy(occs, PolicyOptions{
		AllowTiers: []string{TierPermissive},
	})
	if len(sum.PolicyViolations) != 1 || sum.PolicyViolations[0].Package != "mpl-pkg" {
		t.Fatalf("expected only mpl-pkg to violate allow_tiers=[permissive], got %+v", sum.PolicyViolations)
	}
}

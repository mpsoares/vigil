package license

import (
	"testing"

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

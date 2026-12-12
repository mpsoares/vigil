package license

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/mpsoares/vigil/internal/config"
	"github.com/mpsoares/vigil/internal/glob"
	"github.com/mpsoares/vigil/internal/model"
)

const (
	TierPermissive     = "permissive"
	TierWeakCopyleft   = "weak-copyleft"
	TierStrongCopyleft = "strong-copyleft"
	TierUnknown        = "unknown"
)

var builtinTiers = map[string]string{
	// Permissive
	"MIT":           TierPermissive,
	"MIT-0":         TierPermissive,
	"ISC":           TierPermissive,
	"BSD-2-CLAUSE":  TierPermissive,
	"BSD-3-CLAUSE":  TierPermissive,
	"0BSD":          TierPermissive,
	"APACHE-2.0":    TierPermissive,
	"UNLICENSE":     TierPermissive,
	"CC0-1.0":       TierPermissive,
	"CC-BY-4.0":     TierPermissive,
	"ZLIB":          TierPermissive,
	"BSL-1.0":       TierPermissive,
	"WTFPL":         TierPermissive,
	"BLUEOAK-1.0.0": TierPermissive,
	"PYTHON-2.0":    TierPermissive,
	"ARTISTIC-2.0":  TierPermissive,
	"MS-PL":         TierPermissive,

	// Weak copyleft
	"LGPL-2.0":          TierWeakCopyleft,
	"LGPL-2.0-ONLY":     TierWeakCopyleft,
	"LGPL-2.0-OR-LATER": TierWeakCopyleft,
	"LGPL-2.1":          TierWeakCopyleft,
	"LGPL-2.1-ONLY":     TierWeakCopyleft,
	"LGPL-2.1-OR-LATER": TierWeakCopyleft,
	"LGPL-3.0":          TierWeakCopyleft,
	"LGPL-3.0-ONLY":     TierWeakCopyleft,
	"LGPL-3.0-OR-LATER": TierWeakCopyleft,
	"MPL-2.0":           TierWeakCopyleft,
	"EPL-1.0":           TierWeakCopyleft,
	"EPL-2.0":           TierWeakCopyleft,
	"CDDL-1.0":          TierWeakCopyleft,
	"CDDL-1.1":          TierWeakCopyleft,
	"CPL-1.0":           TierWeakCopyleft,
	"MS-RL":             TierWeakCopyleft,

	// Strong copyleft
	"GPL-2.0":           TierStrongCopyleft,
	"GPL-2.0-ONLY":      TierStrongCopyleft,
	"GPL-2.0-OR-LATER":  TierStrongCopyleft,
	"GPL-3.0":           TierStrongCopyleft,
	"GPL-3.0-ONLY":      TierStrongCopyleft,
	"GPL-3.0-OR-LATER":  TierStrongCopyleft,
	"AGPL-3.0":          TierStrongCopyleft,
	"AGPL-3.0-ONLY":     TierStrongCopyleft,
	"AGPL-3.0-OR-LATER": TierStrongCopyleft,
	"SSPL-1.0":          TierStrongCopyleft,
	"EUPL-1.1":          TierStrongCopyleft,
	"EUPL-1.2":          TierStrongCopyleft,
	"OSL-3.0":           TierStrongCopyleft,
	"CPAL-1.0":          TierStrongCopyleft,
}

// NormalizeExpression cleans a raw license string, returning "UNKNOWN" when absent.
func NormalizeExpression(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "UNKNOWN"
	}
	return s
}

// Classify maps an SPDX identifier or compound OR/AND expression into one of 4 risk tiers:
// permissive, weak-copyleft, strong-copyleft, or unknown.
// OR picks the most permissive branch; AND picks the most restrictive branch.
func Classify(expr string, overrides map[string]string) string {
	clean := strings.TrimSpace(expr)
	if clean == "" || strings.EqualFold(clean, "UNKNOWN") || strings.EqualFold(clean, "UNLICENSED") || strings.HasPrefix(strings.ToUpper(clean), "SEE LICENSE") {
		return TierUnknown
	}
	upperOverrides := make(map[string]string, len(overrides))
	for k, v := range overrides {
		upperOverrides[strings.ToUpper(strings.TrimSpace(k))] = strings.ToLower(strings.TrimSpace(v))
	}
	return evalExpr(clean, upperOverrides)
}

func evalExpr(s string, overrides map[string]string) string {
	s = stripOuterParens(strings.TrimSpace(s))
	if s == "" {
		return TierUnknown
	}

	// Lowest precedence: OR (pick most permissive branch)
	if parts := splitTopLevelOp(s, "OR"); len(parts) > 1 {
		best := TierUnknown
		for _, p := range parts {
			t := evalExpr(p, overrides)
			if permissiveRank(t) < permissiveRank(best) {
				best = t
			}
		}
		return best
	}

	// Higher precedence: AND (pick most restrictive branch)
	if parts := splitTopLevelOp(s, "AND"); len(parts) > 1 {
		worst := TierPermissive
		for _, p := range parts {
			t := evalExpr(p, overrides)
			if restrictiveRank(t) > restrictiveRank(worst) {
				worst = t
			}
		}
		return worst
	}

	// Handle "WITH <exception>" (classify the base license identifier)
	upper := strings.ToUpper(s)
	if idx := strings.Index(upper, " WITH "); idx > 0 {
		upper = strings.TrimSpace(upper[:idx])
	}

	if t, ok := overrides[upper]; ok && isValidTier(t) {
		return t
	}
	if t, ok := builtinTiers[upper]; ok {
		return t
	}
	return TierUnknown
}

func stripOuterParens(s string) string {
	for len(s) >= 2 && s[0] == '(' && s[len(s)-1] == ')' {
		depth := 0
		wrapsWhole := true
		for i := 0; i < len(s); i++ {
			switch s[i] {
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 && i < len(s)-1 {
					wrapsWhole = false
				}
			}
		}
		if !wrapsWhole {
			break
		}
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}

func splitTopLevelOp(s, op string) []string {
	var parts []string
	depth := 0
	start := 0
	upper := strings.ToUpper(s)
	needle := " " + op + " "
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		}
		if depth == 0 && i+len(needle) <= len(s) && upper[i:i+len(needle)] == needle {
			parts = append(parts, strings.TrimSpace(s[start:i]))
			start = i + len(needle)
			i = start - 1
		}
	}
	if start == 0 {
		return []string{s}
	}
	parts = append(parts, strings.TrimSpace(s[start:]))
	return parts
}

// Lower is more permissive (used for OR).
func permissiveRank(tier string) int {
	switch tier {
	case TierPermissive:
		return 1
	case TierWeakCopyleft:
		return 2
	case TierStrongCopyleft:
		return 3
	default:
		return 4
	}
}

// Higher is more restrictive (used for AND).
func restrictiveRank(tier string) int {
	switch tier {
	case TierPermissive:
		return 1
	case TierWeakCopyleft:
		return 2
	case TierUnknown:
		return 3
	case TierStrongCopyleft:
		return 4
	default:
		return 3
	}
}

func isValidTier(tier string) bool {
	switch tier {
	case TierPermissive, TierWeakCopyleft, TierStrongCopyleft, TierUnknown:
		return true
	default:
		return false
	}
}

// PolicyOptions configures license tier and SPDX allow/deny policy evaluation.
type PolicyOptions struct {
	FailOnTiers   []string
	AllowTiers    []string
	DenyTiers     []string
	AllowLicenses []string
	DenyLicenses  []string
	IgnoreDev     bool
	Overrides     map[string]string
	AllowRules    []config.LicenseAllowRule
	Now           time.Time
}

// BuildInventory classifies all package occurrences, annotates them in-place with License and
// LicenseTier, builds a deduplicated deterministic LicenseSummary, and evaluates any
// --fail-on-license policy gates.
func BuildInventory(
	occurrences []model.PackageOccurrence,
	failOnTiers []string,
	ignoreDev bool,
	overrides map[string]string,
	allowRules []config.LicenseAllowRule,
) ([]model.PackageOccurrence, *model.LicenseSummary) {
	return BuildInventoryWithPolicy(occurrences, PolicyOptions{
		FailOnTiers: failOnTiers,
		IgnoreDev:   ignoreDev,
		Overrides:   overrides,
		AllowRules:  allowRules,
		Now:         time.Now().UTC(),
	})
}

// BuildInventoryWithPolicy classifies package licenses and enforces tier allow/deny lists,
// explicit SPDX allow/deny lists, and optional time-bounded package exceptions.
func BuildInventoryWithPolicy(
	occurrences []model.PackageOccurrence,
	opts PolicyOptions,
) ([]model.PackageOccurrence, *model.LicenseSummary) {
	outOccs := make([]model.PackageOccurrence, len(occurrences))
	copy(outOccs, occurrences)

	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	today := now.UTC().Format("2006-01-02")

	var activeAllowRules []config.LicenseAllowRule
	var expiredExceptions []model.ExpiredLicenseException
	for _, r := range opts.AllowRules {
		exp := strings.TrimSpace(r.Expires)
		if exp != "" && today > exp {
			msg := fmt.Sprintf("license exception for %s expired on %s and is no longer active", strings.TrimSpace(r.Package), exp)
			expiredExceptions = append(expiredExceptions, model.ExpiredLicenseException{
				Package: strings.TrimSpace(r.Package),
				Reason:  strings.TrimSpace(r.Reason),
				Author:  strings.TrimSpace(r.Author),
				Expires: exp,
				Message: msg,
			})
			continue
		}
		activeAllowRules = append(activeAllowRules, r)
	}
	sort.Slice(expiredExceptions, func(i, j int) bool {
		if expiredExceptions[i].Expires != expiredExceptions[j].Expires {
			return expiredExceptions[i].Expires < expiredExceptions[j].Expires
		}
		return expiredExceptions[i].Package < expiredExceptions[j].Package
	})

	denyTierSet := make(map[string]bool)
	for _, t := range append(append([]string(nil), opts.FailOnTiers...), opts.DenyTiers...) {
		if n := strings.ToLower(strings.TrimSpace(t)); isValidTier(n) {
			denyTierSet[n] = true
		}
	}
	allowTierSet := make(map[string]bool)
	for _, t := range opts.AllowTiers {
		if n := strings.ToLower(strings.TrimSpace(t)); isValidTier(n) {
			allowTierSet[n] = true
		}
	}
	allowLicSet := make(map[string]bool)
	for _, l := range opts.AllowLicenses {
		if u := strings.ToUpper(strings.TrimSpace(l)); u != "" {
			allowLicSet[u] = true
		}
	}
	denyLicSet := make(map[string]bool)
	for _, l := range opts.DenyLicenses {
		if u := strings.ToUpper(strings.TrimSpace(l)); u != "" {
			denyLicSet[u] = true
		}
	}

	type pkgKey struct {
		eco  model.Ecosystem
		name string
		ver  string
	}
	type pkgAgg struct {
		item     model.LicenseInventoryItem
		projSet  map[string]bool
		hasDev   bool
		allDev   bool
		isDirect bool
	}

	aggMap := make(map[pkgKey]*pkgAgg)

	for i := range outOccs {
		normLic := NormalizeExpression(outOccs[i].License)
		tier := Classify(normLic, opts.Overrides)
		outOccs[i].License = normLic
		outOccs[i].LicenseTier = tier

		k := pkgKey{
			eco:  outOccs[i].Ecosystem,
			name: outOccs[i].Name,
			ver:  outOccs[i].ResolvedVersion,
		}
		a, ok := aggMap[k]
		if !ok {
			allowed, reason := matchAllowRule(outOccs[i].Ecosystem, outOccs[i].Name, activeAllowRules)
			a = &pkgAgg{
				item: model.LicenseInventoryItem{
					Ecosystem:       outOccs[i].Ecosystem,
					Name:            outOccs[i].Name,
					ResolvedVersion: outOccs[i].ResolvedVersion,
					License:         normLic,
					Tier:            tier,
					Relationship:    outOccs[i].DependencyContext,
					Allowed:         allowed,
					AllowReason:     reason,
				},
				projSet: make(map[string]bool),
				allDev:  true,
			}
			aggMap[k] = a
		}
		if outOccs[i].DependencyContext == model.DepDirect {
			a.isDirect = true
			a.item.Relationship = model.DepDirect
		}
		if outOccs[i].IsDev != nil {
			a.hasDev = true
			if !*outOccs[i].IsDev {
				a.allDev = false
			}
		} else {
			a.allDev = false
		}
		if outOccs[i].ProjectPath != "" {
			a.projSet[outOccs[i].ProjectPath] = true
		}
	}

	summary := &model.LicenseSummary{
		Packages:          make([]model.LicenseInventoryItem, 0, len(aggMap)),
		PolicyViolations:  []model.LicenseViolation{},
		ExpiredExceptions: expiredExceptions,
	}

	for _, a := range aggMap {
		if a.hasDev {
			a.item.IsDev = model.BoolPtr(a.allDev)
		}
		projs := make([]string, 0, len(a.projSet))
		for p := range a.projSet {
			projs = append(projs, p)
		}
		sort.Strings(projs)
		a.item.Projects = projs
		summary.Packages = append(summary.Packages, a.item)
	}

	sort.Slice(summary.Packages, func(i, j int) bool {
		a, b := summary.Packages[i], summary.Packages[j]
		if restrictiveRank(a.Tier) != restrictiveRank(b.Tier) {
			return restrictiveRank(a.Tier) > restrictiveRank(b.Tier)
		}
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.ResolvedVersion < b.ResolvedVersion
	})

	summary.TotalPackages = len(summary.Packages)
	for _, pkg := range summary.Packages {
		switch pkg.Tier {
		case TierPermissive:
			summary.ByTier.Permissive++
		case TierWeakCopyleft:
			summary.ByTier.WeakCopyleft++
		case TierStrongCopyleft:
			summary.ByTier.StrongCopyleft++
		default:
			summary.ByTier.Unknown++
		}

		if pkg.Allowed {
			continue
		}
		if opts.IgnoreDev && pkg.IsDev != nil && *pkg.IsDev {
			continue
		}
		violationReason := evaluateLicensePolicyReason(pkg.License, pkg.Tier, denyTierSet, allowTierSet, allowLicSet, denyLicSet)
		if violationReason != "" {
			summary.PolicyViolations = append(summary.PolicyViolations, model.LicenseViolation{
				Ecosystem:       pkg.Ecosystem,
				Package:         pkg.Name,
				ResolvedVersion: pkg.ResolvedVersion,
				License:         pkg.License,
				Tier:            pkg.Tier,
				Reason:          violationReason,
				Projects:        pkg.Projects,
			})
		}
	}

	return outOccs, summary
}

func evaluateLicensePolicyReason(expr, tier string, denyTiers, allowTiers, allowLics, denyLics map[string]bool) string {
	if len(denyLics) > 0 && exprIsDenied(expr, denyLics) {
		return fmt.Sprintf("license %q matches deny_licenses policy", expr)
	}
	if len(allowLics) > 0 && !exprIsAllowed(expr, allowLics) {
		return fmt.Sprintf("license %q is not permitted by allow_licenses policy", expr)
	}
	if denyTiers[tier] {
		return fmt.Sprintf("license tier %q is disallowed by policy", tier)
	}
	if len(allowTiers) > 0 && !allowTiers[tier] {
		return fmt.Sprintf("license tier %q is not in allow_tiers policy", tier)
	}
	return ""
}

// exprIsAllowed returns true if an SPDX expression can be satisfied exclusively using licenses in allowSet.
// OR succeeds if any branch is allowed; AND succeeds only if all branches are allowed.
func exprIsAllowed(expr string, allowSet map[string]bool) bool {
	s := stripOuterParens(strings.TrimSpace(expr))
	if s == "" {
		return false
	}
	if parts := splitTopLevelOp(s, "OR"); len(parts) > 1 {
		for _, p := range parts {
			if exprIsAllowed(p, allowSet) {
				return true
			}
		}
		return false
	}
	if parts := splitTopLevelOp(s, "AND"); len(parts) > 1 {
		for _, p := range parts {
			if !exprIsAllowed(p, allowSet) {
				return false
			}
		}
		return true
	}
	upper := strings.ToUpper(s)
	if allowSet[upper] {
		return true
	}
	if idx := strings.Index(upper, " WITH "); idx > 0 {
		base := strings.TrimSpace(upper[:idx])
		return allowSet[base]
	}
	return false
}

// exprIsDenied returns true if an SPDX expression cannot be satisfied without a denied license.
// OR is denied only if all branches are denied; AND is denied if any branch is denied.
func exprIsDenied(expr string, denySet map[string]bool) bool {
	s := stripOuterParens(strings.TrimSpace(expr))
	if s == "" {
		return false
	}
	if parts := splitTopLevelOp(s, "OR"); len(parts) > 1 {
		for _, p := range parts {
			if !exprIsDenied(p, denySet) {
				return false
			}
		}
		return true
	}
	if parts := splitTopLevelOp(s, "AND"); len(parts) > 1 {
		for _, p := range parts {
			if exprIsDenied(p, denySet) {
				return true
			}
		}
		return false
	}
	upper := strings.ToUpper(s)
	if denySet[upper] {
		return true
	}
	if idx := strings.Index(upper, " WITH "); idx > 0 {
		base := strings.TrimSpace(upper[:idx])
		return denySet[base]
	}
	return false
}

func matchAllowRule(eco model.Ecosystem, pkgName string, rules []config.LicenseAllowRule) (bool, string) {
	for _, r := range rules {
		pat := strings.TrimSpace(r.Package)
		if pat == "" {
			continue
		}
		if idx := strings.IndexByte(pat, ':'); idx > 0 {
			ecoPart := strings.ToLower(strings.TrimSpace(pat[:idx]))
			namePart := strings.TrimSpace(pat[idx+1:])
			if strings.EqualFold(string(eco), ecoPart) && glob.MatchPackage(namePart, pkgName, eco == model.EcosystemNuGet) {
				return true, strings.TrimSpace(r.Reason)
			}
			continue
		}
		if glob.MatchPackage(pat, pkgName, eco == model.EcosystemNuGet) {
			return true, strings.TrimSpace(r.Reason)
		}
	}
	return false, ""
}

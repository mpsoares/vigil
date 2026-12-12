package engine

import (
	"path"
	"sort"
	"strings"

	"github.com/mpsoares/vigil/internal/advisory"
	"github.com/mpsoares/vigil/internal/glob"
	"github.com/mpsoares/vigil/internal/model"
	"github.com/mpsoares/vigil/internal/semver"
)

// PackageExclusionRule defines an --exclude-package matcher.
type PackageExclusionRule struct {
	Raw       string
	Ecosystem model.Ecosystem
	Pattern   string
}

// FilterOptions defines user-requested finding display/triage filters.
type FilterOptions struct {
	Severities          []model.SeverityLevel // explicit allow-list (empty = all)
	MinSeverity         model.SeverityLevel   // minimum severity tier (empty = no minimum)
	FixableOnly         bool
	UnfixableOnly       bool
	KEVOnly             bool
	MinEPSS             float64
	ProdOnly            bool
	ExcludeOptional     bool
	ExcludeTestProjects bool
	QuickWinsOnly       bool
	DirectOnly          bool
	ReachableOnly       bool
}

// IsTestProject detects common .NET and npm test project/harness paths so developer reports
// can distinguish production services from test projects.
func IsTestProject(projectPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(projectPath, "\\", "/"))
	segs := strings.Split(norm, "/")
	for i, seg := range segs {
		if seg == "" {
			continue
		}
		if i < len(segs)-1 {
			switch seg {
			case "test", "tests", "__tests__", "spec", "specs", "e2e", "testing",
				"unittests", "unittest", "integrationtests", "integrationtest",
				"functionaltests", "acceptancetests", "e2etests", "endtoendtests",
				"testcontext", "testhelpers", "testutils":
				return true
			}
			if strings.HasPrefix(seg, "test.") || strings.HasPrefix(seg, "tests.") ||
				strings.HasSuffix(seg, ".test") || strings.HasSuffix(seg, ".tests") ||
				strings.HasSuffix(seg, "_test") || strings.HasSuffix(seg, "_tests") ||
				strings.HasSuffix(seg, "-test") || strings.HasSuffix(seg, "-tests") ||
				strings.HasSuffix(seg, ".unittest") || strings.HasSuffix(seg, ".unittests") ||
				strings.HasSuffix(seg, ".integrationtest") || strings.HasSuffix(seg, ".integrationtests") ||
				strings.HasSuffix(seg, ".functionaltests") || strings.HasSuffix(seg, ".acceptancetests") ||
				strings.HasSuffix(seg, ".e2etests") || strings.HasSuffix(seg, ".testing") ||
				strings.HasSuffix(seg, "unittests") || strings.HasSuffix(seg, "integrationtests") ||
				strings.HasSuffix(seg, "functionaltests") || strings.HasSuffix(seg, "acceptancetests") ||
				strings.HasSuffix(seg, "e2etests") ||
				strings.Contains(seg, "testclient") || strings.Contains(seg, "testservice") ||
				strings.Contains(seg, "testdbcontext") || strings.Contains(seg, "testhelpers") ||
				strings.Contains(seg, "testutils") {
				return true
			}
		} else {
			base := strings.TrimSuffix(seg, path.Ext(seg))
			if strings.HasPrefix(base, "test.") || strings.HasPrefix(base, "tests.") ||
				strings.HasSuffix(base, ".test") || strings.HasSuffix(base, ".tests") ||
				strings.HasSuffix(base, "_test") || strings.HasSuffix(base, "_tests") ||
				strings.HasSuffix(base, "-test") || strings.HasSuffix(base, "-tests") ||
				strings.HasSuffix(base, "tests") || strings.HasSuffix(base, "test") ||
				strings.HasSuffix(base, ".testing") ||
				strings.Contains(base, "testclient") || strings.Contains(base, "testservice") ||
				strings.Contains(base, "testdbcontext") || strings.Contains(base, "testhelpers") ||
				strings.Contains(base, "testutils") {
				return true
			}
		}
	}
	return false
}

// FilterExcludedPackages separates occurrences matching --exclude-package rules so they are
// excluded from OSV queries while retained in the coverage report.
func FilterExcludedPackages(occurrences []model.PackageOccurrence, rules []PackageExclusionRule) (included []model.PackageOccurrence, excluded []model.ExcludedPackageItem) {
	included = make([]model.PackageOccurrence, 0, len(occurrences))
	excluded = []model.ExcludedPackageItem{}

	if len(rules) == 0 {
		included = append(included, occurrences...)
		return included, excluded
	}

	for _, occ := range occurrences {
		matchedRule := ""
		caseInsensitive := occ.Ecosystem == model.EcosystemNuGet
		for _, r := range rules {
			if r.Ecosystem != occ.Ecosystem {
				continue
			}
			if glob.MatchPackage(r.Pattern, occ.Name, caseInsensitive) {
				matchedRule = r.Raw
				break
			}
		}
		if matchedRule != "" {
			excluded = append(excluded, model.ExcludedPackageItem{
				Ecosystem:       occ.Ecosystem,
				Name:            occ.Name,
				ResolvedVersion: occ.ResolvedVersion,
				Pattern:         matchedRule,
				ProjectPath:     occ.ProjectPath,
				Context:         occ.Context,
			})
			continue
		}
		included = append(included, occ)
	}

	sort.Slice(excluded, func(i, j int) bool {
		a, b := excluded[i], excluded[j]
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.ResolvedVersion != b.ResolvedVersion {
			return a.ResolvedVersion < b.ResolvedVersion
		}
		if a.ProjectPath != b.ProjectPath {
			return a.ProjectPath < b.ProjectPath
		}
		return a.Context < b.Context
	})

	return included, excluded
}

// ExcludeAdvisories removes findings matching any explicitly ignored advisory ID or alias (case-insensitive)
// and returns both the remaining findings and the list of matched excluded IDs.
func ExcludeAdvisories(findings []model.Finding, ignoreIDs []string) ([]model.Finding, []string) {
	if len(ignoreIDs) == 0 {
		return findings, []string{}
	}
	ignoreSet := make(map[string]bool, len(ignoreIDs))
	for _, id := range ignoreIDs {
		if trimmed := strings.ToUpper(strings.TrimSpace(id)); trimmed != "" {
			ignoreSet[trimmed] = true
		}
	}

	kept := make([]model.Finding, 0, len(findings))
	matched := make(map[string]bool)

	for _, f := range findings {
		excluded := false
		if ignoreSet[strings.ToUpper(f.Advisory.ID)] {
			excluded = true
			matched[f.Advisory.ID] = true
		}
		for _, al := range f.Advisory.Aliases {
			if ignoreSet[strings.ToUpper(al)] {
				excluded = true
				matched[f.Advisory.ID] = true
			}
		}
		if !excluded {
			kept = append(kept, f)
		}
	}

	excludedList := make([]string, 0, len(matched))
	for id := range matched {
		excludedList = append(excludedList, id)
	}
	sort.Strings(excludedList)
	return kept, excludedList
}

// FilterFindings applies display/triage filters (--severity, --min-severity, --fixable-only,
// --unfixable-only, --prod-only, --exclude-optional, --direct-only) to findings.
func FilterFindings(findings []model.Finding, opts FilterOptions) []model.Finding {
	sevAllow := make(map[model.SeverityLevel]bool, len(opts.Severities))
	for _, s := range opts.Severities {
		sevAllow[s] = true
	}

	out := make([]model.Finding, 0, len(findings))
	for _, f := range findings {
		if len(sevAllow) > 0 && !sevAllow[f.Severity.Normalized] {
			continue
		}
		if opts.MinSeverity != "" {
			if f.Severity.Normalized == model.SeverityUnknown {
				continue
			}
			if model.SeverityRank(f.Severity.Normalized) < model.SeverityRank(opts.MinSeverity) {
				continue
			}
		}
		if opts.FixableOnly && !f.IsFixable {
			continue
		}
		if opts.UnfixableOnly && f.IsFixable {
			continue
		}
		if opts.KEVOnly && (f.ThreatIntel == nil || !f.ThreatIntel.KnownExploited) {
			continue
		}
		if opts.MinEPSS > 0 && (f.ThreatIntel == nil || f.ThreatIntel.EPSSScore == nil || *f.ThreatIntel.EPSSScore < opts.MinEPSS) {
			continue
		}
		if opts.ExcludeTestProjects {
			if f.TestOnly {
				continue
			}
			if len(f.Locations) > 0 {
				prodLocs := make([]model.FindingLocation, 0, len(f.Locations))
				for _, loc := range f.Locations {
					if loc.IsTestProject || IsTestProject(loc.ProjectPath) {
						continue
					}
					prodLocs = append(prodLocs, loc)
				}
				if len(prodLocs) == 0 {
					continue
				}
				if len(prodLocs) < len(f.Locations) {
					f.Locations = prodLocs
					f.DependencyContext, f.DependencyPath = summarizeLocationContext(prodLocs)
				}
			}
		}
		if opts.ProdOnly && f.DependencyContext.IsDev != nil && *f.DependencyContext.IsDev {
			continue
		}
		if opts.ExcludeOptional && f.DependencyContext.IsOptional != nil && *f.DependencyContext.IsOptional {
			continue
		}
		if opts.QuickWinsOnly && (!f.IsFixable || (f.UpgradeType != "patch" && f.UpgradeType != "minor")) {
			continue
		}
		if opts.DirectOnly && f.DependencyContext.Relationship != model.DepDirect {
			continue
		}
		if opts.ReachableOnly && (f.Reachability == nil || f.Reachability.Status != "imported") {
			continue
		}
		out = append(out, f)
	}
	return out
}

// SortFindings sorts findings deterministically according to sortMode ("cvss", "severity", "package", or "epss").
func SortFindings(findings []model.Finding, sortMode string) {
	mode := strings.ToLower(strings.TrimSpace(sortMode))
	sort.Slice(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if mode == "epss" {
			ak := a.ThreatIntel != nil && a.ThreatIntel.KnownExploited
			bk := b.ThreatIntel != nil && b.ThreatIntel.KnownExploited
			if ak != bk {
				return ak
			}
			ae, be := epssVal(a.ThreatIntel), epssVal(b.ThreatIntel)
			if ae != be {
				return ae > be
			}
		}
		if mode == "package" {
			if a.Package.Ecosystem != b.Package.Ecosystem {
				return a.Package.Ecosystem < b.Package.Ecosystem
			}
			if a.Package.Name != b.Package.Name {
				return a.Package.Name < b.Package.Name
			}
			if cmp := CompareVersions(a.Package.ResolvedVersion, b.Package.ResolvedVersion); cmp != 0 {
				return cmp < 0
			}
			ra, rb := model.SeverityRank(a.Severity.Normalized), model.SeverityRank(b.Severity.Normalized)
			if ra != rb {
				return ra > rb
			}
			return a.Advisory.ID < b.Advisory.ID
		}

		// Default: severity DESC, CVSS rawScore DESC (for "cvss" / default), ecosystem ASC, package ASC, version ASC, advisoryId ASC
		ra := model.SeverityRank(a.Severity.Normalized)
		rb := model.SeverityRank(b.Severity.Normalized)
		if ra != rb {
			return ra > rb
		}
		if mode != "severity" {
			sa, sb := rawScoreVal(a.Severity.RawScore), rawScoreVal(b.Severity.RawScore)
			if sa != sb {
				return sa > sb
			}
		}
		if a.Package.Ecosystem != b.Package.Ecosystem {
			return a.Package.Ecosystem < b.Package.Ecosystem
		}
		if a.Package.Name != b.Package.Name {
			return a.Package.Name < b.Package.Name
		}
		if a.Package.ResolvedVersion != b.Package.ResolvedVersion {
			return a.Package.ResolvedVersion < b.Package.ResolvedVersion
		}
		return a.Advisory.ID < b.Advisory.ID
	})
}

func rawScoreVal(p *float64) float64 {
	if p == nil {
		return -1
	}
	return *p
}

func epssVal(ti *model.ThreatIntel) float64 {
	if ti == nil || ti.EPSSScore == nil {
		return -1
	}
	return *ti.EPSSScore
}

// ComputeMetrics computes all distinct metrics and severity/scope breakdowns for a set of findings.
func ComputeMetrics(findings []model.Finding, totalBeforeFilter int) model.Metrics {
	uniqueAdvisories := make(map[string]bool)
	affectedPkgVersions := make(map[model.PackageCoordinate]bool)
	type occMetricKey struct {
		eco           model.Ecosystem
		name          string
		version       string
		projectPath   string
		context       string
		inventoryPath string
	}
	affectedOccs := make(map[occMetricKey]bool)

	m := model.Metrics{
		TotalFindings:     totalBeforeFilter,
		DisplayedFindings: len(findings),
	}
	if totalBeforeFilter >= len(findings) {
		m.FilteredOutFindings = totalBeforeFilter - len(findings)
	}

	for _, f := range findings {
		uniqueAdvisories[f.Advisory.ID] = true
		affectedPkgVersions[model.PackageCoordinate{
			Ecosystem:       f.Package.Ecosystem,
			Name:            f.Package.Name,
			ResolvedVersion: f.Package.ResolvedVersion,
		}] = true

		for _, loc := range f.Locations {
			affectedOccs[occMetricKey{
				eco:           f.Package.Ecosystem,
				name:          f.Package.Name,
				version:       f.Package.ResolvedVersion,
				projectPath:   loc.ProjectPath,
				context:       loc.Context,
				inventoryPath: loc.InventoryPath,
			}] = true
		}

		switch f.Severity.Normalized {
		case model.SeverityCritical:
			m.BySeverity.Critical++
		case model.SeverityHigh:
			m.BySeverity.High++
		case model.SeverityMedium:
			m.BySeverity.Medium++
		case model.SeverityLow:
			m.BySeverity.Low++
		default:
			m.BySeverity.Unknown++
		}

		if f.DependencyContext.Relationship == model.DepDirect {
			m.DirectFindings++
		} else if f.DependencyContext.Relationship == model.DepTransitive {
			m.TransitiveFindings++
		}

		if f.DependencyContext.IsDev != nil && *f.DependencyContext.IsDev {
			m.DevOnlyFindings++
		} else {
			m.ProdFindings++
		}
		if f.DependencyContext.IsOptional != nil && *f.DependencyContext.IsOptional {
			m.OptionalFindings++
		}

		if f.IsFixable {
			m.FixableFindings++
			switch f.UpgradeType {
			case "patch", "minor":
				m.QuickWinFindings++
			case "major":
				m.MajorUpgradeFindings++
			}
		} else {
			m.UnfixableFindings++
		}
		if f.TestOnly {
			m.TestOnlyFindings++
		}
		if f.ThreatIntel != nil && f.ThreatIntel.KnownExploited {
			m.KnownExploitedFindings++
		}
		if f.IsMalicious {
			m.MaliciousFindings++
		}
		if f.Reachability != nil {
			switch f.Reachability.Status {
			case "imported":
				m.ImportedFindings++
			case "unused-direct":
				m.UnusedDirectFindings++
			}
		}
	}

	m.UniqueAdvisories = len(uniqueAdvisories)
	m.AffectedPackageVersions = len(affectedPkgVersions)
	m.AffectedOccurrences = len(affectedOccs)
	return m
}

type mergedCluster struct {
	PrimaryID string
	MemberIDs []string
	Records   []advisory.Record
	Advisory  model.FindingAdvisory
	Severity  model.SeverityInfo
}

// BuildFindings merges equivalent advisories (strictly via explicit id/aliases intersection),
// normalizes severity, extracts SemVer-sorted upgrade remediation candidates, computes distinct metrics,
// and sorts findings deterministically.
func BuildFindings(occurrences []model.PackageOccurrence, queryRes advisory.QueryResult) ([]model.Finding, model.Metrics) {
	if len(occurrences) == 0 || len(queryRes.Advisories) == 0 {
		return []model.Finding{}, model.Metrics{}
	}

	clustersByRecordID := buildEquivalenceClusters(queryRes.Advisories)

	occsByCoord := make(map[model.PackageCoordinate][]model.PackageOccurrence)
	for _, occ := range occurrences {
		coord := model.PackageCoordinate{
			Ecosystem:       occ.Ecosystem,
			Name:            occ.Name,
			ResolvedVersion: occ.ResolvedVersion,
		}
		occsByCoord[coord] = append(occsByCoord[coord], occ)
	}

	type findingKey struct {
		coord     model.PackageCoordinate
		clusterID string
	}
	findingClusters := make(map[findingKey]*mergedCluster)

	for coord, matchedIDs := range queryRes.Matches {
		if len(occsByCoord[coord]) == 0 {
			continue
		}
		for _, id := range matchedIDs {
			cl, ok := clustersByRecordID[id]
			if !ok {
				continue
			}
			fk := findingKey{coord: coord, clusterID: cl.PrimaryID}
			findingClusters[fk] = cl
		}
	}

	findings := make([]model.Finding, 0, len(findingClusters))
	for fk, cl := range findingClusters {
		occs := occsByCoord[fk.coord]
		locations, pkgAlias, depCtx, depPath := buildLocationsAndContext(occs)
		remediation, recommendedFix, isFixable := extractRemediationCandidates(cl.Records, fk.coord.Ecosystem, fk.coord.Name, fk.coord.ResolvedVersion)
		upgradeType := semver.ClassifyUpgrade(fk.coord.ResolvedVersion, recommendedFix)
		testOnly := len(locations) > 0
		for _, l := range locations {
			if !l.IsTestProject {
				testOnly = false
				break
			}
		}
		limitations := buildLimitations(cl, isFixable)

		var pkgLic, pkgLicTier string
		for _, o := range occs {
			if pkgLic == "" && o.License != "" {
				pkgLic = o.License
				pkgLicTier = o.LicenseTier
			}
		}

		isMalicious := isMaliciousCluster(cl)
		sev := cl.Severity
		if isMalicious && sev.Normalized == model.SeverityUnknown {
			sev.Normalized = model.SeverityCritical
			if sev.Source == "" {
				sev.Source = "OSV Malicious Package (MAL)"
			}
		}

		findings = append(findings, model.Finding{
			Package: model.FindingPackage{
				Ecosystem:       fk.coord.Ecosystem,
				Name:            fk.coord.Name,
				ResolvedVersion: fk.coord.ResolvedVersion,
				LocalAlias:      pkgAlias,
				License:         pkgLic,
				LicenseTier:     pkgLicTier,
			},
			Locations:         locations,
			DependencyContext: depCtx,
			DependencyPath:    depPath,
			Advisory:          cl.Advisory,
			Severity:          sev,
			Remediation:       remediation,
			RecommendedFix:    recommendedFix,
			UpgradeType:       upgradeType,
			IsFixable:         isFixable,
			TestOnly:          testOnly,
			IsMalicious:       isMalicious,
			Limitations:       limitations,
		})
	}

	SortFindings(findings, "cvss")
	metrics := ComputeMetrics(findings, len(findings))
	return findings, metrics
}

func isMaliciousCluster(cl *mergedCluster) bool {
	if cl == nil {
		return false
	}
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(cl.Advisory.ID)), "MAL-") {
		return true
	}
	for _, al := range cl.Advisory.Aliases {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(al)), "MAL-") {
			return true
		}
	}
	return false
}

func buildEquivalenceClusters(advisories map[string]advisory.Record) map[string]*mergedCluster {
	ids := make([]string, 0, len(advisories))
	for id := range advisories {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	parent := make([]int, len(ids))
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(x int) int {
		for parent[x] != x {
			parent[x] = parent[parent[x]]
			x = parent[x]
		}
		return x
	}
	union := func(a, b int) {
		ra, rb := find(a), find(b)
		if ra != rb {
			if ra < rb {
				parent[rb] = ra
			} else {
				parent[ra] = rb
			}
		}
	}

	identOwner := make(map[string]int)
	for i, id := range ids {
		rec := advisories[id]
		allIdents := make([]string, 0, 1+len(rec.Aliases))
		allIdents = append(allIdents, strings.TrimSpace(rec.ID))
		for _, al := range rec.Aliases {
			if t := strings.TrimSpace(al); t != "" {
				allIdents = append(allIdents, t)
			}
		}
		for _, ident := range allIdents {
			if ident == "" {
				continue
			}
			key := strings.ToUpper(ident)
			if owner, exists := identOwner[key]; exists {
				union(owner, i)
			} else {
				identOwner[key] = i
			}
		}
	}

	groups := make(map[int][]string)
	for i, id := range ids {
		r := find(i)
		groups[r] = append(groups[r], id)
	}

	out := make(map[string]*mergedCluster, len(ids))
	for _, memberIDs := range groups {
		sort.Strings(memberIDs)
		recs := make([]advisory.Record, len(memberIDs))
		for i, id := range memberIDs {
			recs[i] = advisories[id]
		}
		cl := mergeRecords(memberIDs, recs)
		for _, id := range memberIDs {
			out[id] = cl
		}
	}
	return out
}

func mergeRecords(memberIDs []string, recs []advisory.Record) *mergedCluster {
	primaryID := memberIDs[0]

	aliasSet := make(map[string]bool)
	refSet := make(map[model.AdvisoryReference]bool)
	srcSet := make(map[string]bool)

	var summary, published, modified, retrievedAt string
	for _, r := range recs {
		if r.ID != primaryID {
			aliasSet[r.ID] = true
		}
		for _, al := range r.Aliases {
			if al != "" && al != primaryID {
				aliasSet[al] = true
			}
		}
		if summary == "" && r.Summary != "" {
			summary = r.Summary
		}
		if r.Published != "" && (published == "" || r.Published < published) {
			published = r.Published
		}
		if r.Modified != "" && (modified == "" || r.Modified > modified) {
			modified = r.Modified
		}
		if r.RetrievedAt != "" && (retrievedAt == "" || r.RetrievedAt > retrievedAt) {
			retrievedAt = r.RetrievedAt
		}
		for _, ref := range r.References {
			refSet[ref] = true
		}
		if r.DatabaseSource != "" {
			srcSet[r.DatabaseSource] = true
		}
		for _, af := range r.Affected {
			if af.DatabaseSource != "" {
				srcSet[af.DatabaseSource] = true
			}
		}
	}

	aliases := make([]string, 0, len(aliasSet))
	for al := range aliasSet {
		aliases = append(aliases, al)
	}
	sort.Strings(aliases)

	refs := make([]model.AdvisoryReference, 0, len(refSet))
	for ref := range refSet {
		refs = append(refs, ref)
	}
	sort.Slice(refs, func(i, j int) bool {
		if refs[i].Type != refs[j].Type {
			return refs[i].Type < refs[j].Type
		}
		return refs[i].URL < refs[j].URL
	})

	sources := make([]string, 0, len(srcSet))
	for s := range srcSet {
		sources = append(sources, s)
	}
	sort.Strings(sources)

	return &mergedCluster{
		PrimaryID: primaryID,
		MemberIDs: memberIDs,
		Records:   recs,
		Advisory: model.FindingAdvisory{
			ID:          primaryID,
			Aliases:     aliases,
			Summary:     summary,
			References:  refs,
			Published:   published,
			Modified:    modified,
			Sources:     sources,
			RetrievedAt: retrievedAt,
		},
		Severity: ResolveHighestSeverity(recs),
	}
}

func buildLocationsAndContext(occs []model.PackageOccurrence) ([]model.FindingLocation, string, model.FindingDependencyContext, []string) {
	type locKey struct {
		project   string
		ctx       string
		inventory string
		alias     string
	}
	seen := make(map[locKey]model.FindingLocation)

	for _, o := range occs {
		k := locKey{
			project:   o.ProjectPath,
			ctx:       o.Context,
			inventory: o.InventoryPath,
			alias:     o.LocalAlias,
		}
		existing, ok := seen[k]
		if !ok {
			var dp []string
			if len(o.DependencyPath) > 0 {
				dp = append([]string(nil), o.DependencyPath...)
			}
			seen[k] = model.FindingLocation{
				ProjectPath:       o.ProjectPath,
				Context:           o.Context,
				InventoryPath:     o.InventoryPath,
				LocalAlias:        o.LocalAlias,
				DependencyContext: o.DependencyContext,
				IsDev:             o.IsDev,
				IsOptional:        o.IsOptional,
				IsTestProject:     o.IsTestProject || IsTestProject(o.ProjectPath),
				DependencyPath:    dp,
			}
			continue
		}
		if o.IsTestProject {
			existing.IsTestProject = true
		}
		if o.DependencyContext == model.DepDirect {
			existing.DependencyContext = model.DepDirect
			existing.DependencyPath = nil
		} else if existing.DependencyContext == model.DepUnknown && o.DependencyContext == model.DepTransitive {
			existing.DependencyContext = model.DepTransitive
		}
		if existing.DependencyContext == model.DepTransitive && len(o.DependencyPath) > 0 {
			if len(existing.DependencyPath) == 0 || isShorterPath(o.DependencyPath, existing.DependencyPath) {
				existing.DependencyPath = append([]string(nil), o.DependencyPath...)
			}
		}
		if existing.IsDev != nil && o.IsDev != nil && !*o.IsDev {
			existing.IsDev = model.BoolPtr(false)
		}
		if existing.IsOptional != nil && o.IsOptional != nil && !*o.IsOptional {
			existing.IsOptional = model.BoolPtr(false)
		}
		seen[k] = existing
	}

	locations := make([]model.FindingLocation, 0, len(seen))
	for _, l := range seen {
		locations = append(locations, l)
	}
	sort.Slice(locations, func(i, j int) bool {
		a, b := locations[i], locations[j]
		if a.ProjectPath != b.ProjectPath {
			return a.ProjectPath < b.ProjectPath
		}
		if a.Context != b.Context {
			return a.Context < b.Context
		}
		if a.InventoryPath != b.InventoryPath {
			return a.InventoryPath < b.InventoryPath
		}
		return a.LocalAlias < b.LocalAlias
	})

	depCtx, bestPath := summarizeLocationContext(locations)
	pkgAlias := ""
	for _, loc := range locations {
		if loc.LocalAlias != "" && pkgAlias == "" {
			pkgAlias = loc.LocalAlias
			break
		}
	}

	return locations, pkgAlias, depCtx, bestPath
}

func summarizeLocationContext(locations []model.FindingLocation) (model.FindingDependencyContext, []string) {
	rel := model.DepUnknown
	hasDevInfo := false
	allDev := true
	hasOptInfo := false
	allOpt := true
	var bestPath []string

	for _, loc := range locations {
		if loc.DependencyContext == model.DepDirect {
			rel = model.DepDirect
		} else if rel == model.DepUnknown && loc.DependencyContext == model.DepTransitive {
			rel = model.DepTransitive
		}
		if len(loc.DependencyPath) > 0 {
			if len(bestPath) == 0 || isShorterPath(loc.DependencyPath, bestPath) {
				bestPath = append([]string(nil), loc.DependencyPath...)
			}
		}
		if loc.IsDev != nil {
			hasDevInfo = true
			if !*loc.IsDev {
				allDev = false
			}
		}
		if loc.IsOptional != nil {
			hasOptInfo = true
			if !*loc.IsOptional {
				allOpt = false
			}
		}
	}

	depCtx := model.FindingDependencyContext{
		Relationship: rel,
	}
	if hasDevInfo {
		depCtx.IsDev = model.BoolPtr(allDev)
	}
	if hasOptInfo {
		depCtx.IsOptional = model.BoolPtr(allOpt)
	}
	return depCtx, bestPath
}

func isShorterPath(a, b []string) bool {
	if len(a) != len(b) {
		return len(a) < len(b)
	}
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

func extractRemediationCandidates(recs []advisory.Record, eco model.Ecosystem, pkgName, installedVersion string) ([]model.RemediationCandidate, string, bool) {
	type remKey struct {
		typ       string
		version   string
		rangeType string
	}
	seen := make(map[remKey]model.RemediationCandidate)
	pInstalled := ParseVersion(installedVersion)

	for _, rec := range recs {
		for _, af := range rec.Affected {
			if !matchesAffectedPackage(af, eco, pkgName) {
				continue
			}
			for _, rng := range af.Ranges {
				for _, ev := range rng.Events {
					if fixed := strings.TrimSpace(ev.Fixed); fixed != "" {
						// Omit fixed versions strictly older than or equal to the installed version
						// (e.g., do not suggest 6.0.7 as a fix for 7.0.3).
						if pInstalled.Valid {
							if pf := ParseVersion(fixed); pf.Valid && CompareParsedVersions(pf, pInstalled) <= 0 {
								continue
							}
						}
						k := remKey{typ: "fixed", version: fixed, rangeType: rng.Type}
						if _, ok := seen[k]; !ok {
							seen[k] = model.RemediationCandidate{
								Type:       "fixed",
								Version:    fixed,
								RangeType:  rng.Type,
								AdvisoryID: rec.ID,
							}
						}
					}
					if lastAff := strings.TrimSpace(ev.LastAffected); lastAff != "" {
						k := remKey{typ: "last_affected", version: lastAff, rangeType: rng.Type}
						if _, ok := seen[k]; !ok {
							seen[k] = model.RemediationCandidate{
								Type:       "last_affected",
								Version:    lastAff,
								RangeType:  rng.Type,
								AdvisoryID: rec.ID,
							}
						}
					}
				}
			}
		}
	}

	out := make([]model.RemediationCandidate, 0, len(seen))
	for _, c := range seen {
		out = append(out, c)
	}
	// SemVer-aware deterministic sort: "fixed" before "last_affected", then SemVer ascending.
	sort.Slice(out, func(i, j int) bool {
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		if cmp := CompareVersions(out[i].Version, out[j].Version); cmp != 0 {
			return cmp < 0
		}
		if out[i].RangeType != out[j].RangeType {
			return out[i].RangeType < out[j].RangeType
		}
		return out[i].AdvisoryID < out[j].AdvisoryID
	})

	fixedVersions := make([]string, 0, len(out))
	for _, c := range out {
		if c.Type == "fixed" {
			fixedVersions = append(fixedVersions, c.Version)
		}
	}
	recommended := ChooseRecommendedFix(installedVersion, fixedVersions)
	isFixable := len(fixedVersions) > 0
	return out, recommended, isFixable
}

func matchesAffectedPackage(af advisory.RawAffected, eco model.Ecosystem, pkgName string) bool {
	if af.Ecosystem != "" && !strings.EqualFold(af.Ecosystem, string(eco)) {
		return false
	}
	if af.PackageName == "" {
		return false
	}
	if eco == model.EcosystemNuGet {
		return strings.EqualFold(af.PackageName, pkgName)
	}
	return af.PackageName == pkgName
}

func buildLimitations(cl *mergedCluster, isFixable bool) []string {
	lims := []string{}
	if cl.Severity.Normalized == model.SeverityUnknown {
		lims = append(lims, "Severity could not be determined from available advisory metadata (mapped to unknown).")
	}
	if cl.Advisory.Summary == "" {
		lims = append(lims, "Advisory record does not include a summary.")
	}
	if isFixable {
		lims = append(lims, "Published remediation candidates are sourced from OSV affected ranges; compatibility and transitive resolution are unverified.")
	} else {
		lims = append(lims, "No published fixed version is listed in OSV affected ranges.")
	}
	return lims
}

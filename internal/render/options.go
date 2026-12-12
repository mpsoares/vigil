package render

import (
	"fmt"
	"sort"
	"strings"

	"github.com/mpsoares/vigil/internal/engine"
	"github.com/mpsoares/vigil/internal/model"
)

// RenderOptions controls grouping, density, width, and coverage display for human-readable renderers.
type RenderOptions struct {
	UseColor     bool
	GroupBy      string // finding | package | project
	View         string // summary | compact | detailed
	Sort         string // cvss | severity | package | count
	Limit        int
	ShowCoverage string // summary | gaps | all
	MaxWidth     int
}

// DefaultRenderOptions returns sensible defaults matching CLI defaults.
func DefaultRenderOptions(useColor bool) RenderOptions {
	return RenderOptions{
		UseColor:     useColor,
		GroupBy:      "finding",
		View:         "compact",
		Sort:         "cvss",
		ShowCoverage: "summary",
		MaxWidth:     140,
	}
}

// PackageGroup aggregates all findings affecting a single (ecosystem, package, resolvedVersion).
type PackageGroup struct {
	Ecosystem       model.Ecosystem
	Name            string
	ResolvedVersion string
	LocalAlias      string
	License         string
	LicenseTier     string
	Relationship    model.DependencyContext
	IsDev           *bool
	IsOptional      *bool
	MaxSeverity     model.SeverityLevel
	MaxRawScore     *float64
	Counts          model.SeverityCounts
	AdvisoryCount   int
	FixableCount    int
	HasKEV          bool
	MaxEPSS         *float64
	TargetFix       string
	DependencyPath  []string
	BaselineStatus  string // "" | "new" | "existing"
	AdvisoryIDs     []string
	Projects        []string
	Findings        []model.Finding
}

// ProjectGroup aggregates findings affecting a single project path.
type ProjectGroup struct {
	ProjectPath  string
	Counts       model.SeverityCounts
	FindingCount int
	PackageCount int
	MaxSeverity  model.SeverityLevel
	MaxRawScore  *float64
	Findings     []model.Finding
}

// GroupFindingsByPackage collapses findings by (ecosystem, package, resolvedVersion) and computes
// the minimum single upgrade target version that satisfies all fixable advisories for each package.
func GroupFindingsByPackage(findings []model.Finding, sortMode string) []PackageGroup {
	type pkgKey struct {
		eco  model.Ecosystem
		name string
		ver  string
	}
	groups := make(map[pkgKey]*PackageGroup)
	projSets := make(map[pkgKey]map[string]bool)

	for _, f := range findings {
		k := pkgKey{eco: f.Package.Ecosystem, name: f.Package.Name, ver: f.Package.ResolvedVersion}
		g, ok := groups[k]
		if !ok {
			g = &PackageGroup{
				Ecosystem:       f.Package.Ecosystem,
				Name:            f.Package.Name,
				ResolvedVersion: f.Package.ResolvedVersion,
				LocalAlias:      f.Package.LocalAlias,
				License:         f.Package.License,
				LicenseTier:     f.Package.LicenseTier,
				Relationship:    f.DependencyContext.Relationship,
				IsDev:           f.DependencyContext.IsDev,
				IsOptional:      f.DependencyContext.IsOptional,
				MaxSeverity:     f.Severity.Normalized,
				MaxRawScore:     f.Severity.RawScore,
			}
			groups[k] = g
			projSets[k] = make(map[string]bool)
		}

		g.Findings = append(g.Findings, f)
		g.AdvisoryCount++
		g.AdvisoryIDs = append(g.AdvisoryIDs, f.Advisory.ID)

		if f.Package.LocalAlias != "" && g.LocalAlias == "" {
			g.LocalAlias = f.Package.LocalAlias
		}
		if f.Package.License != "" && g.License == "" {
			g.License = f.Package.License
			g.LicenseTier = f.Package.LicenseTier
		}
		if f.DependencyContext.Relationship == model.DepDirect {
			g.Relationship = model.DepDirect
		}
		if f.DependencyContext.IsDev != nil && !*f.DependencyContext.IsDev {
			g.IsDev = model.BoolPtr(false)
		}
		if f.DependencyContext.IsOptional != nil && !*f.DependencyContext.IsOptional {
			g.IsOptional = model.BoolPtr(false)
		}

		if model.SeverityRank(f.Severity.Normalized) > model.SeverityRank(g.MaxSeverity) {
			g.MaxSeverity = f.Severity.Normalized
			g.MaxRawScore = f.Severity.RawScore
		} else if model.SeverityRank(f.Severity.Normalized) == model.SeverityRank(g.MaxSeverity) {
			if f.Severity.RawScore != nil && (g.MaxRawScore == nil || *f.Severity.RawScore > *g.MaxRawScore) {
				g.MaxRawScore = f.Severity.RawScore
			}
		}

		switch f.Severity.Normalized {
		case model.SeverityCritical:
			g.Counts.Critical++
		case model.SeverityHigh:
			g.Counts.High++
		case model.SeverityMedium:
			g.Counts.Medium++
		case model.SeverityLow:
			g.Counts.Low++
		default:
			g.Counts.Unknown++
		}

		if f.IsFixable {
			g.FixableCount++
			if f.RecommendedFix != "" {
				if g.TargetFix == "" || engine.CompareVersions(f.RecommendedFix, g.TargetFix) > 0 {
					g.TargetFix = f.RecommendedFix
				}
			}
		}
		if f.ThreatIntel != nil {
			if f.ThreatIntel.KnownExploited {
				g.HasKEV = true
			}
			if f.ThreatIntel.EPSSScore != nil && (g.MaxEPSS == nil || *f.ThreatIntel.EPSSScore > *g.MaxEPSS) {
				sc := *f.ThreatIntel.EPSSScore
				g.MaxEPSS = &sc
			}
		}

		for _, loc := range f.Locations {
			projSets[k][loc.ProjectPath] = true
		}
		if len(f.DependencyPath) > 0 {
			if len(g.DependencyPath) == 0 || len(f.DependencyPath) < len(g.DependencyPath) {
				g.DependencyPath = append([]string(nil), f.DependencyPath...)
			}
		}
		if f.BaselineStatus == "new" {
			g.BaselineStatus = "new"
		} else if f.BaselineStatus == "existing" && g.BaselineStatus == "" {
			g.BaselineStatus = "existing"
		}
	}

	out := make([]PackageGroup, 0, len(groups))
	for k, g := range groups {
		sort.Strings(g.AdvisoryIDs)
		projs := make([]string, 0, len(projSets[k]))
		for p := range projSets[k] {
			projs = append(projs, p)
		}
		sort.Strings(projs)
		g.Projects = projs
		out = append(out, *g)
	}

	mode := strings.ToLower(strings.TrimSpace(sortMode))
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		switch mode {
		case "epss":
			if a.HasKEV != b.HasKEV {
				return a.HasKEV
			}
			ae, be := scoreOrNeg(a.MaxEPSS), scoreOrNeg(b.MaxEPSS)
			if ae != be {
				return ae > be
			}
		case "count":
			if a.AdvisoryCount != b.AdvisoryCount {
				return a.AdvisoryCount > b.AdvisoryCount
			}
		case "package":
			if a.Ecosystem != b.Ecosystem {
				return a.Ecosystem < b.Ecosystem
			}
			if a.Name != b.Name {
				return a.Name < b.Name
			}
			return engine.CompareVersions(a.ResolvedVersion, b.ResolvedVersion) < 0
		}
		ra, rb := model.SeverityRank(a.MaxSeverity), model.SeverityRank(b.MaxSeverity)
		if ra != rb {
			return ra > rb
		}
		sa, sb := scoreOrNeg(a.MaxRawScore), scoreOrNeg(b.MaxRawScore)
		if sa != sb {
			return sa > sb
		}
		if a.AdvisoryCount != b.AdvisoryCount {
			return a.AdvisoryCount > b.AdvisoryCount
		}
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return engine.CompareVersions(a.ResolvedVersion, b.ResolvedVersion) < 0
	})
	return out
}

// GroupFindingsByProject groups findings under each affected project path.
func GroupFindingsByProject(findings []model.Finding, sortMode string) []ProjectGroup {
	groups := make(map[string]*ProjectGroup)
	pkgSets := make(map[string]map[string]bool)

	for _, f := range findings {
		seenProj := make(map[string]bool)
		for _, loc := range f.Locations {
			if seenProj[loc.ProjectPath] {
				continue
			}
			seenProj[loc.ProjectPath] = true

			g, ok := groups[loc.ProjectPath]
			if !ok {
				g = &ProjectGroup{
					ProjectPath: loc.ProjectPath,
					MaxSeverity: f.Severity.Normalized,
					MaxRawScore: f.Severity.RawScore,
				}
				groups[loc.ProjectPath] = g
				pkgSets[loc.ProjectPath] = make(map[string]bool)
			}
			g.Findings = append(g.Findings, f)
			g.FindingCount++
			pkgSets[loc.ProjectPath][string(f.Package.Ecosystem)+":"+f.Package.Name+"@"+f.Package.ResolvedVersion] = true

			if model.SeverityRank(f.Severity.Normalized) > model.SeverityRank(g.MaxSeverity) {
				g.MaxSeverity = f.Severity.Normalized
				g.MaxRawScore = f.Severity.RawScore
			} else if model.SeverityRank(f.Severity.Normalized) == model.SeverityRank(g.MaxSeverity) {
				if f.Severity.RawScore != nil && (g.MaxRawScore == nil || *f.Severity.RawScore > *g.MaxRawScore) {
					g.MaxRawScore = f.Severity.RawScore
				}
			}

			switch f.Severity.Normalized {
			case model.SeverityCritical:
				g.Counts.Critical++
			case model.SeverityHigh:
				g.Counts.High++
			case model.SeverityMedium:
				g.Counts.Medium++
			case model.SeverityLow:
				g.Counts.Low++
			default:
				g.Counts.Unknown++
			}
		}
	}

	out := make([]ProjectGroup, 0, len(groups))
	for p, g := range groups {
		g.PackageCount = len(pkgSets[p])
		out = append(out, *g)
	}

	mode := strings.ToLower(strings.TrimSpace(sortMode))
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if mode == "count" && a.FindingCount != b.FindingCount {
			return a.FindingCount > b.FindingCount
		}
		ra, rb := model.SeverityRank(a.MaxSeverity), model.SeverityRank(b.MaxSeverity)
		if ra != rb {
			return ra > rb
		}
		if a.FindingCount != b.FindingCount {
			return a.FindingCount > b.FindingCount
		}
		return a.ProjectPath < b.ProjectPath
	})
	return out
}

func scoreOrNeg(p *float64) float64 {
	if p == nil {
		return -1
	}
	return *p
}

func formatSeverityChips(c model.SeverityCounts) string {
	var parts []string
	if c.Critical > 0 {
		parts = append(parts, fmt.Sprintf("%dC", c.Critical))
	}
	if c.High > 0 {
		parts = append(parts, fmt.Sprintf("%dH", c.High))
	}
	if c.Medium > 0 {
		parts = append(parts, fmt.Sprintf("%dM", c.Medium))
	}
	if c.Low > 0 {
		parts = append(parts, fmt.Sprintf("%dL", c.Low))
	}
	if c.Unknown > 0 {
		parts = append(parts, fmt.Sprintf("%dU", c.Unknown))
	}
	if len(parts) == 0 {
		return "0"
	}
	return strings.Join(parts, " ")
}

func formatContextBadge(rel model.DependencyContext, isDev, isOptional *bool) string {
	parts := []string{string(rel)}
	if isDev != nil && *isDev {
		parts = append(parts, "dev")
	}
	if isOptional != nil && *isOptional {
		parts = append(parts, "opt")
	}
	return strings.Join(parts, ",")
}

func truncateText(s string, maxLen int) string {
	if maxLen <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return string(runes[:maxLen])
	}
	return string(runes[:maxLen-3]) + "..."
}

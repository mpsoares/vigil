package render

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"sort"
	"strings"

	"github.com/mpsoares/vigil/internal/model"
)

type cdxBOM struct {
	BOMFormat    string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	Version      int             `json:"version"`
	Metadata     cdxMetadata     `json:"metadata"`
	Components   []cdxComponent  `json:"components"`
	Dependencies []cdxDependency `json:"dependencies"`
}

type cdxMetadata struct {
	Timestamp string        `json:"timestamp"`
	Tools     cdxTools      `json:"tools"`
	Component *cdxComponent `json:"component,omitempty"`
}

type cdxTools struct {
	Components []cdxToolComponent `json:"components"`
}

type cdxToolComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type cdxComponent struct {
	Type       string             `json:"type"`
	BOMRef     string             `json:"bom-ref"`
	Name       string             `json:"name"`
	Version    string             `json:"version,omitempty"`
	PURL       string             `json:"purl,omitempty"`
	Scope      string             `json:"scope,omitempty"`
	Licenses   []cdxLicenseChoice `json:"licenses,omitempty"`
	Properties []cdxProperty      `json:"properties,omitempty"`
}

type cdxLicenseChoice struct {
	Expression string      `json:"expression,omitempty"`
	License    *cdxLicense `json:"license,omitempty"`
}

type cdxLicense struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

// BuildPURL constructs a spec-compliant Package URL (purl) for NuGet and npm packages.
func BuildPURL(eco model.Ecosystem, name, version string) string {
	verEsc := url.PathEscape(strings.TrimSpace(version))
	switch eco {
	case model.EcosystemNuGet:
		return fmt.Sprintf("pkg:nuget/%s@%s", url.PathEscape(strings.TrimSpace(name)), verEsc)
	case model.EcosystemNPM:
		trimmed := strings.TrimSpace(name)
		if strings.HasPrefix(trimmed, "@") {
			if slash := strings.IndexByte(trimmed, '/'); slash > 1 && slash < len(trimmed)-1 {
				scope := trimmed[1:slash]
				pkg := trimmed[slash+1:]
				return fmt.Sprintf("pkg:npm/%%40%s/%s@%s", url.PathEscape(scope), url.PathEscape(pkg), verEsc)
			}
		}
		return fmt.Sprintf("pkg:npm/%s@%s", url.PathEscape(trimmed), verEsc)
	default:
		ecoStr := string(eco)
		if strings.HasPrefix(strings.ToLower(ecoStr), "debian") {
			return fmt.Sprintf("pkg:deb/debian/%s@%s", url.PathEscape(strings.TrimSpace(name)), verEsc)
		}
		if strings.HasPrefix(strings.ToLower(ecoStr), "alpine") {
			return fmt.Sprintf("pkg:apk/alpine/%s@%s", url.PathEscape(strings.TrimSpace(name)), verEsc)
		}
		return fmt.Sprintf("pkg:generic/%s@%s", url.PathEscape(strings.TrimSpace(name)), verEsc)
	}
}

// FormatCycloneDX serializes all resolved package occurrences (direct and transitive)
// as a deterministic CycloneDX 1.5 JSON SBOM using only standard encoding/json.
func FormatCycloneDX(report model.AssessmentReport, occurrences []model.PackageOccurrence) ([]byte, error) {
	rootName := path.Base(strings.ReplaceAll(strings.TrimSpace(report.Metadata.TargetPath), "\\", "/"))
	if rootName == "" || rootName == "." || rootName == "/" {
		rootName = "project"
	}

	type compAgg struct {
		eco         model.Ecosystem
		name        string
		version     string
		purl        string
		direct      bool
		allOpt      bool
		hasOpt      bool
		allDev      bool
		hasDev      bool
		license     string
		licenseTier string
		childSet    map[string]bool
	}

	byRef := make(map[string]*compAgg)
	// Lookup table from (eco, lowerName@version) -> bom-ref so dependency edges resolve accurately.
	refLookup := make(map[string]string)

	for _, occ := range occurrences {
		purl := BuildPURL(occ.Ecosystem, occ.Name, occ.ResolvedVersion)
		agg, ok := byRef[purl]
		if !ok {
			agg = &compAgg{
				eco:      occ.Ecosystem,
				name:     occ.Name,
				version:  occ.ResolvedVersion,
				purl:     purl,
				allOpt:   true,
				allDev:   true,
				childSet: make(map[string]bool),
			}
			byRef[purl] = agg
		}
		if occ.DependencyContext == model.DepDirect {
			agg.direct = true
		}
		if occ.IsOptional != nil {
			agg.hasOpt = true
			if !*occ.IsOptional {
				agg.allOpt = false
			}
		} else {
			agg.allOpt = false
		}
		if occ.IsDev != nil {
			agg.hasDev = true
			if !*occ.IsDev {
				agg.allDev = false
			}
		} else {
			agg.allDev = false
		}
		if agg.license == "" && strings.TrimSpace(occ.License) != "" {
			agg.license = strings.TrimSpace(occ.License)
		}
		if agg.licenseTier == "" && strings.TrimSpace(occ.LicenseTier) != "" {
			agg.licenseTier = strings.TrimSpace(occ.LicenseTier)
		}

		key := string(occ.Ecosystem) + "|" + strings.ToLower(occ.Name) + "@" + occ.ResolvedVersion
		refLookup[key] = purl
		for _, dep := range occ.Dependencies {
			agg.childSet[dep] = true
		}
	}

	refs := make([]string, 0, len(byRef))
	for r := range byRef {
		refs = append(refs, r)
	}
	sort.Strings(refs)

	components := make([]cdxComponent, 0, len(refs))
	rootDepends := make([]string, 0)
	dependencies := make([]cdxDependency, 0, len(refs)+1)

	for _, ref := range refs {
		agg := byRef[ref]
		scope := "required"
		if agg.hasOpt && agg.allOpt {
			scope = "optional"
		}
		rel := "transitive"
		if agg.direct {
			rel = "direct"
			rootDepends = append(rootDepends, ref)
		}
		props := []cdxProperty{
			{Name: "vigil:ecosystem", Value: string(agg.eco)},
			{Name: "vigil:relationship", Value: rel},
		}
		if agg.hasDev {
			props = append(props, cdxProperty{Name: "vigil:dev", Value: fmt.Sprintf("%t", agg.allDev)})
		}
		if agg.licenseTier != "" {
			props = append(props, cdxProperty{Name: "vigil:licenseTier", Value: agg.licenseTier})
		}

		var licenses []cdxLicenseChoice
		if agg.license != "" && !strings.EqualFold(agg.license, "UNKNOWN") {
			if strings.Contains(agg.license, " ") || strings.Contains(agg.license, "(") {
				licenses = []cdxLicenseChoice{{Expression: agg.license}}
			} else {
				licenses = []cdxLicenseChoice{{License: &cdxLicense{ID: agg.license}}}
			}
		}

		components = append(components, cdxComponent{
			Type:       "library",
			BOMRef:     ref,
			Name:       agg.name,
			Version:    agg.version,
			PURL:       agg.purl,
			Scope:      scope,
			Licenses:   licenses,
			Properties: props,
		})
	}

	sort.Strings(rootDepends)
	dependencies = append(dependencies, cdxDependency{
		Ref:       "root",
		DependsOn: rootDepends,
	})

	for _, ref := range refs {
		agg := byRef[ref]
		depRefsSet := make(map[string]bool)
		for childCoord := range agg.childSet {
			atIdx := strings.LastIndexByte(childCoord, '@')
			if atIdx <= 0 || atIdx == len(childCoord)-1 {
				continue
			}
			cName := childCoord[:atIdx]
			cVer := childCoord[atIdx+1:]
			lk := string(agg.eco) + "|" + strings.ToLower(cName) + "@" + cVer
			if childRef, ok := refLookup[lk]; ok && childRef != ref {
				depRefsSet[childRef] = true
			}
		}
		depRefs := make([]string, 0, len(depRefsSet))
		for dr := range depRefsSet {
			depRefs = append(depRefs, dr)
		}
		sort.Strings(depRefs)
		dependencies = append(dependencies, cdxDependency{
			Ref:       ref,
			DependsOn: depRefs,
		})
	}

	bom := cdxBOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.5",
		Version:     1,
		Metadata: cdxMetadata{
			Timestamp: report.Metadata.ScanTimestamp,
			Tools: cdxTools{
				Components: []cdxToolComponent{{
					Type:    "application",
					Name:    "vigil",
					Version: report.Metadata.ToolVersion,
				}},
			},
			Component: &cdxComponent{
				Type:   "application",
				BOMRef: "root",
				Name:   rootName,
			},
		},
		Components:   components,
		Dependencies: dependencies,
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(bom); err != nil {
		return nil, fmt.Errorf("encode CycloneDX JSON: %w", err)
	}
	return buf.Bytes(), nil
}

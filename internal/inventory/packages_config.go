package inventory

import (
	"encoding/xml"
	"fmt"
	"sort"
	"strings"

	"github.com/mpsoares/vigil/internal/model"
)

type xmlPackagesConfig struct {
	XMLName  xml.Name                 `xml:"packages"`
	Packages []xmlPackagesConfigEntry `xml:"package"`
}

type xmlPackagesConfigEntry struct {
	ID                    string `xml:"id,attr"`
	Version               string `xml:"version,attr"`
	TargetFramework       string `xml:"targetFramework,attr"`
	DevelopmentDependency string `xml:"developmentDependency,attr"`
}

// ParsePackagesConfig parses a legacy NuGet packages.config XML inventory file.
func ParsePackagesConfig(configPath, projectDisplayPath, inventoryDisplayPath string) (NuGetParseResult, error) {
	raw, hash, err := ReadFileWithHash(configPath)
	if err != nil {
		return NuGetParseResult{}, fmt.Errorf("read %s: %w", configPath, err)
	}

	var parsed xmlPackagesConfig
	if err := xml.Unmarshal(stripUTF8BOM(raw), &parsed); err != nil {
		return NuGetParseResult{}, fmt.Errorf("malformed packages.config (%s): %w", inventoryDisplayPath, err)
	}

	res := NuGetParseResult{
		InventoryFile: model.InventoryFile{
			Path:      inventoryDisplayPath,
			SHA256:    hash,
			Kind:      "packages.config",
			Ecosystem: model.EcosystemNuGet,
		},
		Occurrences: []model.PackageOccurrence{},
		Unresolved:  []model.UnresolvedItem{},
	}

	for _, entry := range parsed.Packages {
		id := strings.TrimSpace(entry.ID)
		ver := NormalizeNuGetVersion(entry.Version)
		if id == "" || ver == "" {
			res.Unresolved = append(res.Unresolved, model.UnresolvedItem{
				ProjectPath:   projectDisplayPath,
				InventoryPath: inventoryDisplayPath,
				Ecosystem:     string(model.EcosystemNuGet),
				Name:          id,
				RawSpec:       entry.Version,
				Reason:        "missing package id or version in packages.config",
			})
			continue
		}
		ctxName := strings.TrimSpace(entry.TargetFramework)
		if ctxName == "" {
			ctxName = "packages.config"
		}
		isDev := strings.EqualFold(strings.TrimSpace(entry.DevelopmentDependency), "true")
		res.Occurrences = append(res.Occurrences, model.PackageOccurrence{
			Ecosystem:         model.EcosystemNuGet,
			Name:              id,
			ResolvedVersion:   ver,
			ProjectPath:       projectDisplayPath,
			Context:           ctxName,
			InventoryPath:     inventoryDisplayPath,
			DependencyContext: model.DepDirect,
			IsDev:             model.BoolPtr(isDev),
		})
	}

	sort.Slice(res.Occurrences, func(i, j int) bool {
		a, b := res.Occurrences[i], res.Occurrences[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.ResolvedVersion != b.ResolvedVersion {
			return a.ResolvedVersion < b.ResolvedVersion
		}
		return a.Context < b.Context
	})

	return res, nil
}

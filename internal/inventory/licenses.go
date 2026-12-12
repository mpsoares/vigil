package inventory

import (
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
)

type nuspecPackage struct {
	Metadata nuspecMetadata `xml:"metadata"`
}

type nuspecMetadata struct {
	License    *nuspecLicense `xml:"license"`
	LicenseURL string         `xml:"licenseUrl"`
}

type nuspecLicense struct {
	Type  string `xml:"type,attr"`
	Value string `xml:",chardata"`
}

// readNuGetNuspecLicense inspects local NuGet cache packageFolders for a package's .nuspec file
// without performing any network calls. Missing files return "" cleanly.
func readNuGetNuspecLicense(packageFolders []string, libPath, pkgName, resolvedVer string) string {
	if len(packageFolders) == 0 {
		return ""
	}
	lowerName := strings.ToLower(strings.TrimSpace(pkgName))
	if lowerName == "" {
		return ""
	}
	relDir := strings.TrimSpace(libPath)
	if relDir == "" && resolvedVer != "" {
		relDir = filepath.Join(lowerName, strings.ToLower(strings.TrimSpace(resolvedVer)))
	}
	if relDir == "" {
		return ""
	}

	for _, folder := range packageFolders {
		pkgDir := filepath.Join(folder, filepath.FromSlash(strings.ReplaceAll(relDir, "\\", "/")))
		nuspecPath := filepath.Join(pkgDir, lowerName+".nuspec")
		raw, err := os.ReadFile(nuspecPath)
		if err != nil {
			continue
		}
		var ns nuspecPackage
		if err := xml.Unmarshal(stripUTF8BOM(raw), &ns); err != nil {
			continue
		}
		if ns.Metadata.License != nil {
			val := strings.TrimSpace(ns.Metadata.License.Value)
			typ := strings.ToLower(strings.TrimSpace(ns.Metadata.License.Type))
			if typ == "file" {
				if val != "" {
					return "SEE LICENSE IN " + val
				}
				return "SEE LICENSE FILE"
			}
			if val != "" {
				return val
			}
		}
		if mapped := mapWellKnownLicenseURL(ns.Metadata.LicenseURL); mapped != "" {
			return mapped
		}
		return ""
	}
	return ""
}

func mapWellKnownLicenseURL(rawURL string) string {
	u := strings.ToLower(strings.TrimSpace(rawURL))
	if u == "" {
		return ""
	}
	// Strip query/fragment
	if idx := strings.IndexAny(u, "?#"); idx >= 0 {
		u = u[:idx]
	}
	u = strings.TrimRight(u, "/")

	switch {
	case strings.Contains(u, "licenses.nuget.org/"):
		// e.g. https://licenses.nuget.org/MIT or https://licenses.nuget.org/Apache-2.0
		idx := strings.Index(strings.ToLower(rawURL), "licenses.nuget.org/")
		if idx >= 0 {
			expr := strings.TrimSpace(rawURL[idx+len("licenses.nuget.org/"):])
			if cut := strings.IndexAny(expr, "?#/"); cut >= 0 {
				expr = expr[:cut]
			}
			if expr != "" {
				return expr
			}
		}
	case strings.Contains(u, "opensource.org/licenses/mit"), strings.HasSuffix(u, "/mit-license.php"):
		return "MIT"
	case strings.Contains(u, "apache.org/licenses/license-2.0"), strings.Contains(u, "opensource.org/licenses/apache-2.0"):
		return "Apache-2.0"
	case strings.Contains(u, "opensource.org/licenses/bsd-3-clause"):
		return "BSD-3-Clause"
	case strings.Contains(u, "opensource.org/licenses/bsd-2-clause"):
		return "BSD-2-Clause"
	case strings.Contains(u, "mozilla.org/en-us/mpl/2.0"), strings.Contains(u, "mozilla.org/mpl/2.0"):
		return "MPL-2.0"
	case strings.Contains(u, "gnu.org/licenses/lgpl-3.0"):
		return "LGPL-3.0-only"
	case strings.Contains(u, "gnu.org/licenses/lgpl-2.1"):
		return "LGPL-2.1-only"
	case strings.Contains(u, "gnu.org/licenses/gpl-3.0"):
		return "GPL-3.0-only"
	case strings.Contains(u, "gnu.org/licenses/gpl-2.0"):
		return "GPL-2.0-only"
	case strings.Contains(u, "gnu.org/licenses/agpl-3.0"):
		return "AGPL-3.0-only"
	}
	return ""
}

// extractNPMLicense decodes the "license" field from an npm package-lock.json entry,
// supporting standard SPDX strings as well as legacy {"type": "..."} objects.
func extractNPMLicense(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strings.TrimSpace(s)
	}
	var obj struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(raw, &obj); err == nil && strings.TrimSpace(obj.Type) != "" {
		return strings.TrimSpace(obj.Type)
	}
	return ""
}

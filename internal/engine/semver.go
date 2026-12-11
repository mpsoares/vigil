package engine

import "github.com/mpsoares/vigil/internal/semver"

// ParsedVersion aliases semver.Parsed for compatibility.
type ParsedVersion = semver.Parsed

// ParseVersion parses a SemVer/NuGet version string.
func ParseVersion(raw string) ParsedVersion {
	return semver.Parse(raw)
}

// CompareVersions compares two version strings using SemVer rules when both parse cleanly.
func CompareVersions(a, b string) int {
	return semver.Compare(a, b)
}

// CompareParsedVersions compares two parsed versions per SemVer 2.0.0 precedence.
func CompareParsedVersions(a, b ParsedVersion) int {
	return semver.CompareParsed(a, b)
}

// ChooseRecommendedFix selects the most actionable upgrade target from SemVer-sorted fixed versions:
// 1. Filters strictly to versions > installedVersion (when both parse as valid SemVer).
// 2. Prefers the lowest stable fix within the same Major line as installedVersion.
// 3. Otherwise prefers the lowest stable fix in a higher Major line (falling back to prerelease only if no stable fix exists).
func ChooseRecommendedFix(installed string, fixedVersions []string) string {
	if len(fixedVersions) == 0 {
		return ""
	}
	pInst := ParseVersion(installed)
	if !pInst.Valid {
		return fixedVersions[0]
	}

	var sameMajorStable, higherMajorStable, anyPrerelease []string
	for _, fv := range fixedVersions {
		pf := ParseVersion(fv)
		if !pf.Valid {
			continue
		}
		if CompareParsedVersions(pf, pInst) <= 0 {
			continue
		}
		if len(pf.Prerelease) > 0 {
			anyPrerelease = append(anyPrerelease, fv)
			continue
		}
		if pf.Major == pInst.Major {
			sameMajorStable = append(sameMajorStable, fv)
		} else {
			higherMajorStable = append(higherMajorStable, fv)
		}
	}

	if len(sameMajorStable) > 0 {
		return sameMajorStable[0]
	}
	if len(higherMajorStable) > 0 {
		return higherMajorStable[0]
	}
	if len(anyPrerelease) > 0 {
		return anyPrerelease[0]
	}
	return ""
}

package engine

import (
	"strconv"
	"strings"
)

// ParsedVersion represents a parsed SemVer / NuGet 3-or-4-part version for comparison.
type ParsedVersion struct {
	Major      int
	Minor      int
	Patch      int
	Revision   int
	Prerelease []string
	Valid      bool
}

// ParseVersion parses SemVer (e.g., 1.2.3, 1.2.3-rc.1) or NuGet 4-part versions (e.g., 1.2.3.4).
func ParseVersion(raw string) ParsedVersion {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	if s == "" {
		return ParsedVersion{}
	}
	// Strip build metadata (+...)
	if plus := strings.IndexByte(s, '+'); plus >= 0 {
		s = s[:plus]
	}
	var prerelease []string
	if dash := strings.IndexByte(s, '-'); dash >= 0 {
		pre := s[dash+1:]
		if pre != "" {
			prerelease = strings.Split(pre, ".")
		}
		s = s[:dash]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 4 {
		return ParsedVersion{}
	}
	nums := [4]int{}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return ParsedVersion{}
		}
		nums[i] = n
	}
	return ParsedVersion{
		Major:      nums[0],
		Minor:      nums[1],
		Patch:      nums[2],
		Revision:   nums[3],
		Prerelease: prerelease,
		Valid:      true,
	}
}

// CompareVersions compares two version strings using SemVer rules when both parse cleanly,
// falling back to lexicographical comparison otherwise. Returns -1, 0, or 1.
func CompareVersions(a, b string) int {
	pa := ParseVersion(a)
	pb := ParseVersion(b)
	if !pa.Valid || !pb.Valid {
		switch {
		case a < b:
			return -1
		case a > b:
			return 1
		default:
			return 0
		}
	}
	return CompareParsedVersions(pa, pb)
}

// CompareParsedVersions compares two parsed SemVer/NuGet versions per SemVer 2.0.0 precedence.
func CompareParsedVersions(a, b ParsedVersion) int {
	if a.Major != b.Major {
		return cmpInt(a.Major, b.Major)
	}
	if a.Minor != b.Minor {
		return cmpInt(a.Minor, b.Minor)
	}
	if a.Patch != b.Patch {
		return cmpInt(a.Patch, b.Patch)
	}
	if a.Revision != b.Revision {
		return cmpInt(a.Revision, b.Revision)
	}

	// No prerelease has higher precedence than a prerelease
	aPre := len(a.Prerelease) > 0
	bPre := len(b.Prerelease) > 0
	if !aPre && !bPre {
		return 0
	}
	if !aPre && bPre {
		return 1
	}
	if aPre && !bPre {
		return -1
	}

	n := len(a.Prerelease)
	if len(b.Prerelease) < n {
		n = len(b.Prerelease)
	}
	for i := 0; i < n; i++ {
		ai, aErr := strconv.Atoi(a.Prerelease[i])
		bi, bErr := strconv.Atoi(b.Prerelease[i])
		switch {
		case aErr == nil && bErr == nil:
			if ai != bi {
				return cmpInt(ai, bi)
			}
		case aErr == nil && bErr != nil:
			// Numeric identifiers always have lower precedence than non-numeric
			return -1
		case aErr != nil && bErr == nil:
			return 1
		default:
			if a.Prerelease[i] != b.Prerelease[i] {
				if a.Prerelease[i] < b.Prerelease[i] {
					return -1
				}
				return 1
			}
		}
	}
	return cmpInt(len(a.Prerelease), len(b.Prerelease))
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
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

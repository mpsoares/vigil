package semver

import (
	"strconv"
	"strings"
)

// Parsed represents a parsed SemVer / NuGet 3-or-4-part version for comparison.
type Parsed struct {
	Major      int
	Minor      int
	Patch      int
	Revision   int
	Prerelease []string
	Valid      bool
}

// Parse parses SemVer (e.g., 1.2.3, 1.2.3-rc.1) or NuGet 4-part versions (e.g., 1.2.3.4).
func Parse(raw string) Parsed {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	if s == "" {
		return Parsed{}
	}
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
	if len(parts) < 1 || len(parts) > 4 {
		return Parsed{}
	}
	// Single-part "0" is common in OSV introduced:"0"
	nums := [4]int{}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return Parsed{}
		}
		nums[i] = n
	}
	return Parsed{
		Major:      nums[0],
		Minor:      nums[1],
		Patch:      nums[2],
		Revision:   nums[3],
		Prerelease: prerelease,
		Valid:      true,
	}
}

// Compare compares two version strings using SemVer rules when both parse cleanly,
// falling back to lexicographical comparison otherwise. Returns -1, 0, or 1.
func Compare(a, b string) int {
	pa := Parse(a)
	pb := Parse(b)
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
	return CompareParsed(pa, pb)
}

// CompareParsed compares two parsed SemVer/NuGet versions per SemVer 2.0.0 precedence.
func CompareParsed(a, b Parsed) int {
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

// MatchesGHSAVersionRange evaluates comma-separated GHSA constraint expressions such as
// ">= 1.0.0, < 1.2.3", "<= 4.17.20", "= 2.0.0", or "< 3.0.0".
func MatchesGHSAVersionRange(version, rangeExpr string) bool {
	expr := strings.TrimSpace(rangeExpr)
	if expr == "" {
		return true
	}
	pv := Parse(version)
	if !pv.Valid {
		return false
	}
	clauses := strings.Split(expr, ",")
	for _, rawClause := range clauses {
		clause := strings.TrimSpace(rawClause)
		if clause == "" {
			continue
		}
		var op, target string
		switch {
		case strings.HasPrefix(clause, ">="):
			op = ">="
			target = strings.TrimSpace(clause[2:])
		case strings.HasPrefix(clause, "<="):
			op = "<="
			target = strings.TrimSpace(clause[2:])
		case strings.HasPrefix(clause, ">"):
			op = ">"
			target = strings.TrimSpace(clause[1:])
		case strings.HasPrefix(clause, "<"):
			op = "<"
			target = strings.TrimSpace(clause[1:])
		case strings.HasPrefix(clause, "="):
			op = "="
			target = strings.TrimSpace(clause[1:])
		default:
			op = "="
			target = clause
		}
		pt := Parse(target)
		if !pt.Valid {
			return false
		}
		cmp := CompareParsed(pv, pt)
		switch op {
		case ">=":
			if cmp < 0 {
				return false
			}
		case "<=":
			if cmp > 0 {
				return false
			}
		case ">":
			if cmp <= 0 {
				return false
			}
		case "<":
			if cmp >= 0 {
				return false
			}
		case "=":
			if cmp != 0 {
				return false
			}
		}
	}
	return true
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

// ClassifyUpgrade determines whether upgrading from installed to target is a
// "patch", "minor", or "major" SemVer jump (or "" if indeterminate/not an upgrade).
func ClassifyUpgrade(installed, target string) string {
	pi := Parse(installed)
	pt := Parse(target)
	if !pi.Valid || !pt.Valid {
		return ""
	}
	if CompareParsed(pt, pi) <= 0 {
		return ""
	}
	if pt.Major > pi.Major {
		return "major"
	}
	if pt.Minor > pi.Minor {
		return "minor"
	}
	return "patch"
}

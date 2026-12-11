package glob

import (
	"path"
	"strings"
)

// NormalizePath converts both Windows and POSIX path separators to forward slashes
// and strips leading "./", behaving identically across operating systems.
func NormalizePath(p string) string {
	n := strings.ReplaceAll(p, "\\", "/")
	n = path.Clean(n)
	n = strings.TrimPrefix(n, "./")
	if n == "." {
		return ""
	}
	return n
}

// MatchPath checks whether relPath matches a glob pattern supporting *, ?, and ** across path segments.
// Both pattern and relPath are normalized to forward slashes.
func MatchPath(pattern, relPath string) bool {
	p := NormalizePath(pattern)
	s := NormalizePath(relPath)
	if p == "" {
		return false
	}
	pSegs := strings.Split(p, "/")
	sSegs := strings.Split(s, "/")
	return matchSegments(pSegs, sSegs, false)
}

// MatchPackage checks whether pkgName matches a glob pattern supporting * and ?.
// When caseInsensitive is true (e.g., NuGet), comparison is ASCII case-insensitive.
func MatchPackage(pattern, pkgName string, caseInsensitive bool) bool {
	if caseInsensitive {
		pattern = strings.ToLower(pattern)
		pkgName = strings.ToLower(pkgName)
	}
	return matchWildcard(pattern, pkgName)
}

func matchSegments(pSegs, sSegs []string, caseInsensitive bool) bool {
	type key struct{ pi, si int }
	memo := make(map[key]bool)
	var rec func(pi, si int) bool
	rec = func(pi, si int) bool {
		if pi == len(pSegs) && si == len(sSegs) {
			return true
		}
		if pi == len(pSegs) {
			return false
		}
		k := key{pi, si}
		if v, ok := memo[k]; ok {
			return v
		}
		var res bool
		if pSegs[pi] == "**" {
			// ** matches zero segments or consumes one segment and stays on **
			res = rec(pi+1, si) || (si < len(sSegs) && rec(pi, si+1))
		} else if si < len(sSegs) {
			p := pSegs[pi]
			s := sSegs[si]
			if caseInsensitive {
				p = strings.ToLower(p)
				s = strings.ToLower(s)
			}
			if matchWildcard(p, s) {
				res = rec(pi+1, si+1)
			}
		}
		memo[k] = res
		return res
	}
	return rec(0, 0)
}

// matchWildcard matches a single path segment or package name with * and ?.
func matchWildcard(pattern, str string) bool {
	p := []rune(pattern)
	s := []rune(str)
	pi, si := 0, 0
	starIdx, matchIdx := -1, 0

	for si < len(s) {
		if pi < len(p) && (p[pi] == '?' || p[pi] == s[si]) {
			pi++
			si++
		} else if pi < len(p) && p[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

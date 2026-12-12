package semver

import "testing"

func TestParseAndCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0.0", "1.0.0", 0},
		{"v1.2.3+build.1", "1.2.3", 0},
		{"1.2.3", "1.2.4", -1},
		{"2.0.0", "1.9.9", 1},
		{"1.0.0-alpha", "1.0.0", -1},
		{"1.0.0-alpha.1", "1.0.0-alpha.2", -1},
		{"1.0.0-1", "1.0.0-alpha", -1},
		{"1.0.0-alpha", "1.0.0-alpha.1", -1},
		{"1.2.3.4", "1.2.3.5", -1},
		{"not-semver-a", "not-semver-b", -1},
	}
	for _, tc := range cases {
		if got := Compare(tc.a, tc.b); got != tc.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}

	if p := Parse(""); p.Valid {
		t.Errorf("expected empty version invalid")
	}
	if p := Parse("1.2.3.4.5"); p.Valid {
		t.Errorf("expected 5-part version invalid")
	}
	if p := Parse("1.bad.3"); p.Valid {
		t.Errorf("expected non-numeric version invalid")
	}
}

func TestMatchesGHSAVersionRange(t *testing.T) {
	cases := []struct {
		ver  string
		expr string
		want bool
	}{
		{"1.1.0", ">= 1.0.0, < 1.2.0", true},
		{"1.2.0", ">= 1.0.0, < 1.2.0", false},
		{"4.17.20", "<= 4.17.20", true},
		{"4.17.21", "<= 4.17.20", false},
		{"2.0.0", "= 2.0.0", true},
		{"2.0.1", "2.0.0", false},
		{"2.0.1", "> 2.0.0", true},
		{"1.0.0", "", true},
		{"invalid", ">= 1.0.0", false},
		{"1.0.0", ">= badver", false},
	}
	for _, tc := range cases {
		if got := MatchesGHSAVersionRange(tc.ver, tc.expr); got != tc.want {
			t.Errorf("MatchesGHSAVersionRange(%q, %q) = %v, want %v", tc.ver, tc.expr, got, tc.want)
		}
	}
}

func TestClassifyUpgrade(t *testing.T) {
	cases := []struct {
		cur, fix, want string
	}{
		{"1.2.3", "1.2.4", "patch"},
		{"1.2.3", "1.3.0", "minor"},
		{"1.2.3", "2.0.0", "major"},
		{"1.2.3", "", ""},
		{"1.2.3", "1.2.3", ""},
		{"bad", "1.2.3", ""},
	}
	for _, tc := range cases {
		if got := ClassifyUpgrade(tc.cur, tc.fix); got != tc.want {
			t.Errorf("ClassifyUpgrade(%q, %q) = %q, want %q", tc.cur, tc.fix, got, tc.want)
		}
	}
}

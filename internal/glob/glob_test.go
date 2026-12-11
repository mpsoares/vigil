package glob

import "testing"

func TestMatchPath(t *testing.T) {
	cases := []struct {
		pat  string
		path string
		want bool
	}{
		{"samples/**", "samples/app/App.csproj", true},
		{"samples/**", "samples/App.csproj", true},
		{"**/fixtures/**", "a/b/fixtures/c/package.json", true},
		{"**/fixtures/**", "fixtures/package.json", true},
		{"*.csproj", "App.csproj", true},
		{"*.csproj", "sub/App.csproj", false},
		{"**/*.csproj", "sub/App.csproj", true},
		{"**/*.csproj", "App.csproj", true},
		{"src/?pp/package.json", "src/app/package.json", true},
		{"vendor\\**", "vendor/lib/package.json", true},
		{"vendor\\**", "vendor\\lib\\package.json", true},
		{"other/**", "src/app/package.json", false},
	}
	for _, tc := range cases {
		if got := MatchPath(tc.pat, tc.path); got != tc.want {
			t.Errorf("MatchPath(%q, %q) = %v, want %v", tc.pat, tc.path, got, tc.want)
		}
	}
}

func TestMatchPackage(t *testing.T) {
	if !MatchPackage("Newtonsoft.*", "newtonsoft.json", true) {
		t.Errorf("expected case-insensitive NuGet match")
	}
	if MatchPackage("Newtonsoft.*", "newtonsoft.json", false) {
		t.Errorf("expected case-sensitive npm mismatch")
	}
	if !MatchPackage("@scope/*", "@scope/pkg-a", false) {
		t.Errorf("expected scoped package wildcard match")
	}
	if !MatchPackage("lodash", "lodash", false) {
		t.Errorf("expected exact match")
	}
}

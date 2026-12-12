package reachability

import (
	"bytes"
	"debug/pe"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/mpsoares/vigil/internal/inventory"
	"github.com/mpsoares/vigil/internal/model"
)

const (
	StatusImported       = "imported"
	StatusTransitiveOnly = "transitive-only"
	StatusUnusedDirect   = "unused-direct"
	StatusUnknown        = "unknown"
)

var (
	// JS/TS static import, export-from, dynamic import(), and CommonJS require()
	jsImportRe  = regexp.MustCompile(`(?m)(?:^|[;\s])(?:import|export)\s+(?:[^'"\n]*?\s+from\s+)?['"]([^'"\n]+)['"]`)
	jsRequireRe = regexp.MustCompile(`\b(?:require|import)\s*\(\s*['"]([^'"\n]+)['"]\s*\)`)

	// C# / Razor using directives
	csUsingRe = regexp.MustCompile(`(?m)^\s*(?:global\s+)?(?:@?using)\s+(?:static\s+)?(?:[A-Za-z_][A-Za-z0-9_]*\s*=\s*)?([A-Za-z_][A-Za-z0-9_.]*)\s*;?`)
)

// Analyze annotates findings with honest, static package-level import/reference reachability
// (JS/TS import graph for npm; C# using directives + compiled .NET PE metadata strings for NuGet).
func Analyze(rootDir string, findings []model.Finding) []model.Finding {
	if len(findings) == 0 {
		return findings
	}
	if abs, err := filepath.Abs(rootDir); err == nil {
		rootDir = abs
	}
	if st, err := os.Stat(rootDir); err == nil && !st.IsDir() {
		rootDir = filepath.Dir(rootDir)
	}

	npmCache := make(map[string]*npmProjectIndex)
	nugetCache := make(map[string]*nugetProjectIndex)

	out := make([]model.Finding, len(findings))
	copy(out, findings)

	for i := range out {
		f := &out[i]
		switch f.Package.Ecosystem {
		case model.EcosystemNPM:
			f.Reachability = analyzeNPMFinding(rootDir, *f, npmCache)
		case model.EcosystemNuGet:
			f.Reachability = analyzeNuGetFinding(rootDir, *f, nugetCache)
		default:
			f.Reachability = &model.ReachabilityInfo{
				Status: StatusUnknown,
				Method: "unsupported-ecosystem",
			}
		}
	}
	return out
}

type npmProjectIndex struct {
	scannedFiles int
	imports      map[string][]string // canonical package name -> sorted file:line evidence
}

func analyzeNPMFinding(rootDir string, f model.Finding, cache map[string]*npmProjectIndex) *model.ReachabilityInfo {
	var evidence []string
	totalScanned := 0
	targetNames := []string{f.Package.Name}
	if f.Package.LocalAlias != "" {
		targetNames = append(targetNames, f.Package.LocalAlias)
	}

	for _, loc := range f.Locations {
		projDir := resolveProjectDir(rootDir, loc.ProjectPath)
		idx, ok := cache[projDir]
		if !ok {
			idx = indexNPMProject(rootDir, projDir)
			cache[projDir] = idx
		}
		totalScanned += idx.scannedFiles
		for _, tn := range targetNames {
			if hits := idx.imports[tn]; len(hits) > 0 {
				evidence = append(evidence, hits...)
			}
		}
	}

	evidence = dedupeLimit(evidence, 5)
	if len(evidence) > 0 {
		return &model.ReachabilityInfo{
			Status:   StatusImported,
			Method:   "js-ts-import-graph",
			Evidence: evidence,
		}
	}
	if totalScanned == 0 {
		return &model.ReachabilityInfo{
			Status: StatusUnknown,
			Method: "js-ts-import-graph",
		}
	}
	if f.DependencyContext.Relationship == model.DepDirect {
		return &model.ReachabilityInfo{
			Status: StatusUnusedDirect,
			Method: "js-ts-import-graph",
		}
	}
	return &model.ReachabilityInfo{
		Status: StatusTransitiveOnly,
		Method: "js-ts-import-graph",
	}
}

func indexNPMProject(rootDir, projDir string) *npmProjectIndex {
	idx := &npmProjectIndex{imports: make(map[string][]string)}
	skipDirs := map[string]bool{
		"node_modules": true, ".git": true, "dist": true, "build": true,
		".next": true, "coverage": true, "out": true, ".nuxt": true,
	}
	_ = filepath.WalkDir(projDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p != projDir && skipDirs[strings.ToLower(d.Name())] {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		switch ext {
		case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts":
		default:
			return nil
		}
		raw, rErr := os.ReadFile(p)
		if rErr != nil || len(raw) > 2*1024*1024 {
			return nil
		}
		idx.scannedFiles++
		relFile := inventory.DisplayPath(rootDir, p)
		cleaned := stripSlashComments(string(raw))
		lines := strings.Split(cleaned, "\n")
		for lineNo, line := range lines {
			for _, re := range []*regexp.Regexp{jsImportRe, jsRequireRe} {
				for _, m := range re.FindAllStringSubmatch(line, -1) {
					if len(m) < 2 {
						continue
					}
					pkg := normalizeNPMImportSpecifier(m[1])
					if pkg == "" {
						continue
					}
					idx.imports[pkg] = append(idx.imports[pkg], fmt.Sprintf("%s:%d", relFile, lineNo+1))
				}
			}
		}
		return nil
	})
	return idx
}

func normalizeNPMImportSpecifier(spec string) string {
	s := strings.TrimSpace(spec)
	if s == "" || strings.HasPrefix(s, ".") || strings.HasPrefix(s, "/") || strings.HasPrefix(s, "node:") {
		return ""
	}
	if strings.HasPrefix(s, "@") {
		parts := strings.SplitN(s, "/", 3)
		if len(parts) >= 2 {
			return parts[0] + "/" + parts[1]
		}
		return s
	}
	if slash := strings.IndexByte(s, '/'); slash > 0 {
		return s[:slash]
	}
	return s
}

type nugetProjectIndex struct {
	scannedFiles int
	usings       map[string][]string // lower namespace -> file:line
	peRefs       map[string][]string // lower assembly token -> dll path
}

func analyzeNuGetFinding(rootDir string, f model.Finding, cache map[string]*nugetProjectIndex) *model.ReachabilityInfo {
	var evidence []string
	totalScanned := 0
	pkgLower := strings.ToLower(strings.TrimSpace(f.Package.Name))

	for _, loc := range f.Locations {
		projDir := resolveProjectDir(rootDir, loc.ProjectPath)
		idx, ok := cache[projDir]
		if !ok {
			idx = indexNuGetProject(rootDir, projDir)
			cache[projDir] = idx
		}
		totalScanned += idx.scannedFiles

		for ns, hits := range idx.usings {
			if nugetNamespaceMatches(pkgLower, ns) {
				evidence = append(evidence, hits...)
			}
		}
		if hits := idx.peRefs[pkgLower]; len(hits) > 0 {
			evidence = append(evidence, hits...)
		}
	}

	evidence = dedupeLimit(evidence, 5)
	if len(evidence) > 0 {
		return &model.ReachabilityInfo{
			Status:   StatusImported,
			Method:   "csharp-using-and-pe-refs",
			Evidence: evidence,
		}
	}
	if totalScanned == 0 {
		return &model.ReachabilityInfo{
			Status: StatusUnknown,
			Method: "csharp-using-and-pe-refs",
		}
	}
	if f.DependencyContext.Relationship == model.DepDirect {
		return &model.ReachabilityInfo{
			Status: StatusUnusedDirect,
			Method: "csharp-using-and-pe-refs",
		}
	}
	return &model.ReachabilityInfo{
		Status: StatusTransitiveOnly,
		Method: "csharp-using-and-pe-refs",
	}
}

func indexNuGetProject(rootDir, projDir string) *nugetProjectIndex {
	idx := &nugetProjectIndex{
		usings: make(map[string][]string),
		peRefs: make(map[string][]string),
	}
	skipDirs := map[string]bool{".git": true, "obj": true, "node_modules": true}
	_ = filepath.WalkDir(projDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			name := strings.ToLower(d.Name())
			if p != projDir && skipDirs[name] {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		relFile := inventory.DisplayPath(rootDir, p)
		switch ext {
		case ".cs", ".razor":
			if isInsideDirSegment(p, "bin") {
				return nil
			}
			raw, rErr := os.ReadFile(p)
			if rErr != nil || len(raw) > 2*1024*1024 {
				return nil
			}
			idx.scannedFiles++
			cleaned := stripSlashComments(string(raw))
			lines := strings.Split(cleaned, "\n")
			for lineNo, line := range lines {
				for _, m := range csUsingRe.FindAllStringSubmatch(line, -1) {
					if len(m) < 2 {
						continue
					}
					ns := strings.ToLower(strings.TrimSpace(m[1]))
					if ns != "" {
						idx.usings[ns] = append(idx.usings[ns], fmt.Sprintf("%s:%d", relFile, lineNo+1))
					}
				}
			}
		case ".dll":
			// Inspect compiled .NET PE assembly metadata strings for AssemblyRef tokens (zero .NET runtime needed)
			if !isInsideDirSegment(p, "bin") {
				return nil
			}
			for _, ref := range inspectPEAssemblyRefs(p) {
				idx.peRefs[ref] = append(idx.peRefs[ref], relFile+" (PE metadata)")
			}
		}
		return nil
	})
	return idx
}

// inspectPEAssemblyRefs inspects a compiled .NET PE DLL's text/metadata section using Go stdlib debug/pe
// to extract referenced dotted assembly names (e.g., "newtonsoft.json", "serilog").
func inspectPEAssemblyRefs(dllPath string) []string {
	f, err := pe.Open(dllPath)
	if err != nil {
		return nil
	}
	defer f.Close()

	// Find .text section where CLI metadata (#Strings heap) resides in .NET assemblies.
	var refs []string
	seen := make(map[string]bool)
	for _, sec := range f.Sections {
		if sec.Name != ".text" || sec.Size == 0 || sec.Size > 8*1024*1024 {
			continue
		}
		data, err := sec.Data()
		if err != nil {
			continue
		}
		// Only inspect assemblies containing CLI metadata magic ("BSJB")
		bsjb := bytes.Index(data, []byte("BSJB"))
		if bsjb < 0 {
			continue
		}
		meta := data[bsjb:]
		// Extract null-terminated ASCII tokens matching assembly identifiers
		for _, tok := range bytes.Split(meta, []byte{0}) {
			if len(tok) < 4 || len(tok) > 120 {
				continue
			}
			if isAssemblyIdent(tok) {
				lower := strings.ToLower(string(tok))
				if !seen[lower] {
					seen[lower] = true
					refs = append(refs, lower)
				}
			}
		}
	}
	return refs
}

func isAssemblyIdent(b []byte) bool {
	for i, c := range b {
		isAlpha := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isAlpha {
			return false
		}
		if !isAlpha && !isDigit && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func nugetNamespaceMatches(pkgLower, nsLower string) bool {
	if pkgLower == nsLower {
		return true
	}
	if strings.HasPrefix(nsLower, pkgLower+".") {
		return true
	}
	// Handle packages whose root namespace is a prefix of the package ID (e.g., Serilog.Sinks.Console -> using Serilog)
	if strings.HasPrefix(pkgLower, nsLower+".") && strings.Count(nsLower, ".") >= 1 {
		return true
	}
	return false
}

func resolveProjectDir(rootDir, projectPath string) string {
	full := projectPath
	if !filepath.IsAbs(full) {
		full = filepath.Join(rootDir, filepath.FromSlash(projectPath))
	}
	if st, err := os.Stat(full); err == nil && st.IsDir() {
		return full
	}
	return filepath.Dir(full)
}

func isInsideDirSegment(p, seg string) bool {
	norm := strings.ToLower(filepath.ToSlash(p))
	return strings.Contains(norm, "/"+strings.ToLower(seg)+"/")
}

func stripSlashComments(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	inBlock := false
	inLine := false
	for i := 0; i < len(src); i++ {
		if inLine {
			if src[i] == '\n' {
				inLine = false
				b.WriteByte('\n')
			}
			continue
		}
		if inBlock {
			if src[i] == '\n' {
				b.WriteByte('\n')
			}
			if src[i] == '*' && i+1 < len(src) && src[i+1] == '/' {
				inBlock = false
				i++
			}
			continue
		}
		if src[i] == '/' && i+1 < len(src) {
			if src[i+1] == '/' {
				inLine = true
				i++
				continue
			}
			if src[i+1] == '*' {
				inBlock = true
				i++
				continue
			}
		}
		b.WriteByte(src[i])
	}
	return b.String()
}

func dedupeLimit(in []string, max int) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	if max > 0 && len(out) > max {
		out = out[:max]
	}
	return out
}

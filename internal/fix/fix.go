package fix

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/mpsoares/vigil/internal/inventory"
	"github.com/mpsoares/vigil/internal/model"
	"github.com/mpsoares/vigil/internal/render"
	"github.com/mpsoares/vigil/internal/semver"
)

// CommandRunner executes external build/git verification commands with structured argument arrays.
type CommandRunner interface {
	Run(ctx context.Context, dir, binary string, args ...string) (stdout, stderr string, err error)
}

// ExecRunner is the default production CommandRunner.
type ExecRunner struct {
	Timeout time.Duration
}

func (r ExecRunner) Run(ctx context.Context, dir, binary string, args ...string) (string, string, error) {
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, binary, args...)
	cmd.Dir = dir
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	return outBuf.String(), errBuf.String(), err
}

// Options configures `vigil apply-fix`.
type Options struct {
	RootDir           string
	DryRun            bool
	PinTransitive     bool
	Verify            bool
	RollbackOnFailure bool
	CreateBranch      string
	PackageFilter     string
	Runner            CommandRunner
	Rescan            func(context.Context) (VerificationScan, error)
}

// Change records a single package upgrade or transitive pin edit to a manifest/props file.
type Change struct {
	FilePath    string          `json:"filePath"`
	Ecosystem   model.Ecosystem `json:"ecosystem"`
	Package     string          `json:"package"`
	FromVersion string          `json:"fromVersion"`
	ToVersion   string          `json:"toVersion"`
	Action      string          `json:"action"` // update | pin-transitive
	Applied     bool            `json:"applied"`
}

// VerifyStep records the outcome of a verification command (dotnet restore / build).
type VerifyStep struct {
	Command string `json:"command"`
	Dir     string `json:"dir"`
	Success bool   `json:"success"`
	Error   string `json:"error,omitempty"`
}

// Result summarizes an apply-fix execution.
type Result struct {
	DryRun        bool         `json:"dryRun"`
	BranchCreated string       `json:"branchCreated,omitempty"`
	Changes       []Change     `json:"changes"`
	ModifiedFiles []string     `json:"modifiedFiles"`
	VerifySteps   []VerifyStep `json:"verifySteps,omitempty"`
	RolledBack    bool         `json:"rolledBack,omitempty"`
	SkippedReason []string     `json:"skipped,omitempty"`
}

// Apply computes and optionally writes remediation edits for fixable findings in report.
func Apply(ctx context.Context, report model.AssessmentReport, opts Options) (Result, error) {
	res := Result{
		DryRun:        opts.DryRun,
		Changes:       []Change{},
		ModifiedFiles: []string{},
	}
	if opts.Verify && opts.DryRun {
		return res, fmt.Errorf("--verify and --dry-run cannot be combined")
	}

	rootDir := opts.RootDir
	if rootDir == "" {
		rootDir = report.Metadata.TargetPath
	}
	if abs, err := filepath.Abs(rootDir); err == nil {
		rootDir = abs
	}
	if st, err := os.Stat(rootDir); err == nil && !st.IsDir() {
		rootDir = filepath.Dir(rootDir)
	}

	runner := opts.Runner
	if runner == nil {
		runner = ExecRunner{Timeout: 120 * time.Second}
	}

	// Group fixable findings by (ecosystem, package, resolvedVersion) picking highest recommended fix.
	pkgGroups := render.GroupFindingsByPackage(report.Findings, "cvss")

	type targetEdit struct {
		filePath   string
		eco        model.Ecosystem
		pkgName    string
		fromVer    string
		toVer      string
		isDirect   bool
		isCPMProps bool
	}

	editDedup := make(map[string]targetEdit)
	affectedNuGetProjects := make(map[string]bool)

	for _, g := range pkgGroups {
		if g.TargetFix == "" {
			continue
		}
		if opts.PackageFilter != "" && !strings.EqualFold(g.Name, strings.TrimSpace(opts.PackageFilter)) {
			continue
		}
		isDirect := g.Relationship == model.DepDirect
		if !isDirect && !opts.PinTransitive {
			res.SkippedReason = append(res.SkippedReason, fmt.Sprintf("%s %s@%s -> %s (transitive; pass --pin-transitive to add explicit pin)", g.Ecosystem, g.Name, g.ResolvedVersion, g.TargetFix))
			continue
		}

		for _, proj := range g.Projects {
			fullProj := proj
			if !filepath.IsAbs(fullProj) {
				fullProj = filepath.Join(rootDir, filepath.FromSlash(proj))
			}

			switch g.Ecosystem {
			case model.EcosystemNuGet:
				if !strings.HasSuffix(strings.ToLower(fullProj), ".csproj") {
					continue
				}
				info, err := inventory.InspectNuGetProject(fullProj, rootDir)
				if err != nil {
					continue
				}
				affectedNuGetProjects[fullProj] = true
				targetFile := fullProj
				isCPM := false
				if info.ManagePackageVersionsCentrally && info.DirectoryPackagesPropsPath != "" {
					targetFile = info.DirectoryPackagesPropsPath
					isCPM = true
				}
				k := strings.ToLower(targetFile) + "|" + strings.ToLower(g.Name)
				if existing, ok := editDedup[k]; ok {
					if semver.Compare(g.TargetFix, existing.toVer) > 0 {
						existing.toVer = g.TargetFix
						editDedup[k] = existing
					}
					continue
				}
				editDedup[k] = targetEdit{
					filePath:   targetFile,
					eco:        model.EcosystemNuGet,
					pkgName:    g.Name,
					fromVer:    g.ResolvedVersion,
					toVer:      g.TargetFix,
					isDirect:   isDirect,
					isCPMProps: isCPM,
				}

			case model.EcosystemNPM:
				if !strings.EqualFold(filepath.Base(fullProj), "package.json") {
					continue
				}
				k := strings.ToLower(fullProj) + "|" + g.Name
				if existing, ok := editDedup[k]; ok {
					if semver.Compare(g.TargetFix, existing.toVer) > 0 {
						existing.toVer = g.TargetFix
						editDedup[k] = existing
					}
					continue
				}
				editDedup[k] = targetEdit{
					filePath: fullProj,
					eco:      model.EcosystemNPM,
					pkgName:  g.Name,
					fromVer:  g.ResolvedVersion,
					toVer:    g.TargetFix,
					isDirect: isDirect,
				}
			}
		}
	}

	// Group edits by destination file for deterministic atomic writes.
	byFile := make(map[string][]targetEdit)
	for _, ed := range editDedup {
		byFile[ed.filePath] = append(byFile[ed.filePath], ed)
	}
	filePaths := make([]string, 0, len(byFile))
	for fp := range byFile {
		filePaths = append(filePaths, fp)
	}
	sort.Strings(filePaths)

	originalContents := make(map[string][]byte)
	newContents := make(map[string][]byte)

	for _, fp := range filePaths {
		edits := byFile[fp]
		sort.Slice(edits, func(i, j int) bool {
			return strings.ToLower(edits[i].pkgName) < strings.ToLower(edits[j].pkgName)
		})

		raw, err := os.ReadFile(fp)
		if err != nil {
			return res, fmt.Errorf("read %q: %w", fp, err)
		}
		originalContents[fp] = raw
		updated := string(raw)
		fileChanged := false

		for _, ed := range edits {
			var next string
			var action string
			var changed bool
			if ed.eco == model.EcosystemNuGet {
				next, action, changed = rewriteNuGetXML(updated, ed.pkgName, ed.toVer, ed.isCPMProps, opts.PinTransitive)
			} else {
				next, action, changed, err = rewriteNPMPackageJSON(updated, ed.pkgName, ed.toVer, opts.PinTransitive)
				if err != nil {
					return res, fmt.Errorf("rewrite %q for %s: %w", fp, ed.pkgName, err)
				}
			}
			if changed {
				updated = next
				fileChanged = true
				res.Changes = append(res.Changes, Change{
					FilePath:    inventory.DisplayPath(rootDir, fp),
					Ecosystem:   ed.eco,
					Package:     ed.pkgName,
					FromVersion: ed.fromVer,
					ToVersion:   ed.toVer,
					Action:      action,
					Applied:     false,
				})
			}
		}
		if fileChanged {
			newContents[fp] = []byte(updated)
			res.ModifiedFiles = append(res.ModifiedFiles, inventory.DisplayPath(rootDir, fp))
		}
	}

	if opts.DryRun || len(newContents) == 0 {
		return res, nil
	}
	if opts.Verify {
		for _, change := range res.Changes {
			if change.Ecosystem != model.EcosystemNuGet {
				return res, fmt.Errorf("--verify is not supported for npm/Yarn/pnpm edits yet; no files were changed")
			}
		}
		if opts.Rescan == nil {
			return res, fmt.Errorf("--verify requires a post-fix scanner; no files were changed")
		}
		if len(affectedNuGetProjects) == 0 {
			return res, fmt.Errorf("--verify has no supported target projects; no files were changed")
		}
	}
	var snapshot *restoreSnapshot
	if opts.Verify && opts.RollbackOnFailure {
		var err error
		snapshot, err = captureRestoreSnapshot(rootDir, affectedNuGetProjects, filePaths)
		if err != nil {
			return res, fmt.Errorf("snapshot before verification: %w", err)
		}
	}

	// Optional git branch creation before writing files
	if branch := strings.TrimSpace(opts.CreateBranch); branch != "" {
		_, stderrOut, err := runner.Run(ctx, rootDir, "git", "checkout", "-b", branch)
		if err != nil {
			return res, fmt.Errorf("create git branch %q failed: %v (%s)", branch, err, strings.TrimSpace(stderrOut))
		}
		res.BranchCreated = branch
	}

	// Atomically write all modified files
	writtenPaths := make([]string, 0, len(newContents))
	for _, fp := range filePaths {
		data, ok := newContents[fp]
		if !ok {
			continue
		}
		if err := render.WriteFileAtomic(fp, data); err != nil {
			rollbackErr := rollbackFiles(writtenPaths, originalContents)
			res.RolledBack = rollbackErr == nil
			if res.RolledBack {
				for i := range res.Changes {
					res.Changes[i].Applied = false
				}
			}
			return res, errors.Join(fmt.Errorf("write %q: %w", fp, err), rollbackErr)
		}
		writtenPaths = append(writtenPaths, fp)
		for i := range res.Changes {
			if res.Changes[i].FilePath == inventory.DisplayPath(rootDir, fp) {
				res.Changes[i].Applied = true
			}
		}
	}

	// Verification requires restore, build, and a fresh assessment of the targets.
	if opts.Verify && len(affectedNuGetProjects) > 0 {
		projs := make([]string, 0, len(affectedNuGetProjects))
		for p := range affectedNuGetProjects {
			projs = append(projs, p)
		}
		sort.Strings(projs)

		verifyFailed := false
		for _, p := range projs {
			dir := filepath.Dir(p)
			_, rErrOut, rErr := runner.Run(ctx, dir, "dotnet", "restore", p, "--force-evaluate")
			stepR := VerifyStep{
				Command: fmt.Sprintf("dotnet restore %s --force-evaluate", filepath.Base(p)),
				Dir:     inventory.DisplayPath(rootDir, dir),
				Success: rErr == nil,
			}
			if rErr != nil {
				stepR.Error = trimErrMsg(rErr, rErrOut)
				verifyFailed = true
			}
			res.VerifySteps = append(res.VerifySteps, stepR)
			if rErr != nil {
				continue
			}

			_, bErrOut, bErr := runner.Run(ctx, dir, "dotnet", "build", p, "--no-restore")
			stepB := VerifyStep{
				Command: fmt.Sprintf("dotnet build %s --no-restore", filepath.Base(p)),
				Dir:     inventory.DisplayPath(rootDir, dir),
				Success: bErr == nil,
			}
			if bErr != nil {
				stepB.Error = trimErrMsg(bErr, bErrOut)
				verifyFailed = true
			}
			res.VerifySteps = append(res.VerifySteps, stepB)
		}
		if !verifyFailed {
			scan, err := opts.Rescan(ctx)
			if err == nil {
				err = ctx.Err()
			}
			if err == nil {
				err = verifyRemediation(rootDir, report, res.Changes, affectedNuGetProjects, scan)
			}
			step := VerifyStep{Command: "vigil scan (post-fix)", Dir: ".", Success: err == nil}
			if err != nil {
				step.Error = err.Error()
				verifyFailed = true
			}
			res.VerifySteps = append(res.VerifySteps, step)
		}

		if verifyFailed && opts.RollbackOnFailure {
			if err := snapshot.restore(); err != nil {
				return res, fmt.Errorf("verification failed; rollback incomplete: %w", err)
			}
			res.RolledBack = true
			for i := range res.Changes {
				res.Changes[i].Applied = false
			}
			return res, fmt.Errorf("verification failed; all file edits were rolled back")
		}
		if verifyFailed {
			return res, fmt.Errorf("one or more restore, build, or post-fix scan verification steps failed")
		}
	}

	return res, nil
}

func rollbackFiles(paths []string, originals map[string][]byte) error {
	var errs []error
	for _, p := range paths {
		if orig, ok := originals[p]; ok {
			if err := render.WriteFileAtomic(p, orig); err != nil {
				errs = append(errs, fmt.Errorf("restore %q: %w", p, err))
			}
		}
	}
	return errors.Join(errs...)
}

func trimErrMsg(err error, stderr string) string {
	msg := strings.TrimSpace(stderr)
	if msg == "" && err != nil {
		msg = err.Error()
	}
	if len(msg) > 300 {
		msg = msg[:300] + "..."
	}
	return msg
}

// rewriteNuGetXML updates PackageReference (csproj) or PackageVersion (Directory.Packages.props)
// in-place preserving XML comments and formatting, or appends a transitive pin when enabled.
func rewriteNuGetXML(content, pkgName, targetVer string, isCPM, allowPin bool) (string, string, bool) {
	tag := "PackageReference"
	if isCPM {
		tag = "PackageVersion"
	}

	escapedPkg := regexp.QuoteMeta(pkgName)
	// Match inline attribute form: <PackageReference Include="Pkg" Version="1.0.0" .../>
	attrRe := regexp.MustCompile(`(?i)(<` + tag + `\b[^>]*\bInclude\s*=\s*"` + escapedPkg + `"[^>]*\bVersion\s*=\s*")([^"]*)(")`)
	if attrRe.MatchString(content) {
		updated := attrRe.ReplaceAllString(content, "${1}"+targetVer+"${3}")
		return updated, "update", updated != content
	}
	// Match reversed attribute order: Version="..." before Include="Pkg"
	attrRevRe := regexp.MustCompile(`(?i)(<` + tag + `\b[^>]*\bVersion\s*=\s*")([^"]*)("[^>]*\bInclude\s*=\s*"` + escapedPkg + `")`)
	if attrRevRe.MatchString(content) {
		updated := attrRevRe.ReplaceAllString(content, "${1}"+targetVer+"${3}")
		return updated, "update", updated != content
	}
	// Match nested <Version>...</Version> element inside <PackageReference Include="Pkg">...</PackageReference>
	nestedRe := regexp.MustCompile(`(?is)(<` + tag + `\b[^>]*\bInclude\s*=\s*"` + escapedPkg + `"[^>]*>.*?<Version>)([^<]*)(</Version>)`)
	if nestedRe.MatchString(content) {
		updated := nestedRe.ReplaceAllString(content, "${1}"+targetVer+"${3}")
		return updated, "update", updated != content
	}

	if !allowPin {
		return content, "", false
	}

	// Insert transitive pin preserving line endings
	eol := "\n"
	if strings.Contains(content, "\r\n") {
		eol = "\r\n"
	}
	pinLine := fmt.Sprintf(`    <%s Include="%s" Version="%s" /> <!-- vigil transitive pin -->`, tag, pkgName, targetVer)

	// Prefer inserting before closing </ItemGroup> of an ItemGroup containing existing tag entries
	igRe := regexp.MustCompile(`(?is)(<ItemGroup\b[^>]*>.*?<` + tag + `\b.*?)([ \t]*</ItemGroup>)`)
	if loc := igRe.FindStringSubmatchIndex(content); loc != nil {
		insertAt := loc[4] // start of </ItemGroup>
		updated := content[:insertAt] + pinLine + eol + content[insertAt:]
		return updated, "pin-transitive", true
	}

	// Otherwise create a new ItemGroup before </Project>
	closeProj := regexp.MustCompile(`(?i)[ \t]*</Project>`)
	if loc := closeProj.FindStringIndex(content); loc != nil {
		block := "  <ItemGroup>" + eol + pinLine + eol + "  </ItemGroup>" + eol
		updated := content[:loc[0]] + block + content[loc[0]:]
		return updated, "pin-transitive", true
	}

	return content, "", false
}

// rewriteNPMPackageJSON updates matching package versions in dependencies/devDependencies/optionalDependencies
// or adds an npm `overrides` transitive pin when enabled.
func rewriteNPMPackageJSON(content, pkgName, targetVer string, allowPin bool) (string, string, bool, error) {
	var doc map[string]any
	if err := json.Unmarshal([]byte(content), &doc); err != nil {
		return content, "", false, err
	}

	updatedDirect := false
	for _, sec := range []string{"dependencies", "devDependencies", "optionalDependencies"} {
		m, ok := doc[sec].(map[string]any)
		if !ok {
			continue
		}
		if rawSpec, exists := m[pkgName]; exists {
			oldStr, _ := rawSpec.(string)
			prefix := ""
			if strings.HasPrefix(oldStr, "^") {
				prefix = "^"
			} else if strings.HasPrefix(oldStr, "~") {
				prefix = "~"
			}
			newSpec := prefix + targetVer
			if oldStr != newSpec {
				m[pkgName] = newSpec
				updatedDirect = true
			}
		}
	}

	action := ""
	if updatedDirect {
		action = "update"
	} else if allowPin {
		overrides, ok := doc["overrides"].(map[string]any)
		if !ok || overrides == nil {
			overrides = make(map[string]any)
			doc["overrides"] = overrides
		}
		newPin := ">=" + targetVer
		if cur, _ := overrides[pkgName].(string); cur != newPin {
			overrides[pkgName] = newPin
			action = "pin-transitive"
		}
	}

	if action == "" {
		return content, "", false, nil
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return content, "", false, err
	}
	return buf.String(), action, true, nil
}

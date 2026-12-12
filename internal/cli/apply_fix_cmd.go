package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/mpsoares/vigil/internal/fix"
	"github.com/mpsoares/vigil/internal/model"
)

// RunApplyFixCommand executes `vigil apply-fix [target] [options]`.
func RunApplyFixCommand(ctx context.Context, args []string, deps ScanDependencies, stdout, stderr io.Writer) int {
	for _, a := range args {
		if a == "--help" || a == "-h" {
			fmt.Fprint(stdout, applyFixHelpText)
			return model.ExitOK
		}
	}

	// Extract apply-fix-specific flags and pass remaining scan flags to ParseArgs.
	var scanArgs []string
	dryRun := false
	pinTransitive := false
	verify := false
	rollbackOnFail := false
	createBranch := ""
	pkgFilter := ""
	outFormat := "table"

	for i := 0; i < len(args); i++ {
		arg := args[i]
		name, val, hasEq := splitFlag(arg)
		nextVal := func() (string, error) {
			if hasEq {
				return val, nil
			}
			if i+1 >= len(args) {
				return "", fmt.Errorf("flag %s requires a value", name)
			}
			i++
			return args[i], nil
		}
		switch name {
		case "--dry-run":
			dryRun = true
		case "--pin-transitive":
			pinTransitive = true
		case "--verify":
			verify = true
		case "--rollback-on-failure":
			rollbackOnFail = true
		case "--create-branch":
			v, err := nextVal()
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return model.ExitOperationalError
			}
			createBranch = strings.TrimSpace(v)
		case "--package":
			v, err := nextVal()
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return model.ExitOperationalError
			}
			pkgFilter = strings.TrimSpace(v)
		case "--format":
			v, err := nextVal()
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return model.ExitOperationalError
			}
			v = strings.ToLower(strings.TrimSpace(v))
			if v != "table" && v != "json" {
				fmt.Fprintf(stderr, "error: invalid --format %q for apply-fix (expected table or json)\n", v)
				return model.ExitOperationalError
			}
			outFormat = v
		default:
			scanArgs = append(scanArgs, arg)
		}
	}

	opts, err := ParseArgs(append([]string{"scan"}, scanArgs...))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return model.ExitOperationalError
	}
	opts.RunTUI = false
	opts.FixableOnly = true

	verboseLog := func(format string, a ...any) {
		if opts.Verbose {
			fmt.Fprintf(stderr, "[verbose] "+format+"\n", a...)
		}
	}

	outcome := ExecuteScan(ctx, opts, deps, verboseLog)
	if outcome.TargetError != nil {
		fmt.Fprintf(stderr, "error: %v\n", outcome.TargetError)
		return model.ExitOperationalError
	}
	if outcome.Report.AssessmentStatus == model.AssessmentFailed {
		fmt.Fprintf(stderr, "error: assessment failed; aborting apply-fix\n")
		return model.ExitOperationalError
	}
	if verify && outcome.Report.AssessmentStatus != model.AssessmentComplete {
		fmt.Fprintln(stderr, "error: --verify requires a complete initial assessment; no files were changed")
		return model.ExitOperationalError
	}
	runner := deps.FixRunner
	if runner == nil {
		runner = fix.ExecRunner{Timeout: time.Duration(opts.TimeoutSeconds) * time.Second * 4}
	}
	rescan := func(scanCtx context.Context) (fix.VerificationScan, error) {
		freshOpts := opts
		freshOpts.SetFlags = make(map[string]bool, len(opts.SetFlags)+4)
		for key, value := range opts.SetFlags {
			freshOpts.SetFlags[key] = value
		}
		// Verification must read current inventories without automatically repairing
		// missing ones, and must not reuse old advisory matches or baseline gates.
		freshOpts.NoCache = true
		freshOpts.CacheDir = ""
		freshOpts.AllowRestore = false
		freshOpts.Baseline = ""
		freshOpts.FailOnNewOnly = false
		freshOpts.ConfigPath = outcome.Report.Metadata.ConfigPath
		for _, flag := range []string{"--no-cache", "--allow-restore", "--baseline", "--fail-on-new-only"} {
			freshOpts.SetFlags[flag] = true
		}
		fresh := ExecuteScan(scanCtx, freshOpts, deps, verboseLog)
		// Display filters (including fixable-only) must never hide a surviving
		// target. Suppressed findings are also checked by the verifier.
		fresh.Report.Findings = fresh.AllActiveFindings
		return fix.VerificationScan{Report: fresh.Report, Occurrences: fresh.Occurrences}, fresh.TargetError
	}

	fixRes, fixErr := fix.Apply(ctx, outcome.Report, fix.Options{
		RootDir:           outcome.Report.Metadata.TargetPath,
		DryRun:            dryRun,
		PinTransitive:     pinTransitive,
		Verify:            verify,
		RollbackOnFailure: rollbackOnFail,
		CreateBranch:      createBranch,
		PackageFilter:     pkgFilter,
		Runner:            runner,
		Rescan:            rescan,
	})

	if outFormat == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(fixRes)
	} else {
		mode := "No changes applied"
		for _, change := range fixRes.Changes {
			if change.Applied {
				mode = "Applied"
				break
			}
		}
		if dryRun {
			mode = "Dry-Run Planned"
		} else if fixRes.RolledBack {
			mode = "Rolled Back"
		} else if verify && fixErr == nil && len(fixRes.Changes) > 0 {
			mode = "Applied & Verified"
		} else if verify && fixErr != nil && mode == "Applied" {
			mode = "Applied; Verification Failed"
		}
		fmt.Fprintf(stdout, "vigil apply-fix (%s)  |  Target: %s\n", mode, outcome.Report.Metadata.TargetPath)
		if fixRes.BranchCreated != "" {
			fmt.Fprintf(stdout, "  Git Branch: %s\n", fixRes.BranchCreated)
		}
		if len(fixRes.Changes) == 0 {
			fmt.Fprintf(stdout, "  No matching manifest upgrades to apply.\n")
		} else {
			for _, ch := range fixRes.Changes {
				fmt.Fprintf(stdout, "  - [%s] %s: %s %s -> %s (%s)\n",
					ch.Action, ch.FilePath, ch.Package, ch.FromVersion, ch.ToVersion, ch.Ecosystem)
			}
		}
		for _, vs := range fixRes.VerifySteps {
			status := "PASS"
			if !vs.Success {
				status = "FAIL: " + vs.Error
			}
			fmt.Fprintf(stdout, "  Verify [%s] (%s): %s\n", vs.Command, vs.Dir, status)
		}
		if fixRes.RolledBack {
			fmt.Fprintf(stdout, "  Rolled back all file edits after verification failure.\n")
		}
		for _, sk := range fixRes.SkippedReason {
			fmt.Fprintf(stdout, "  Skipped: %s\n", sk)
		}
	}

	if fixErr != nil {
		fmt.Fprintf(stderr, "error: %v\n", fixErr)
		return model.ExitOperationalError
	}
	return model.ExitOK
}

const applyFixHelpText = `vigil apply-fix - Apply recommended security upgrades to .csproj, Directory.Packages.props, and package.json

Usage:
  vigil apply-fix [target] [options]

Apply-Fix Options:
  --dry-run                   Preview planned edits without modifying files
  --pin-transitive            Add explicit pins/overrides for fixable transitive dependencies
  --verify                    Restore/build NuGet, then require a complete post-fix scan with targets removed
                              npm/Yarn/pnpm verification is unsupported; fails before writing any edits
  --rollback-on-failure       Restore original files automatically if --verify fails
  --create-branch <name>      Create a new git branch before writing changes
  --package <name>            Restrict edits to a single package name
  --format <table|json>       Summary output format (default: table)

Also accepts standard scan scope & filter flags (e.g., --min-severity high, --quick-wins-only, --prod-only, --exclude-test-projects).
`

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/mpsoares/vigil/internal/model"
	"github.com/mpsoares/vigil/internal/org"
)

// RunOrgCommand executes `vigil org [options]` to scan multiple repositories from a local directory,
// GitHub organization, or Azure DevOps organization and generate a unified HTML dashboard + trend history.
func RunOrgCommand(ctx context.Context, args []string, deps ScanDependencies, stdout, stderr io.Writer) int {
	for _, a := range args {
		if a == "--help" || a == "-h" {
			fmt.Fprint(stdout, orgHelpText)
			return model.ExitOK
		}
	}

	orgOpts := org.Options{
		GitHubToken: strings.TrimSpace(os.Getenv("GITHUB_TOKEN")),
		ADOToken:    firstNonEmptyEnv("ADO_TOKEN", "SYSTEM_ACCESSTOKEN"),
		OutputDir:   "vigil-org-report",
		Concurrency: 4,
	}
	outFormat := "table"
	var scanArgs []string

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
		case "--repos-dir":
			v, err := nextVal()
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return model.ExitOperationalError
			}
			orgOpts.ReposDir = strings.TrimSpace(v)
		case "--repo":
			v, err := nextVal()
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return model.ExitOperationalError
			}
			orgOpts.RepoPaths = append(orgOpts.RepoPaths, strings.TrimSpace(v))
		case "--github-org":
			v, err := nextVal()
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return model.ExitOperationalError
			}
			orgOpts.GitHubOrg = strings.TrimSpace(v)
		case "--ado-org":
			v, err := nextVal()
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return model.ExitOperationalError
			}
			orgOpts.ADOOrg = strings.TrimSpace(v)
		case "--ado-project":
			v, err := nextVal()
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return model.ExitOperationalError
			}
			orgOpts.ADOProject = strings.TrimSpace(v)
		case "--include-archived":
			orgOpts.IncludeArchived = true
		case "--repo-filter":
			v, err := nextVal()
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return model.ExitOperationalError
			}
			orgOpts.RepoFilter = strings.TrimSpace(v)
		case "--output-dir":
			v, err := nextVal()
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return model.ExitOperationalError
			}
			orgOpts.OutputDir = strings.TrimSpace(v)
		case "--history-dir":
			v, err := nextVal()
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return model.ExitOperationalError
			}
			orgOpts.HistoryDir = strings.TrimSpace(v)
		case "--concurrency":
			v, err := nextVal()
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return model.ExitOperationalError
			}
			n, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil || n <= 0 {
				fmt.Fprintf(stderr, "error: invalid --concurrency %q\n", v)
				return model.ExitOperationalError
			}
			orgOpts.Concurrency = n
		case "--format":
			v, err := nextVal()
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return model.ExitOperationalError
			}
			v = strings.ToLower(strings.TrimSpace(v))
			if v != "table" && v != "json" {
				fmt.Fprintf(stderr, "error: invalid --format %q for org command (expected table or json)\n", v)
				return model.ExitOperationalError
			}
			outFormat = v
		default:
			scanArgs = append(scanArgs, arg)
		}
	}

	baseScanOpts, err := ParseArgs(append([]string{"scan"}, scanArgs...))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return model.ExitOperationalError
	}
	baseScanOpts.RunTUI = false

	verboseLog := func(format string, a ...any) {
		if baseScanOpts.Verbose {
			fmt.Fprintf(stderr, "[verbose] "+format+"\n", a...)
		}
	}

	orgOpts.Scanner = func(sctx context.Context, localDir string) (model.AssessmentReport, error) {
		repoOpts := baseScanOpts
		repoOpts.Target = localDir
		outcome := ExecuteScan(sctx, repoOpts, deps, verboseLog)
		if outcome.TargetError != nil {
			return outcome.Report, outcome.TargetError
		}
		return outcome.Report, nil
	}

	rep, err := org.Run(ctx, orgOpts)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return model.ExitOperationalError
	}

	if outFormat == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		fmt.Fprintf(stdout, "vigil org (%s)  |  Repos: %d (%d passing, %d failing, %d failed)\n",
			rep.Scope, rep.TotalRepos, rep.PassingRepos, rep.FailingRepos, rep.FailedRepos)
		fmt.Fprintf(stdout, "  Totals: CRITICAL %d | HIGH %d | MEDIUM %d | LOW %d | KEV %d | Malicious %d | License Fails %d | Avg Coverage %.1f%%\n",
			rep.TotalCritical, rep.TotalHigh, rep.TotalMedium, rep.TotalLow,
			rep.TotalKEV, rep.TotalMalicious, rep.LicenseViolations, rep.AvgCoverage)
		if rep.Delta != nil {
			fmt.Fprintf(stdout, "  Trend vs %s: Critical %+d | High %+d | Total %+d | Failing Repos %+d\n",
				rep.Delta.PreviousTimestamp, rep.Delta.DeltaCritical, rep.Delta.DeltaHigh, rep.Delta.DeltaTotal, rep.Delta.DeltaFailingRepos)
		}
		fmt.Fprintf(stdout, "  Dashboard: %s/index.html  |  Summary JSON: %s/org-summary.json\n", orgOpts.OutputDir, orgOpts.OutputDir)
	}

	if rep.FailedRepos > 0 {
		return model.ExitOperationalError
	}
	if rep.FailingRepos > 0 {
		return model.ExitPolicyFailure
	}
	return model.ExitOK
}

func firstNonEmptyEnv(names ...string) string {
	for _, n := range names {
		if v := strings.TrimSpace(os.Getenv(n)); v != "" {
			return v
		}
	}
	return ""
}

const orgHelpText = `vigil org - Scan multiple repositories across local directories, GitHub, or Azure DevOps

Usage:
  vigil org [options]

Org Discovery & Output Options:
  --repos-dir <dir>         Scan every repository subdirectory inside <dir>
  --repo <path>             Repeatable explicit local repository path
  --github-org <org>        Discover and shallow-clone repositories from a GitHub organization (uses GITHUB_TOKEN)
  --ado-org <org>           Discover and shallow-clone repositories from an Azure DevOps org (uses ADO_TOKEN / SYSTEM_ACCESSTOKEN)
  --ado-project <project>   Optional Azure DevOps project scope for --ado-org
  --include-archived        Include archived GitHub repositories
  --repo-filter <glob>      Filter repository names by glob pattern (e.g., "svc-*")
  --output-dir <dir>        Destination for index.html dashboard, org-summary.json, and repos/* (default: vigil-org-report)
  --history-dir <dir>       Directory storing historical trend snapshots for delta & SVG trend charts
  --concurrency <n>         Maximum concurrent repository scans (default: 4)
  --format <table|json>     Stdout summary format (default: table)

Also accepts standard scan policy, filter, enrichment, license, reachability, and cache flags.
`

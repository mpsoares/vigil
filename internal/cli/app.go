package cli

import (
	"context"
	"fmt"
	"io"

	"github.com/mpsoares/vigil/internal/model"
	"github.com/mpsoares/vigil/internal/version"
)

const helpText = `vigil - Local NuGet and npm dependency vulnerability assessment CLI

Usage:
  vigil [target] [options]          Launch interactive TUI (default; auto-enables user cache)
  vigil scan [target] [options]     Run scan (opens TUI in interactive terminal; CLI in pipes/CI or with --no-tui)
  vigil apply-fix [target] [opts]   Apply recommended upgrades to .csproj / Directory.Packages.props / package.json
  vigil org [options]               Scan multiple repos (local dir / GitHub org / ADO org) into an HTML dashboard + trends
  vigil init [target] [options]     Scaffold a commented .vigil.yaml repository configuration file
  vigil cache <info|clean>          Inspect or clean the local advisory & threat-intel disk cache
  vigil --help | --version

Arguments:
  [target]                               Local directory path or single supported project/manifest file
                                         (*.csproj, package.json). Defaults to '.' (current directory).

Scope & Discovery Options:
  --ecosystem <all|nuget|npm|container>  Ecosystems to scan (default: all)
  --image <tar-or-rootfs>                Repeatable Debian/Alpine container image tarball or rootfs directory to scan via OSV
  --source <list>                        Advisory sources: osv, ghsa, local:<path> (default: osv)
  --enrich <list>                        Threat-intel enrichment: none, kev, epss, all (default: none)
  --exclude-path <glob>                  Repeatable path exclusion glob pattern
  --exclude-package <ecosystem:pattern>  Repeatable package exclusion (e.g., npm:lodash, nuget:Foo.*)
  --exclude-advisory <id>                Repeatable advisory ID/alias exclusion (e.g., GHSA-..., CVE-...)
  --allow-restore                        Permit invoking 'dotnet restore' when project.assets.json is missing
  --licenses                             Opt-in zero-network package license inventory extraction (npm lockfile + local NuGet .nuspec)
  --typosquat                            Run zero-network typosquatting heuristics against popular npm/NuGet packages
  --health                               Opt-in NuGet/npm registry health checks (deprecated, unlisted, abandoned packages)
  --abandoned-months <n>                 Months without a release before flagging abandoned (default: 36; auto-enables --health)
  --reachability                         Static package import / C# using / PE assembly-reference reachability analysis
  --timeout <seconds>                    HTTP and subprocess timeout in seconds (default: 30)
  --config <path>                        Path to vigil.yaml config file (auto-discovers vigil.yaml / .vigil.yaml in target)
  --cache-dir <path>                     Local disk cache directory for advisories/threat intel (env: VIGIL_CACHE_DIR)
  --cache-ttl <duration>                 Local cache entry TTL (default: 6h; e.g., 30m, 12h)
  --no-cache                             Disable local disk caching (overrides VIGIL_CACHE_DIR, vigil.yaml, and TUI default; env: VIGIL_NO_CACHE=1)

Filtering Options (Report Triage):
  --severity <list>                      Comma-separated severities to include (critical,high,medium,low,unknown)
  --min-severity <level>                 Minimum severity to display (low|medium|high|critical)
  --fixable-only                         Include only findings with a published fixed upgrade version
  --unfixable-only                       Include only findings with no published fixed upgrade version
  --kev-only                             Include only CISA KEV known-exploited findings (auto-enables --enrich kev)
  --min-epss <0.0-1.0>                   Minimum FIRST EPSS score to display (auto-enables --enrich epss)
  --prod-only, --exclude-dev             Exclude dev-only dependencies from reported findings
  --exclude-optional                     Exclude optional-only dependencies from reported findings
  --exclude-test-projects                Exclude findings that only occur in test projects (*.Tests, *TestClient)
  --quick-wins-only                      Include only Patch/Minor fixable upgrades (low breaking risk)
  --direct-only                          Include only direct dependencies
  --reachable-only                       Include only findings statically imported in project source/assemblies (auto-enables --reachability)

Output & Presentation Options:
  --format <table|json|markdown|action-md|pr-comment|html|sarif|csv|cyclonedx-json>
                                         Output format written to stdout or --output (default: table)
                                         Use 'pr-comment' for sticky PR comments, 'action-md'/'html' for developer handoff
  --output <path>                        Write formatted output atomically to <path>
  --split-by <service|package>           Generate one work-item report per service or per package (requires --output-dir)
  --output-dir <dir>                     Directory for --split-by work-item reports + index digest
  --group-by <finding|package|project>   Group table/markdown rows by finding, package, or project (default: finding)
  --view <summary|compact|detailed>      Table detail density (default: compact)
  --sort <cvss|severity|package|count|epss>
                                         Sort order (default: cvss)
  --limit <n>                            Limit number of displayed rows/groups (0 = unlimited)
  --show-coverage <summary|gaps|all>     Coverage listing verbosity in table output (default: summary)
  --max-width <cols>                     Maximum terminal width hint for table truncation (default: 140, 0 = unlimited)
  --no-color                             Disable ANSI colors in table output
  --tui                                  Force interactive TUI mode (auto-runs scan and opens explorer)
  --no-tui                               Disable interactive TUI and emit standard CLI output
  --verbose                              Emit diagnostic logs to stderr

Policy & CI Gate Options:
  --fail-on <low|medium|high|critical|none>
                                         Fail policy at or above severity threshold (default: high)
  --fail-on-unknown                      Treat unknown severity findings as policy failures
  --fail-on-fixable-only                 Only fail policy on findings with a published fixed version
  --fail-on-kev                          Fail policy if any finding is in the CISA KEV catalog
  --fail-on-malicious                    Fail policy if any finding is an OSV malicious package (MAL-*)
  --fail-on-epss <0.0-1.0>               Fail policy if any finding has EPSS score >= threshold
  --ignore-dev-in-policy                 Ignore dev-only findings when evaluating policy failure
  --fail-on-unassessed                   Fail policy if any discovered project is unassessed
  --min-coverage <percent>               Fail policy if assessed coverage % is below threshold (0-100)
  --filter-affects-policy                Evaluate --fail-on against filtered findings instead of all findings
  --baseline <report.json>               Compare findings against a prior vigil JSON report (new / existing / resolved)
  --fail-on-new-only                     Only fail policy on new findings or existing findings newly added to CISA KEV
  --fail-on-license <tiers>              Fail policy on package license tiers (strong-copyleft,weak-copyleft,unknown,permissive)
  --allow-license <spdx-list>            Explicit comma-separated SPDX license allow-list (auto-enables --licenses)
  --deny-license <spdx-list>             Explicit comma-separated SPDX license deny-list (auto-enables --licenses)

General:
  -h, --help                             Display usage information
  -v, --version                          Display semantic version

Exit Codes:
  0  Assessment complete and policy passed
  1  Assessment complete and policy failed
  2  Operational error (partial/failed scan, invalid arguments, no assessable projects, or write error)

Privacy & Network Notice:
  vigil queries the public OSV API (https://api.osv.dev/v1) using only normalized package
  ecosystems, names, and exact resolved versions. Source code, .csproj files, package.json scripts,
  and NuGet/npm authentication tokens are never uploaded.
`

// ScanHandler executes a validated scan request and returns an exit code.
type ScanHandler func(ctx context.Context, opts Options, stdout, stderr io.Writer) int

// App coordinates CLI invocation with explicit stdout/stderr streams for deterministic testing.
type App struct {
	Stdout      io.Writer
	Stderr      io.Writer
	ScanHandler ScanHandler
	TUIHandler  ScanHandler
	ScanDeps    ScanDependencies
}

// Run executes the CLI with the given arguments and returns the process exit code.
func (a *App) Run(ctx context.Context, args []string) int {
	if len(args) > 0 && args[0] == "cache" {
		return RunCacheCommand(args[1:], a.Stdout, a.Stderr)
	}
	if len(args) > 0 && args[0] == "init" {
		return RunInitCommand(args[1:], a.Stdout, a.Stderr)
	}
	if len(args) > 0 && args[0] == "apply-fix" {
		return RunApplyFixCommand(ctx, args[1:], a.ScanDeps, a.Stdout, a.Stderr)
	}
	if len(args) > 0 && args[0] == "org" {
		return RunOrgCommand(ctx, args[1:], a.ScanDeps, a.Stdout, a.Stderr)
	}

	opts, err := ParseArgs(args)
	if err != nil {
		fmt.Fprintf(a.Stderr, "error: %s\n", err.Error())
		return model.ExitOperationalError
	}

	if opts.ShowHelp {
		fmt.Fprint(a.Stdout, helpText)
		return model.ExitOK
	}

	if opts.ShowVersion {
		fmt.Fprintf(a.Stdout, "vigil %s\n", version.Version)
		return model.ExitOK
	}

	// In an interactive terminal, 'vigil scan [target]' also opens the TUI explorer by default
	// unless the user passed --no-tui or explicit CLI output flags (--format, --output, --view, etc.).
	if !opts.RunTUI && !opts.NoTUI && !opts.ExplicitCLIMode && opts.Subcommand == "scan" && a.TUIHandler != nil && isTerminalWriter(a.Stdout) {
		opts.RunTUI = true
		opts.AutoRunTUI = true
		if opts.GroupBy == "" || opts.GroupBy == "finding" {
			opts.GroupBy = "package"
		}
	}

	if opts.RunTUI {
		if a.TUIHandler == nil {
			fmt.Fprintln(a.Stderr, "error: interactive TUI handler is not configured")
			return model.ExitOperationalError
		}
		return a.TUIHandler(ctx, opts, a.Stdout, a.Stderr)
	}

	if a.ScanHandler == nil {
		fmt.Fprintln(a.Stderr, "error: scan handler is not configured")
		return model.ExitOperationalError
	}

	return a.ScanHandler(ctx, opts, a.Stdout, a.Stderr)
}

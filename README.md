# pkg-assess (v1.1)

`pkg-assess` is a cross-platform CLI tool (Windows and Linux) that inspects local NuGet and npm dependency inventories, queries public vulnerability advisories from [OSV](https://api.osv.dev/v1), and produces deterministic `table`, `json`, `markdown`, `sarif`, and `csv` results for developers and CI pipelines.

## Assessment Boundary

- A finding means an exact resolved package version matches a published advisory in OSV. It does **not** evaluate code reachability, exploitability, or upgrade compatibility.
- Clean results ("No known vulnerabilities found") are always qualified by scanned scope, advisory source, and UTC assessment timestamp.
- By default, `pkg-assess` performs **zero repository execution** and mutates **zero files** inside the scanned directory.

## Supported Inputs

| Ecosystem | Supported Inputs | Unsupported (Explicitly Reported) |
| --- | --- | --- |
| **NuGet** | SDK-style `*.csproj` (`PackageReference`, including Central Package Management via `Directory.Packages.props` and custom `BaseIntermediateOutputPath`) paired with `project.assets.json` or `packages.lock.json` | Legacy `packages.config` |
| **npm** | `package.json` paired with `package-lock.json` or `npm-shrinkwrap.json` (`lockfileVersion` 2 and 3 only), including workspaces, scoped packages, aliases, `devDependencies`, and `optionalDependencies` | `yarn.lock`, `pnpm-lock.yaml`, npm `lockfileVersion` 1 |

## Building

Requires Go 1.24+.

```powershell
# Windows
go build -o pkg-assess.exe ./cmd/pkg-assess

# Linux (cross-compile)
$env:GOOS="linux"; $env:GOARCH="amd64"; go build -o pkg-assess ./cmd/pkg-assess
```

## Usage

```text
pkg-assess scan [target] [options]
pkg-assess --help | --version
```

Default `[target]` is `.` (current working directory). `[target]` may be a directory path or a single supported project/manifest file (`*.csproj` or `package.json`).

### Common Examples

```powershell
# Actionable package-upgrade table for HIGH/CRITICAL production fixable vulnerabilities
.\pkg-assess.exe scan C:\git\my-repo --group-by package --min-severity high --prod-only --fixable-only

# Quick executive summary with top 10 hotspots
.\pkg-assess.exe scan C:\git\my-repo --view summary

# CI gate: emit SARIF 2.1.0 for GitHub / Azure DevOps, ignore dev-only vulns in policy
.\pkg-assess.exe scan . --format sarif --output scan.sarif --fail-on high --ignore-dev-in-policy --fail-on-fixable-only

# PR-ready Markdown report grouped by package
.\pkg-assess.exe scan . --format markdown --group-by package --min-severity high --output report.md
```

### Options

#### Scope & Discovery
| Flag | Default | Description |
| --- | --- | --- |
| `--ecosystem <all\|nuget\|npm>` | `all` | Ecosystems to scan |
| `--exclude-path <glob>` | _(none)_ | Repeatable path exclusion glob (recorded in coverage summary) |
| `--exclude-package <ecosystem:pattern>` | _(none)_ | Repeatable package exclusion (omitted from OSV queries, retained in coverage summary) |
| `--exclude-advisory <id>` | _(none)_ | Repeatable advisory ID/alias exclusion (`GHSA-...`, `CVE-...`) |
| `--allow-restore` | `false` | Permit invoking `dotnet restore` when `project.assets.json` is missing |
| `--timeout <seconds>` | `30` | HTTP and subprocess timeout in seconds |

#### Filtering (Report Triage)
| Flag | Default | Description |
| --- | --- | --- |
| `--severity <list>` | _(all)_ | Comma-separated severities (`critical,high,medium,low,unknown`) |
| `--min-severity <level>` | _(none)_ | Minimum severity to display (`low\|medium\|high\|critical`) |
| `--fixable-only` | `false` | Show only findings with a published fixed upgrade version `> resolvedVersion` |
| `--unfixable-only` | `false` | Show only findings with no published fixed upgrade version |
| `--prod-only`, `--exclude-dev` | `false` | Exclude dev-only dependencies from reported findings |
| `--exclude-optional` | `false` | Exclude optional-only dependencies from reported findings |
| `--direct-only` | `false` | Show only direct dependencies |

#### Output & Presentation
| Flag | Default | Description |
| --- | --- | --- |
| `--format <table\|json\|markdown\|sarif\|csv>` | `table` | Output format (`stdout` or `--output`) |
| `--output <path>` | _(stdout)_ | Write formatted output atomically via temporary file + rename |
| `--group-by <finding\|package\|project>` | `finding` | Group rows by individual advisory finding, upgradeable package, or project |
| `--view <summary\|compact\|detailed>` | `compact` | Table density (`summary` = executive header + top hotspots) |
| `--sort <cvss\|severity\|package\|count>` | `cvss` | Deterministic sort order (`cvss` sorts severity DESC, then CVSS score DESC) |
| `--limit <n>` | `0` | Cap displayed rows/groups (`0` = unlimited) |
| `--show-coverage <summary\|gaps\|all>` | `summary` | Collapse repetitive unassessed lists by default; pass `all` for every path |
| `--max-width <cols>` | `140` | Width hint for truncating wide table cells (`0` = unlimited) |
| `--no-color` | `false` | Disable ANSI colors in table output |
| `--verbose` | `false` | Emit diagnostic logs (including subprocess telemetry) to `stderr` |

#### Policy & CI Gates
| Flag | Default | Description |
| --- | --- | --- |
| `--fail-on <low\|medium\|high\|critical\|none>` | `high` | Fail policy at or above normalized severity threshold |
| `--fail-on-unknown` | `false` | Treat `unknown` severity findings as policy failures |
| `--fail-on-fixable-only` | `false` | Only fail policy on findings that have a published fixed upgrade version |
| `--ignore-dev-in-policy` | `false` | Ignore dev-only findings when evaluating policy failure |
| `--fail-on-unassessed` | `false` | Fail policy if any discovered project is unassessed |
| `--min-coverage <percent>` | `0` | Fail policy if assessed coverage % is below threshold (`0`–`100`) |
| `--filter-affects-policy` | `false` | Evaluate `--fail-on` against filtered findings instead of all active findings |

### Exit Codes

| Code | Condition |
| --- | --- |
| `0` | `assessmentStatus == complete` AND `policyStatus == pass` |
| `1` | `assessmentStatus == complete` AND `policyStatus == fail` |
| `2` | `assessmentStatus` is `partial` or `failed`, invalid CLI arguments, no assessable projects found, or output write error |

Operational errors (`2`) always take precedence over policy failures (`1`).

## Privacy & Network Behavior

`pkg-assess` queries the public OSV API (`https://api.osv.dev/v1`) sending **only** deduplicated `(ecosystem, normalized package name, exact resolved version)` coordinates. Source files, `.csproj` contents, `package.json` scripts, and NuGet/npm authentication tokens are never uploaded, and embedded credentials are stripped from logged URLs and error strings.

## Output Schema & Testing

- Versioned JSON Schema: [schemas/report.v1.schema.json](schemas/report.v1.schema.json)
- Run offline unit & acceptance tests: `go test -v ./...`
- Run opt-in live OSV smoke test: `go test -tags=live_osv -v ./internal/advisory -run TestOSVProvider_LiveSmoke`

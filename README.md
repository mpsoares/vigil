<p align="center"><img src="docs/assets/branding/vigil-128.png" alt="Vigil logo" width="128" height="128"></p>

# Vigil

[![CI](https://github.com/mpsoares/vigil/actions/workflows/ci.yml/badge.svg)](https://github.com/mpsoares/vigil/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

`vigil` is a cross-platform CLI & interactive TUI tool (Windows and Linux) that inspects local **NuGet** (SDK-style + `packages.config`), **npm**, **Yarn** (v1 & Berry), **pnpm** (v6 & v9), and **Debian/Alpine container image** inventories, queries one or more vulnerability advisory sources ([OSV](https://api.osv.dev/v1), [GitHub Advisory Database](https://api.github.com/advisories), or offline/custom local OSV JSON feeds), enriches matched CVEs with **CISA KEV** and **FIRST EPSS**, detects **OSV MAL-\*** malicious packages, typosquatting, and registry health signals, performs static import/PE assembly reachability analysis, enforces SPDX license gates, applies remediation upgrades (`vigil apply-fix`), scans entire organizations (`vigil org`), and produces deterministic `table`, `json`, `markdown`, `action-md`, `pr-comment`, `html`, `sarif`, `csv`, and `cyclonedx-json` outputs.

> **Interactive Showcase & Printable Pamphlet:** Open [docs/index.html](docs/index.html) (or enable GitHub Pages on `/docs` for `https://mpsoares.github.io/vigil/`) to explore animated usage walkthroughs, TUI screenshots, and a live generated HTML remediation report built from the synthetic [examples/acme-shop](examples/acme-shop) demo repo.

![vigil Interactive TUI Results Explorer](docs/assets/tui-results.svg)

## Assessment Boundary

- A finding means an exact resolved package version matches a published advisory in OSV. It does **not** evaluate code reachability, exploitability, or upgrade compatibility.
- Clean results ("No known vulnerabilities found") are always qualified by scanned scope, advisory source, and UTC assessment timestamp.
- By default, `vigil` performs **zero repository execution** and mutates **zero files** inside the scanned directory.

## v2.0.2 verification corrections

- `apply-fix --verify` requires a complete initial assessment and supports NuGet edits only. If the plan includes npm, Yarn, or pnpm manifest edits, it exits with an operational error before writing files or creating a branch. Full JavaScript package-manager verification is not implemented in this version. `--dry-run` and `--verify` cannot be combined.
- Successful verification now requires `dotnet restore --force-evaluate`, `dotnet build --no-restore`, and a fresh post-fix scan with advisory caching and automatic restore disabled. Every targeted project must be assessed, the old package version must be absent, and the targeted advisory (including aliases) must no longer affect that project, even at a newer version. Display filters, suppressions, baseline gates, and loss of a published fixed version cannot turn a surviving target into success. Unrelated findings are not a verification failure.
- A failed/incomplete post-fix scan triggers the existing transactional rollback when `--rollback-on-failure` is set. Without that flag, verification still fails but applied edits remain. JSON and table output include the post-fix scan as a verification step. No-edit runs report that there are no applicable changes; they do not claim a restore/build was performed.
- Permanent offline regressions cover the benchmark's unsupported npm verification, stale lockfile, a surviving advisory without a fix, incomplete coverage/provider failure, mixed-edit preflight, and post-scan rollback. OCI layer-order and restore-output rollback regressions from v2.0.1 remain in the suite.

## v2.0.1 corrections

- OCI archives follow `index.json` and the selected image manifest's layer order instead of sorting blobs by digest. Nested indexes are supported; the first supported image in index order is selected, as with the first image in Docker-save archives. Other platforms, unreferenced blobs, and attestation manifests are not merged. SHA-256 references and layer sizes are checked; missing, corrupt, or unsupported layers fail the assessment. Layers support tar/gzip and lower-layer whiteouts.
- `apply-fix --verify --rollback-on-failure` snapshots manifests and NuGet restore files before editing, including assets, lockfiles, `.nuget.*` files, custom restore paths, and referenced projects. Failed verification restores existing files and removes newly generated restore files. Unresolved custom restore paths fail before edits; rollback errors are reported rather than claiming success. Build outputs and the package download cache are outside this rollback.

## Supported Inputs

| Ecosystem | Supported Inputs | Unsupported (Explicitly Reported) |
| --- | --- | --- |
| **NuGet** | SDK-style `*.csproj` (`PackageReference`, Central Package Management via `Directory.Packages.props`, custom `BaseIntermediateOutputPath`) paired with `project.assets.json` or `packages.lock.json`, plus legacy `packages.config` | Legacy non-SDK `.csproj` without `PackageReference` or `packages.config` |
| **npm / Yarn / pnpm** | `package.json` paired with `package-lock.json` or `npm-shrinkwrap.json` (`lockfileVersion` 2 and 3), `yarn.lock` (Classic v1 & Berry v2–v4), and `pnpm-lock.yaml` (v6 & v9), including workspaces, scoped packages, aliases, `devDependencies`, and `optionalDependencies` | npm `lockfileVersion` 1 |
| **Containers (Debian & Alpine)** | Exported Docker/OCI image tarballs or extracted rootfs directories via `--image <path>` (reads `/var/lib/dpkg/status` for `Debian:<ver>` and `/lib/apk/db/installed` for `Alpine:v<major.minor>`) | — |

## Building

The official [Vigil logo and icon assets](docs/branding.md) are shared by the app,
reports, and documentation. Windows builds include the application icon automatically.

Requires Go 1.25+ (see `go.mod`).

```powershell
# Windows
go build -o vigil.exe ./cmd/vigil

# Linux (cross-compile)
$env:GOOS="linux"; $env:GOARCH="amd64"; go build -o vigil ./cmd/vigil
```

## Usage

```text
vigil [target] [options]          # Launch interactive TUI (default; auto-enables user cache)
vigil scan [target] [options]     # Scan (TUI in interactive terminal; CLI in pipes/CI or with --no-tui)
vigil apply-fix [target] [opts]   # Apply recommended upgrades to .csproj / Directory.Packages.props / package.json
vigil org [options]               # Scan multiple repos (local dir, GitHub org, ADO org) into an HTML dashboard + trends
vigil init [target] [options]     # Scaffold a commented .vigil.yaml repository config
vigil cache <info|clean>          # Inspect or clean the local advisory & threat-intel disk cache
vigil --help | --version
```

Default `[target]` is `.` (current working directory). `[target]` may be a directory path or a single supported project/manifest file (`*.csproj` or `package.json`).

### Interactive TUI Mode (Default)

Running `vigil` with no subcommand (or `vigil <target>`) launches the interactive terminal UI by default. Running `vigil scan <target>` in an interactive terminal automatically scans and opens the TUI Results Explorer; pass `--no-tui`, `--format <...>`, or `--output <...>` (or pipe stdout in CI) for standard non-interactive CLI output:

```powershell
# Launch interactive configuration TUI (defaults to current directory)
.\vigil.exe

# Launch interactive configuration TUI pre-populated with a target repo
.\vigil.exe C:\git\my-repo

# Immediately scan and open interactive results explorer
.\vigil.exe scan C:\git\my-repo

# Force plain non-interactive CLI output in a terminal
.\vigil.exe scan C:\git\my-repo --no-tui
```

Key TUI controls inside the Results Explorer:
- `1`–`5`: Instant severity filter (`1`=ALL, `2`=LOW+, `3`=MED+, `4`=HIGH+, `5`=CRITICAL)
- `f` / `u` / `w` / `p` / `t` / `d` / `x`: Toggle Fixable-Only, Unfixable-Only, Quick-Wins-Only, Prod-Only, Exclude-Test-Projects, Direct-Only, KEV-Only
- `g` / `o`: Cycle Group By (`package` / `finding` / `project`) and Sort (`cvss` / `count` / `package`)
- `/`: Live search across package names, versions, GHSA/CVE IDs, summaries, and paths
- `Enter`: Inspect full CVSS vector, aliases, transitive `Introduced By` dependency chains, affected locations, and upgrade candidates
- `v`: Switch between Findings and Coverage tabs (browse all assessed/unassessed projects)
- `e`: Export the current filtered report to `json`, `markdown`, `sarif`, `csv`, or `table`
- `c` / `r`: Edit scan configuration / re-run scan (`?` for full keybindings, `q` to quit)

### Common Examples

```powershell
# Actionable package-upgrade table for HIGH/CRITICAL production fixable vulnerabilities
.\vigil.exe scan C:\git\my-repo --group-by package --min-severity high --prod-only --fixable-only

# Quick executive summary with top 10 hotspots
.\vigil.exe scan C:\git\my-repo --view summary

# CI gate: emit SARIF 2.1.0 for GitHub / Azure DevOps, ignore dev-only vulns in policy
.\vigil.exe scan . --format sarif --output scan.sarif --fail-on high --ignore-dev-in-policy --fail-on-fixable-only

# Developer-ready HTML report for Outlook/Gmail email or Azure DevOps Work Item description
.\vigil.exe scan . --format html --min-severity high --prod-only --exclude-test-projects --enrich all --output remediation.html

# Split a multi-project monorepo into one Azure DevOps checklist Markdown ticket per service (+ index.md)
.\vigil.exe scan . --min-severity high --prod-only --enrich all --split-by service --output-dir ./ado-tickets

# Split by package (one cross-cutting ticket per vulnerable package + HTML executive digest)
.\vigil.exe scan . --min-severity high --format html --split-by package --output-dir ./pkg-tickets

# Enrich with CISA KEV + FIRST EPSS and fail CI on actively exploited CVEs
.\vigil.exe scan . --no-tui --enrich all --fail-on-kev --sort epss

# Offline / custom internal advisory feed (zero network calls)
.\vigil.exe scan . --no-tui --source local:./advisories/ --format json

# Combine OSV + GitHub Advisory Database (optional GITHUB_TOKEN env var for higher rate limits)
.\vigil.exe scan . --no-tui --source osv,ghsa --enrich kev,epss

# Static import/PE assembly reachability, typosquatting, and opt-in registry health checks
.\vigil.exe scan . --no-tui --reachability --typosquat --health --fail-on-malicious

# Scan a Debian or Alpine container image tarball (zero Docker daemon required)
.\vigil.exe scan . --no-tui --image ./my-app-image.tar --format json

# Preview and apply quick-win NuGet/npm upgrades on a new git branch with dotnet build verification
.\vigil.exe apply-fix . --quick-wins-only --pin-transitive --create-branch fix/security-updates --verify --rollback-on-failure

# Scan an entire GitHub or Azure DevOps org (or local repos directory) with trend history
.\vigil.exe org --repos-dir C:\git --output-dir ./org-dashboard --history-dir ./org-history --fail-on high

# Emit a sticky PR comment Markdown report (used by action.yml and ci/azure-devops/)
.\vigil.exe scan . --no-tui --format pr-comment --output pr-comment.md
```

### Options

#### Scope & Discovery
| Flag | Default | Description |
| --- | --- | --- |
| `--ecosystem <all\|nuget\|npm\|container>` | `all` | Ecosystems to scan |
| `--image <tar-or-rootfs>` | _(none)_ | Repeatable Debian/Alpine container image tarball or rootfs directory to scan via OSV |
| `--source <list>` | `osv` | Advisory sources (`osv`, `ghsa`, `local:<path>`) — comma-separated or repeatable |
| `--enrich <list>` | `none` | Threat-intelligence enrichment (`none`, `kev`, `epss`, `all`) |
| `--exclude-path <glob>` | _(none)_ | Repeatable path exclusion glob (recorded in coverage summary) |
| `--exclude-package <ecosystem:pattern>` | _(none)_ | Repeatable package exclusion (omitted from OSV queries, retained in coverage summary) |
| `--exclude-advisory <id>` | _(none)_ | Repeatable advisory ID/alias exclusion (`GHSA-...`, `CVE-...`) |
| `--allow-restore` | `false` | Permit invoking `dotnet restore` when `project.assets.json` is missing |
| `--licenses` | `false` | Opt-in zero-network package license inventory extraction (npm lockfile + local NuGet `.nuspec`) |
| `--typosquat` | `false` | Run zero-network typosquatting heuristics against popular npm/NuGet packages |
| `--health` | `false` | Opt-in NuGet/npm registry health checks (deprecated, unlisted, abandoned packages) |
| `--abandoned-months <n>` | `36` | Months since last release before flagging abandoned (auto-enables `--health`) |
| `--reachability` | `false` | Static JS/TS import graph and C# `using` / compiled `.NET` PE assembly-reference reachability |
| `--timeout <seconds>` | `30` | HTTP and subprocess timeout in seconds |
| `--config <path>` | _(auto-discovers `vigil.yaml` / `.vigil.yaml`)_ | Repository configuration file for scan/policy defaults and expiring vulnerability suppressions (CLI flags always take precedence) |
| `--cache-dir <path>` | _(TUI: OS user cache; CLI/CI: opt-in / `VIGIL_CACHE_DIR`)_ | Local disk cache directory for advisory and threat-intel responses (zero writes inside scanned repo) |
| `--cache-ttl <duration>` | `6h` | TTL for cached advisory and threat-intel entries (e.g., `30m`, `6h`, `24h`) |
| `--no-cache` | `false` | Disable local disk caching (overrides `VIGIL_CACHE_DIR`, `.vigil.yaml`, and TUI default; env: `VIGIL_NO_CACHE=1`) |

#### Filtering (Report Triage)
| Flag | Default | Description |
| --- | --- | --- |
| `--severity <list>` | _(all)_ | Comma-separated severities (`critical,high,medium,low,unknown`) |
| `--min-severity <level>` | _(none)_ | Minimum severity to display (`low\|medium\|high\|critical`) |
| `--fixable-only` | `false` | Show only findings with a published fixed upgrade version `> resolvedVersion` |
| `--unfixable-only` | `false` | Show only findings with no published fixed upgrade version |
| `--kev-only` | `false` | Show only CISA KEV known-exploited findings (auto-enables `--enrich kev`) |
| `--min-epss <0.0-1.0>` | `0` | Show only findings with FIRST EPSS score ≥ threshold (auto-enables `--enrich epss`) |
| `--prod-only`, `--exclude-dev` | `false` | Exclude dev-only dependencies from reported findings |
| `--exclude-optional` | `false` | Exclude optional-only dependencies from reported findings |
| `--exclude-test-projects` | `false` | Exclude findings appearing only in test projects (`*.Tests`, `*TestClient`) |
| `--quick-wins-only` | `false` | Show only Patch/Minor fixable upgrades (low breaking-change risk) |
| `--direct-only` | `false` | Show only direct dependencies |
| `--reachable-only` | `false` | Show only findings statically imported in source or compiled assemblies (auto-enables `--reachability`) |

#### Output & Presentation
| Flag | Default | Description |
| --- | --- | --- |
| `--format <table\|json\|markdown\|action-md\|pr-comment\|html\|sarif\|csv\|cyclonedx-json>` | `table` | Output format (`pr-comment` = sticky PR Markdown, `action-md` = ADO/GitHub checklist, `html` = email/ADO HTML, `cyclonedx-json` = CycloneDX 1.5 SBOM) |
| `--output <path>` | _(stdout)_ | Write formatted output atomically to `<path>` |
| `--split-by <service\|package>` | _(none)_ | Generate one focused work-item file per service or package (requires `--output-dir`) |
| `--output-dir <dir>` | _(none)_ | Output directory for `--split-by` work items + `index.md`/`index.html` digest |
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
| `--fail-on-kev` | `false` | Fail policy if any finding is on the CISA KEV catalog (auto-enables `--enrich kev`) |
| `--fail-on-malicious` | `false` | Fail policy if any finding is an OSV malicious package (`MAL-*`) |
| `--fail-on-epss <0.0-1.0>` | `0` | Fail policy if any finding has FIRST EPSS score ≥ threshold (auto-enables `--enrich epss`) |
| `--ignore-dev-in-policy` | `false` | Ignore dev-only findings when evaluating policy failure |
| `--fail-on-unassessed` | `false` | Fail policy if any discovered project is unassessed |
| `--min-coverage <percent>` | `0` | Fail policy if assessed coverage % is below threshold (`0`–`100`) |
| `--filter-affects-policy` | `false` | Evaluate `--fail-on` against filtered findings instead of all active findings |
| `--baseline <report.json>` | _(none)_ | Compare findings against a previous `vigil` JSON report (`new`, `existing`, `resolved`) |
| `--fail-on-new-only` | `false` | Only fail CI on `new` findings or `existing` findings newly added to CISA KEV (requires `--baseline`) |
| `--fail-on-license <tiers>` | _(none)_ | Fail policy on package license tiers (`strong-copyleft`, `weak-copyleft`, `unknown`, `permissive`; auto-enables `--licenses`) |
| `--allow-license <spdx>` | _(none)_ | Explicit comma-separated SPDX license allow-list (auto-enables `--licenses`) |
| `--deny-license <spdx>` | _(none)_ | Explicit comma-separated SPDX license deny-list (auto-enables `--licenses`) |

### CI Integrations & Container Image
- **GitHub Action:** Reference `mpsoares/vigil@v2.0.2` via the root [action.yml](action.yml) to run scans, post/update sticky PR comments (`<!-- vigil-pr-comment -->`), and upload SARIF 2.1.0 to GitHub Code Scanning.
- **Azure DevOps Task:** Package and install [ci/azure-devops](ci/azure-devops/vss-extension.json) for native `CodeAnalysisLogs` SARIF upload and sticky ADO Pull Request comment threads.
- **Container Image:** Multi-arch (`linux/amd64`, `linux/arm64`) non-root distroless image built from [Dockerfile](Dockerfile) and published to `ghcr.io/mpsoares/vigil` with CycloneDX SBOM and GitHub build-provenance attestations.

### Exit Codes

| Code | Condition |
| --- | --- |
| `0` | `assessmentStatus == complete` AND `policyStatus == pass` |
| `1` | `assessmentStatus == complete` AND `policyStatus == fail` |
| `2` | `assessmentStatus` is `partial` or `failed`, invalid CLI arguments, no assessable projects found, or output write error |

Operational errors (`2`) always take precedence over policy failures (`1`).

## Privacy & Network Behavior

`vigil` queries the public OSV API (`https://api.osv.dev/v1`) sending **only** deduplicated `(ecosystem, normalized package name, exact resolved version)` coordinates. Source files, `.csproj` contents, `package.json` scripts, and NuGet/npm authentication tokens are never uploaded, and embedded credentials are stripped from logged URLs and error strings.

## Output Schema & Testing

- Versioned JSON Schema: [schemas/report.v1.schema.json](schemas/report.v1.schema.json)
- Run offline unit & acceptance tests: `go test -v ./...`
- Run opt-in live OSV smoke test: `go test -tags=live_osv -v ./internal/advisory -run TestOSVProvider_LiveSmoke`

## License

Released under the [MIT License](LICENSE). Third-party dependency licenses are cataloged in [LICENSES.md](LICENSES.md).

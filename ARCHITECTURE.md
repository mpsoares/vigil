<p><img src="docs/assets/branding/vigil-128.png" alt="Vigil logo" width="64" height="64"></p>

# vigil Architecture (V1)

## Overview

`vigil` is organized as a modular Go CLI with strict separation between inventory discovery/parsing, advisory lookup, finding normalization/policy evaluation, external subprocess execution, and output rendering.

## Package Layout

| Package | Responsibility |
| --- | --- |
| `cmd/vigil` | Minimal process entrypoint invoking `cli.App` with `os.Stdout`/`os.Stderr` |
| `internal/branding` | Embedded official logo for self-contained HTML reports; see [visual identity](docs/branding.md) |
| `internal/version` | Semantic tool version (`1.0.0`) and JSON report schema version (`1.0.0`) |
| `internal/model` | Canonical domain structs (`AssessmentReport`, `Finding`, `CoverageSummary`, `Metrics`) and exit-code precedence (`ComputeExitCode`) |
| `internal/glob` | Cross-platform path (`*`, `?`, `**`) and package wildcard matching |
| `internal/inventory` | SHA-256 snapshotting, NuGet `.csproj`/CPM/`project.assets.json`/`packages.lock.json` parsers, and npm `package-lock.json` v2/v3 / `npm-shrinkwrap.json` parser |
| `internal/discovery` | Target validation, directory traversal, `--exclude-path` accounting, unsupported manifest detection, and per-project fault isolation |
| `internal/advisory` | `AdvisoryProvider` interface and `OSVProvider` HTTP client (deduplication, 500-item batching, `/v1/query` pagination, max-8 concurrent `/v1/vulns/{id}` hydration, withdrawn filtering, 429/503 retries with `Retry-After`) |
| `internal/engine` | `--exclude-package` filtering, Union-Find alias equivalence merging, CVSS v3.0/v3.1/v4.0 + qualitative severity normalization, remediation candidate extraction, distinct metric calculation, deterministic sorting, and policy evaluation |
| `internal/render` | Deterministic JSON serializer, ANSI-safe table formatter (control/escape sequence sanitization), and atomic temporary-file + rename output writer |
| `internal/restore` | `Runner` interface and `DotnetRunner` executing `dotnet restore` via structured argument arrays behind `--allow-restore` with telemetry logging |
| `internal/cli` | Strict flag parser, `--help`/`--version`, stream separation, and end-to-end `scan` pipeline orchestration |
| `schemas/` | Draft 2020-12 JSON Schema (`report.v1.schema.json`) |
| `test/acceptance` | 12-point automated acceptance suite validating end-to-end CLI contracts using local fixtures and mocked HTTP/subprocess handlers |

## Data Flow

```text
[CLI Args] -> ParseArgs / Validate
                  |
                  v
[Discovery] -> Walk target (skip .git, node_modules, bin, obj)
            -> Record unsupported inputs (packages.config, yarn.lock, pnpm-lock.yaml, npm v1)
            -> Record --exclude-path matches in CoverageSummary
            -> Inspect .csproj + Directory.Build.props / Directory.Packages.props
            -> (Optional, --allow-restore only) Invoke structured `dotnet restore` when project.assets.json missing
            -> Parse inventories + compute SHA-256 hashes (fault-isolated per project)
                  |
                  v
[Filter]    -> Apply --exclude-package (retained in CoverageSummary, omitted from OSV)
                  |
                  v
[Provider]  -> Deduplicate (ecosystem, name, resolvedVersion)
            -> POST /v1/querybatch (chunks <= 500, retry 429/503 up to 3x honoring Retry-After)
            -> Follow next_page_token via POST /v1/query until exhausted
            -> GET /v1/vulns/{id} (deduplicated IDs, max 8 concurrent)
            -> Exclude withdrawn records; record operational errors without swallowing
                  |
                  v
[Engine]    -> Union-Find merge strictly on explicit id / aliases intersection
            -> Normalize CVSS v3.0/v3.1/v4.0 & qualitative labels (highest wins)
            -> Extract OSV affected[].ranges fixed / last_affected candidates + caveats
            -> Compute uniqueAdvisories, affectedPackageVersions, affectedOccurrences
            -> Sort deterministically (severity DESC, ecosystem, package, version, advisoryId)
            -> Evaluate --fail-on and --fail-on-unknown policy
                  |
                  v
[Renderer]  -> Format JSON or ANSI-safe Table -> stdout or atomic --output file
            -> Exit via precedence rule (operational error 2 > policy fail 1 > pass 0)
```

## Extensibility

- **Additional Advisory Providers**: Implement `internal/advisory.AdvisoryProvider` (`Name()` and `QueryAdvisories(ctx, coords)`) and inject via `cli.ScanDependencies.ProviderFactory`.
- **Additional Renderers (e.g., HTML/Markdown in V1.1)**: Consume `model.AssessmentReport` directly from `internal/render` without modifying discovery, provider, or finding engine packages.

## Security & Determinism Guarantees

- **Zero-Execution Default**: No shell commands, npm/node invocations, or `dotnet` processes are spawned unless `--allow-restore` is explicitly passed for a `.csproj` lacking `project.assets.json`.
- **No Shell Interpolation**: Subprocess arguments are passed as structured slices to `exec.CommandContext`.
- **Terminal Safety**: Untrusted strings (advisory summaries, aliases, file paths, error messages) have ANSI CSI/OSC escape sequences and C0/C1 control characters stripped before rendering to table output.
- **Credential Hygiene**: Embedded URL userinfo and query parameters are stripped from error messages and verbose diagnostic logs.
- **Byte-Identical Determinism**: All map iterations (targets, packages, coordinates, clusters, locations, aliases, references, remediation candidates, coverage items, operational errors) are sorted deterministically before serialization.

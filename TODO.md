# pkg-assess (V1) Implementation Tracker

- [x] **Phase 1 — Project Scaffold & CLI Contract**: Argument parsing, stream separation (stdout/stderr), exit code framework, and `--help`/`--version`.
- [x] **Phase 2 — Discovery & Inventory Parsers**: Directory traversal, `--exclude-path`, NuGet (`project.assets.json`, `packages.lock.json`, CPM awareness), npm (`package-lock.json` v2/v3, `npm-shrinkwrap.json`), SHA-256 hashing, and normalized internal model.
- [x] **Phase 3 — OSV Provider Client**: Chunked `querybatch`, pagination follower, concurrent `GET /v1/vulns/{id}` hydrator, withdrawn filter, retry/backoff, and mocked HTTP tests.
- [x] **Phase 4 — Finding Engine & Policy Evaluator**: Alias-based deduplication, CVSS/string severity normalizer, metric counters, deterministic sorting, and `--fail-on` / `--fail-on-unknown` evaluation.
- [x] **Phase 5 — Renderers & Atomic Output**: Deterministic `json` serializer (with versioned JSON Schema file) and ANSI-safe `table` formatter, plus `--output` atomic writer.
- [x] **Phase 6 — Opt-In Restore & Acceptance Suite**: Structured `dotnet restore` integration behind `--allow-restore`, full 12-point acceptance test suite, and handoff documentation (`README.md`, `ARCHITECTURE.md`, JSON Schema, and dependency license inventory).

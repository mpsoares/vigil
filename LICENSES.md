# Dependency License Inventory

This document records all runtime and module dependencies of `pkg-assess` (V1).

## Direct Runtime Dependencies (Compiled into `pkg-assess`)

| Module | Version | License | Purpose |
| --- | --- | --- | --- |
| Go Standard Library | Go 1.25.0 | BSD-3-Clause | CLI, JSON/XML parsing, SHA-256 hashing, HTTP client, concurrency, atomic filesystem I/O, subprocess execution |
| `github.com/pandatix/go-cvss` (`30`, `31`, `40`) | `v0.6.4` | MIT | Spec-compliant CVSS v3.0, v3.1, and v4.0 vector parsing and base score computation |

## Indirect Module Graph Entries (Test-Only Upstream Dependencies of `go-cvss`)

The following modules appear in `go list -m all` solely as upstream test dependencies of `github.com/pandatix/go-cvss` and are **not** compiled into the `pkg-assess` binary (verified via `go list -deps ./cmd/pkg-assess`):

| Module | Version | License |
| --- | --- | --- |
| `github.com/davecgh/go-spew` | `v1.1.1` | ISC |
| `github.com/kr/pretty` | `v0.3.1` | MIT |
| `github.com/pmezard/go-difflib` | `v1.0.0` | BSD-3-Clause |
| `github.com/stretchr/testify` | `v1.11.1` | MIT |
| `gopkg.in/check.v1` | `v1.0.0-20201130134442-10cb98267c6c` | BSD-2-Clause |
| `gopkg.in/yaml.v3` | `v3.0.1` | MIT / Apache-2.0 |

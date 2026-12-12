# Dependency License Inventory

This document records all direct runtime and module dependencies of `vigil` (v1.6.0).

## Direct Runtime Dependencies (Compiled into `vigil`)

| Module | Version | License | Purpose |
| --- | --- | --- | --- |
| Go Standard Library | Go 1.25.0 | BSD-3-Clause | CLI, JSON/XML/CSV parsing, SHA-256 hashing, HTTP client, concurrency, atomic filesystem I/O, subprocess execution |
| `github.com/pandatix/go-cvss` (`30`, `31`, `40`) | `v0.6.4` | MIT | Spec-compliant CVSS v3.0, v3.1, and v4.0 vector parsing and base score computation |
| `github.com/charmbracelet/bubbletea` | `v1.3.11` | MIT | Cross-platform interactive Terminal UI (TUI) event loop and keyboard handling (Windows & Linux) |
| `github.com/charmbracelet/lipgloss` | `v1.1.1` | MIT | Terminal styling, borders, and color palette for TUI views |
| `gopkg.in/yaml.v3` | `v3.0.1` | MIT / Apache-2.0 | Parsing repository configuration (`vigil.yaml` / `.vigil.yaml`) and expiring suppression rules |

## Transitive Runtime Dependencies (Brought in by Bubble Tea / Lip Gloss)

All transitive dependencies required by the TUI packages are permissive open-source licenses (MIT / BSD-3-Clause):
- `github.com/charmbracelet/x/ansi`, `x/cellbuf`, `x/term`, `colorprofile` (MIT)
- `github.com/aymanbagabas/go-osc52/v2`, `github.com/erikgeiser/coninput`, `github.com/lucasb-eyer/go-colorful`, `github.com/mattn/go-isatty`, `github.com/mattn/go-localereader`, `github.com/mattn/go-runewidth`, `github.com/muesli/ansi`, `github.com/muesli/cancelreader`, `github.com/muesli/termenv`, `github.com/rivo/uniseg`, `github.com/xo/terminfo` (MIT)
- `golang.org/x/sys`, `golang.org/x/text` (BSD-3-Clause)

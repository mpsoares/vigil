<p><img src="assets/branding/vigil-128.png" alt="Vigil logo" width="96" height="96"></p>

# Vigil visual identity

The shield, watchful eye, and integrated V are the official Vigil logo and app icon.
Use the approved artwork rather than recreating the symbol with fonts or emoji.

| Asset | Purpose |
| --- | --- |
| [Original transparent PNG](assets/branding/vigil-logo.png) | Master artwork; preserve this file when regenerating derivatives |
| [512 px PNG](assets/branding/vigil-512.png) | Product pages, documentation, and presentations |
| [128 px PNG](assets/branding/vigil-128.png) | README, extension branding, and embedded HTML reports |
| [32 px PNG](assets/branding/vigil-32.png) | Browser favicon |
| [180 px PNG](assets/branding/vigil-180.png) | Apple touch icon |
| [Windows ICO](assets/branding/vigil.ico) | Transparent 16, 24, 32, 48, 64, 128, and 256 px frames |

The palette is midnight navy (`#10243A`) and teal (`#24CBB6`). Leave clear space
around the symbol, preserve its square proportions, and use a white backing on
dark surfaces so the shield remains visible. The image contains no text; use
“Vigil” alongside it when a wordmark is needed. Provide meaningful alternative
text when the image identifies the product, or empty alternative text when an
adjacent label already names it.

## Integration and regeneration

The README and documentation site use the assets directly. HTML scan reports and
organization dashboards embed the 128 px PNG as a data URI, keeping reports
self-contained and usable offline. Some email clients block inline images; the
textual report title remains visible. The terminal UI uses the brand teal for its
title and accents; terminal image protocols are not required.

Windows resources are checked in for amd64 and arm64. Ordinary `go build
./cmd/vigil` includes the application icon automatically on Windows, including
cross-compilation from Linux. Linux and macOS CLI binaries have no desktop icon
container. Azure DevOps includes the logo in the extension and task packages.
GitHub Actions only supports its built-in icon names, so `action.yml` retains
the shield icon.

After replacing the master artwork, regenerate derivatives on Windows:

```powershell
pwsh -File scripts/update-branding.ps1
```

The script uses Windows System.Drawing for resizing and a pinned
`github.com/akavel/rsrc@v0.10.2` generator for Windows resources. Go and network
access are required only when regenerating resources, not for normal builds.
Review and commit the regenerated assets together. Release archives include the
branding directory so the bundled README can display the logo.

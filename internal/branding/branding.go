// Package branding embeds Vigil's official logo for offline, standalone reports.
package branding

import (
	_ "embed"
	"encoding/base64"
)

//go:embed logo.png
var logoPNG []byte

// LogoDataURI can be embedded without a network request or companion asset files.
var LogoDataURI = "data:image/png;base64," + base64.StdEncoding.EncodeToString(logoPNG)

// LogoHTML uses a light backing so the navy shield remains visible on dark headers.
func LogoHTML() string {
	return `<img src="` + LogoDataURI + `" alt="Vigil logo" width="48" height="48" style="display:block;background:#ffffff;border-radius:8px;padding:4px;margin:0 0 12px 0;">`
}

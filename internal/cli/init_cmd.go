package cli

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mpsoares/vigil/internal/config"
	"github.com/mpsoares/vigil/internal/model"
	"github.com/mpsoares/vigil/internal/render"
)

// RunInitCommand scaffolds a commented .vigil.yaml repository configuration file
// with detected ecosystem defaults and JSON Schema editor autocomplete header.
func RunInitCommand(args []string, stdout, stderr io.Writer) int {
	target := "."
	outPath := ""
	force := false
	targetSet := false

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "-") {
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
			case "--help", "-h":
				fmt.Fprint(stdout, initHelpText)
				return model.ExitOK
			case "--output", "-o":
				v, err := nextVal()
				if err != nil {
					fmt.Fprintf(stderr, "error: %v\n", err)
					return model.ExitOperationalError
				}
				outPath = strings.TrimSpace(v)
			case "--force", "-f":
				if hasEq {
					fmt.Fprintf(stderr, "error: boolean flag %s does not accept a value\n", name)
					return model.ExitOperationalError
				}
				force = true
			default:
				fmt.Fprintf(stderr, "error: unknown flag %q for 'vigil init'\n", name)
				return model.ExitOperationalError
			}
			continue
		}
		if targetSet {
			fmt.Fprintf(stderr, "error: unexpected extra positional argument %q\n", arg)
			return model.ExitOperationalError
		}
		target = arg
		targetSet = true
	}

	absTarget, err := filepath.Abs(target)
	if err != nil {
		fmt.Fprintf(stderr, "error: resolve target %q: %v\n", target, err)
		return model.ExitOperationalError
	}
	st, err := os.Stat(absTarget)
	if err != nil {
		fmt.Fprintf(stderr, "error: target %q is not accessible: %v\n", target, err)
		return model.ExitOperationalError
	}
	rootDir := absTarget
	if !st.IsDir() {
		rootDir = filepath.Dir(absTarget)
	}

	if outPath == "" {
		outPath = filepath.Join(rootDir, ".vigil.yaml")
	}
	if !force {
		if _, err := os.Stat(outPath); err == nil {
			fmt.Fprintf(stderr, "error: config file %q already exists (pass --force to overwrite)\n", outPath)
			return model.ExitOperationalError
		}
	}

	hasNuGet, hasNPM := detectEcosystemsQuick(rootDir)
	eco := "all"
	switch {
	case hasNuGet && !hasNPM:
		eco = "nuget"
	case hasNPM && !hasNuGet:
		eco = "npm"
	}

	sampleExpiry := time.Now().UTC().AddDate(0, 1, 0).Format("2006-01-02")
	template := fmt.Sprintf(`%s# vigil repository configuration
# CLI flags always override settings defined here.

ecosystem: %s
sources:
  - osv
  # - ghsa
enrich:
  - none
  # - kev
  # - epss

# exclude_paths:
#   - "**/samples/**"
#   - "**/fixtures/**"

# exclude_packages:
#   - "npm:example-pkg"

# filters:
#   min_severity: high
#   prod_only: true
#   exclude_test_projects: true

policy:
  fail_on: high
  fail_on_unknown: false
  fail_on_fixable_only: false
  fail_on_kev: false
  ignore_dev_in_policy: false

# licenses:
#   enabled: false
#   fail_on:
#     - strong-copyleft
#   allow:
#     - package: "npm:example-tool"
#       reason: "Internal CLI build tool only"

# suppressions:
#   - id: CVE-2026-0000
#     package: Example.Package
#     reason: "Mitigated by WAF; upgrade tracked in SEC-123"
#     author: "team@example.com"
#     expires: "%s"
`, config.SchemaHeader, eco, sampleExpiry)

	if err := render.WriteFileAtomic(outPath, []byte(template)); err != nil {
		fmt.Fprintf(stderr, "error: write %q: %v\n", outPath, err)
		return model.ExitOperationalError
	}
	// Validate generated file immediately to guarantee schema compliance.
	if _, err := config.LoadFile(outPath); err != nil {
		fmt.Fprintf(stderr, "error: generated config validation failed: %v\n", err)
		return model.ExitOperationalError
	}

	fmt.Fprintf(stdout, "Created %s (detected ecosystem: %s)\n", outPath, eco)
	return model.ExitOK
}

func detectEcosystemsQuick(rootDir string) (hasNuGet, hasNPM bool) {
	skip := map[string]bool{".git": true, "node_modules": true, "bin": true, "obj": true, ".vs": true}
	_ = filepath.WalkDir(rootDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if skip[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		lower := strings.ToLower(d.Name())
		if strings.HasSuffix(lower, ".csproj") {
			hasNuGet = true
		} else if lower == "package.json" {
			hasNPM = true
		}
		if hasNuGet && hasNPM {
			return fs.SkipAll
		}
		return nil
	})
	return hasNuGet, hasNPM
}

const initHelpText = `vigil init - Scaffold a repository .vigil.yaml configuration file

Usage:
  vigil init [target] [--output <path>] [--force]

Options:
  --output, -o <path>   Destination YAML path (default: <target>/.vigil.yaml)
  --force, -f           Overwrite an existing config file
`

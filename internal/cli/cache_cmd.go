package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/mpsoares/vigil/internal/cache"
	"github.com/mpsoares/vigil/internal/model"
)

// RunCacheCommand executes `vigil cache <info|clean> [options]`.
func RunCacheCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprint(stdout, cacheHelpText)
		return model.ExitOK
	}

	action := strings.ToLower(strings.TrimSpace(args[0]))
	if action != "info" && action != "clean" {
		fmt.Fprintf(stderr, "error: unknown cache subcommand %q (expected 'info' or 'clean')\n", args[0])
		return model.ExitOperationalError
	}

	cacheDir := strings.TrimSpace(os.Getenv("VIGIL_CACHE_DIR"))
	source := "VIGIL_CACHE_DIR"
	if cacheDir == "" {
		source = "default"
	}
	format := "table"
	expiredOnly := false

	rest := args[1:]
	for i := 0; i < len(rest); i++ {
		name, val, hasEq := splitFlag(rest[i])
		nextVal := func() (string, error) {
			if hasEq {
				return val, nil
			}
			if i+1 >= len(rest) {
				return "", fmt.Errorf("flag %s requires a value", name)
			}
			i++
			return rest[i], nil
		}
		switch name {
		case "--help", "-h":
			fmt.Fprint(stdout, cacheHelpText)
			return model.ExitOK
		case "--cache-dir":
			v, err := nextVal()
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return model.ExitOperationalError
			}
			cacheDir = strings.TrimSpace(v)
			source = "--cache-dir"
		case "--format":
			v, err := nextVal()
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return model.ExitOperationalError
			}
			v = strings.ToLower(strings.TrimSpace(v))
			if v != "table" && v != "json" {
				fmt.Fprintf(stderr, "error: invalid --format %q for cache command (expected table or json)\n", v)
				return model.ExitOperationalError
			}
			format = v
		case "--expired-only":
			if hasEq {
				fmt.Fprintf(stderr, "error: boolean flag --expired-only does not accept a value\n")
				return model.ExitOperationalError
			}
			expiredOnly = true
		default:
			fmt.Fprintf(stderr, "error: unknown flag %q for 'vigil cache %s'\n", name, action)
			return model.ExitOperationalError
		}
	}

	if cacheDir == "" {
		defDir, err := cache.DefaultUserDir()
		if err != nil {
			fmt.Fprintf(stderr, "error: could not resolve default cache directory: %v (pass --cache-dir)\n", err)
			return model.ExitOperationalError
		}
		cacheDir = defDir
	}

	st := cache.New(cacheDir, cache.DefaultTTL)
	if action == "info" {
		info, err := st.Stats()
		if err != nil {
			fmt.Fprintf(stderr, "error: inspect cache %q: %v\n", cacheDir, err)
			return model.ExitOperationalError
		}
		if format == "json" {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(map[string]any{
				"source": source,
				"info":   info,
			})
			return model.ExitOK
		}
		fmt.Fprintf(stdout, "vigil Local Cache Info\n")
		fmt.Fprintf(stdout, "  Directory:       %s (%s)\n", info.Dir, source)
		fmt.Fprintf(stdout, "  Exists:          %t\n", info.Exists)
		fmt.Fprintf(stdout, "  Entries:         %d total (%d valid, %d expired, %d corrupt)\n",
			info.TotalEntries, info.ValidEntries, info.ExpiredEntries, info.CorruptEntries)
		fmt.Fprintf(stdout, "  Temp Files:      %d\n", info.TempFiles)
		fmt.Fprintf(stdout, "  Disk Size:       %s (%d bytes)\n", formatByteSize(info.TotalBytes), info.TotalBytes)
		if !info.OldestEntry.IsZero() {
			fmt.Fprintf(stdout, "  Oldest Entry:    %s\n", info.OldestEntry.Format(time.RFC3339))
			fmt.Fprintf(stdout, "  Newest Entry:    %s\n", info.NewestEntry.Format(time.RFC3339))
		}
		return model.ExitOK
	}

	res, err := st.Clean(expiredOnly)
	if err != nil {
		fmt.Fprintf(stderr, "error: clean cache %q: %v\n", cacheDir, err)
		return model.ExitOperationalError
	}
	if format == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"dir":         cacheDir,
			"expiredOnly": expiredOnly,
			"result":      res,
		})
		return model.ExitOK
	}
	mode := "all vigil entries"
	if expiredOnly {
		mode = "expired/corrupt entries"
	}
	fmt.Fprintf(stdout, "Cleaned %s in %s: removed %d entries, %d temp file(s), freed %s\n",
		mode, cacheDir, res.RemovedEntries, res.RemovedTemp, formatByteSize(res.FreedBytes))
	return model.ExitOK
}

func formatByteSize(b int64) string {
	switch {
	case b >= 1024*1024:
		return fmt.Sprintf("%.2f MiB", float64(b)/(1024*1024))
	case b >= 1024:
		return fmt.Sprintf("%.1f KiB", float64(b)/1024)
	default:
		return fmt.Sprintf("%d B", b)
	}
}

const cacheHelpText = `vigil cache - Inspect or clean the local advisory & threat-intelligence disk cache

Usage:
  vigil cache info [--cache-dir <path>] [--format <table|json>]
  vigil cache clean [--expired-only] [--cache-dir <path>] [--format <table|json>]

Notes:
  - Defaults to VIGIL_CACHE_DIR or the OS per-user cache directory (os.UserCacheDir()/vigil/cache).
  - Clean removes only vigil-owned cache files (64-hex .json and .vigil-cache-*.tmp) and never touches unrelated files.
`

package restore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Telemetry records structured subprocess execution metrics for diagnostic logging.
type Telemetry struct {
	DotnetVersion string
	Args          []string
	WorkingDir    string
	Duration      time.Duration
	ExitCode      int
}

// Runner executes opt-in NuGet restore operations.
type Runner interface {
	Restore(ctx context.Context, csprojPath string) (Telemetry, error)
}

// DotnetRunner invokes the dotnet CLI using structured argument arrays (never shell interpolation).
type DotnetRunner struct {
	Binary     string
	Timeout    time.Duration
	VerboseLog func(format string, args ...any)
}

// NewDotnetRunner creates a DotnetRunner with the given timeout.
func NewDotnetRunner(timeout time.Duration, verboseLog func(format string, args ...any)) *DotnetRunner {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &DotnetRunner{
		Binary:     "dotnet",
		Timeout:    timeout,
		VerboseLog: verboseLog,
	}
}

// Restore runs `dotnet restore <csprojPath>` using a structured argument array and captures telemetry.
func (r *DotnetRunner) Restore(ctx context.Context, csprojPath string) (Telemetry, error) {
	bin := r.Binary
	if strings.TrimSpace(bin) == "" {
		bin = "dotnet"
	}

	absProj, err := filepath.Abs(csprojPath)
	if err != nil {
		return Telemetry{}, fmt.Errorf("resolve csproj path: %w", err)
	}
	workDir := filepath.Dir(absProj)
	args := []string{"restore", absProj}

	tel := Telemetry{
		Args:       append([]string(nil), args...),
		WorkingDir: workDir,
	}

	// Capture dotnet --version for subprocess telemetry
	verCtx, verCancel := context.WithTimeout(ctx, minDuration(r.Timeout, 10*time.Second))
	defer verCancel()
	verCmd := exec.CommandContext(verCtx, bin, "--version")
	verCmd.Dir = workDir
	var verOut bytes.Buffer
	verCmd.Stdout = &verOut
	if verErr := verCmd.Run(); verErr != nil {
		if errors.Is(verErr, exec.ErrNotFound) {
			return tel, fmt.Errorf("dotnet executable %q not found on PATH", bin)
		}
		tel.DotnetVersion = "unknown"
	} else {
		tel.DotnetVersion = strings.TrimSpace(verOut.String())
	}

	runCtx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()

	start := time.Now()
	cmd := exec.CommandContext(runCtx, bin, args...)
	cmd.Dir = workDir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	runErr := cmd.Run()
	tel.Duration = time.Since(start)

	if runErr != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			tel.ExitCode = -1
			r.logTelemetry(tel)
			return tel, fmt.Errorf("dotnet restore timed out after %s", r.Timeout)
		}
		if errors.Is(runErr, exec.ErrNotFound) {
			tel.ExitCode = -1
			r.logTelemetry(tel)
			return tel, fmt.Errorf("dotnet executable %q not found on PATH", bin)
		}
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			tel.ExitCode = exitErr.ExitCode()
		} else {
			tel.ExitCode = -1
		}
		r.logTelemetry(tel)

		errDetail := sanitizeCredentials(strings.TrimSpace(stderr.String()))
		if errDetail == "" {
			errDetail = sanitizeCredentials(strings.TrimSpace(stdout.String()))
		}
		if len(errDetail) > 400 {
			errDetail = errDetail[:400] + "..."
		}
		if errDetail != "" {
			return tel, fmt.Errorf("dotnet restore exited with code %d: %s", tel.ExitCode, errDetail)
		}
		return tel, fmt.Errorf("dotnet restore exited with code %d", tel.ExitCode)
	}

	tel.ExitCode = 0
	r.logTelemetry(tel)
	return tel, nil
}

func (r *DotnetRunner) logTelemetry(tel Telemetry) {
	if r.VerboseLog != nil {
		r.VerboseLog(
			"subprocess dotnet (version=%s) args=%q cwd=%q duration=%s exitCode=%d",
			tel.DotnetVersion,
			tel.Args,
			tel.WorkingDir,
			tel.Duration.Round(time.Millisecond),
			tel.ExitCode,
		)
	}
}

func minDuration(a, b time.Duration) time.Duration {
	if a > 0 && a < b {
		return a
	}
	return b
}

func sanitizeCredentials(s string) string {
	fields := strings.Fields(s)
	for i, f := range fields {
		trimmed := strings.Trim(f, "\"'():,;")
		if strings.Contains(trimmed, "://") && strings.Contains(trimmed, "@") {
			if u, err := url.Parse(trimmed); err == nil && u.User != nil {
				u.User = nil
				fields[i] = strings.Replace(f, trimmed, u.String(), 1)
			}
		}
	}
	return strings.Join(fields, " ")
}

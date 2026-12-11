package cli

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"

	"github.com/mpsoares/vigil/internal/model"
	"github.com/mpsoares/vigil/internal/version"
)

func TestParseArgs_Defaults(t *testing.T) {
	opts, err := ParseArgs([]string{"scan"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if opts.Target != "." {
		t.Errorf("expected default target '.', got %q", opts.Target)
	}
	if opts.Ecosystem != "all" {
		t.Errorf("expected default ecosystem 'all', got %q", opts.Ecosystem)
	}
	if opts.Format != "table" {
		t.Errorf("expected default format 'table', got %q", opts.Format)
	}
	if opts.FailOn != "high" {
		t.Errorf("expected default fail-on 'high', got %q", opts.FailOn)
	}
	if opts.TimeoutSeconds != 30 {
		t.Errorf("expected default timeout 30, got %d", opts.TimeoutSeconds)
	}
	if opts.AllowRestore || opts.FailOnUnknown || opts.NoColor || opts.Verbose {
		t.Errorf("expected boolean defaults to be false, got %+v", opts)
	}
}

func TestParseArgs_AllOptionsAndTargetOrder(t *testing.T) {
	args := []string{
		"scan",
		"--ecosystem", "nuget",
		"--format=json",
		"--output", "out/report.json",
		"--fail-on", "medium",
		"--fail-on-unknown",
		"--exclude-path", "**/fixtures/**",
		"--exclude-path=vendor/**",
		"--exclude-package", "npm:lodash*",
		"--exclude-package=nuget:Newtonsoft.Json",
		"--allow-restore",
		"--timeout", "45",
		"--no-color",
		"--verbose",
		"./my-repo",
	}

	opts, err := ParseArgs(args)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if opts.Target != "./my-repo" {
		t.Errorf("target = %q", opts.Target)
	}
	if opts.Ecosystem != "nuget" || opts.Format != "json" || opts.Output != "out/report.json" {
		t.Errorf("unexpected core opts: %+v", opts)
	}
	if opts.FailOn != "medium" || !opts.FailOnUnknown || !opts.AllowRestore || opts.TimeoutSeconds != 45 || !opts.NoColor || !opts.Verbose {
		t.Errorf("unexpected flag opts: %+v", opts)
	}
	if len(opts.ExcludePaths) != 2 || opts.ExcludePaths[0] != "**/fixtures/**" || opts.ExcludePaths[1] != "vendor/**" {
		t.Errorf("unexpected exclude paths: %v", opts.ExcludePaths)
	}
	if len(opts.ExcludePackages) != 2 {
		t.Fatalf("expected 2 package exclusions, got %d", len(opts.ExcludePackages))
	}
	if opts.ExcludePackages[0].Ecosystem != model.EcosystemNPM || opts.ExcludePackages[0].Pattern != "lodash*" {
		t.Errorf("unexpected first package exclusion: %+v", opts.ExcludePackages[0])
	}
	if opts.ExcludePackages[1].Ecosystem != model.EcosystemNuGet || opts.ExcludePackages[1].Pattern != "Newtonsoft.Json" {
		t.Errorf("unexpected second package exclusion: %+v", opts.ExcludePackages[1])
	}
}

func TestParseArgs_InvalidInputs(t *testing.T) {
	cases := [][]string{
		{"scan", "--unknown-flag"},
		{"scan", "--ecosystem", "pypi"},
		{"scan", "--format", "pdf"},
		{"scan", "--split-by", "team"},
		{"scan", "--split-by", "service"},
		{"scan", "--output-dir", "out"},
		{"scan", "--split-by", "service", "--output-dir", "out", "--output", "file.md"},
		{"scan", "--fail-on", "severe"},
		{"scan", "--timeout", "0"},
		{"scan", "--timeout", "-5"},
		{"scan", "--timeout", "abc"},
		{"scan", "--exclude-package", "lodash"},
		{"scan", "--exclude-package", "pypi:requests"},
		{"scan", "--exclude-package", "npm:"},
		{"scan", "--exclude-path"},
		{"scan", "--output", ""},
		{"scan", "--no-color=true"},
		{"scan", "dir1", "dir2"},
		{"scan", "--tui", "--no-tui"},
		{"dir1", "dir2"},
	}

	for _, tc := range cases {
		if _, err := ParseArgs(tc); err == nil {
			t.Errorf("expected error for args %v, got nil", tc)
		}
	}
}

func TestApp_HelpAndVersionAndStreamSeparation(t *testing.T) {
	// --help
	var out, errBuf bytes.Buffer
	app := &App{Stdout: &out, Stderr: &errBuf}
	code := app.Run(context.Background(), []string{"--help"})
	if code != model.ExitOK {
		t.Fatalf("expected exit 0 for --help, got %d", code)
	}
	if errBuf.Len() != 0 {
		t.Errorf("expected empty stderr for --help, got %q", errBuf.String())
	}
	if !strings.Contains(out.String(), "api.osv.dev") {
		t.Errorf("expected privacy notice referencing api.osv.dev in --help output")
	}

	// scan --help
	out.Reset()
	errBuf.Reset()
	code = app.Run(context.Background(), []string{"scan", "--help"})
	if code != model.ExitOK {
		t.Fatalf("expected exit 0 for scan --help, got %d", code)
	}

	// --version
	out.Reset()
	errBuf.Reset()
	code = app.Run(context.Background(), []string{"--version"})
	if code != model.ExitOK {
		t.Fatalf("expected exit 0 for --version, got %d", code)
	}
	if strings.TrimSpace(out.String()) != "vigil "+version.Version {
		t.Errorf("unexpected --version output: %q", out.String())
	}
	if errBuf.Len() != 0 {
		t.Errorf("expected empty stderr for --version, got %q", errBuf.String())
	}

	// invalid CLI args -> exit 2, stderr only, stdout empty
	out.Reset()
	errBuf.Reset()
	code = app.Run(context.Background(), []string{"scan", "--format", "xml"})
	if code != model.ExitOperationalError {
		t.Fatalf("expected exit 2 for invalid args, got %d", code)
	}
	if out.Len() != 0 {
		t.Errorf("expected empty stdout on CLI error, got %q", out.String())
	}
	if !strings.Contains(errBuf.String(), "invalid --format") {
		t.Errorf("expected error message on stderr, got %q", errBuf.String())
	}
}

func TestApp_StreamSeparationDuringScan(t *testing.T) {
	var out, errBuf bytes.Buffer
	app := &App{
		Stdout: &out,
		Stderr: &errBuf,
		ScanHandler: func(ctx context.Context, opts Options, stdout, stderr io.Writer) int {
			if opts.Verbose {
				stderr.Write([]byte("diagnostic log\n"))
			}
			stdout.Write([]byte(`{"ok":true}` + "\n"))
			return model.ExitOK
		},
	}

	code := app.Run(context.Background(), []string{"scan", "--format", "json", "--verbose"})
	if code != model.ExitOK {
		t.Fatalf("expected exit 0, got %d", code)
	}
	if strings.TrimSpace(out.String()) != `{"ok":true}` {
		t.Errorf("stdout contaminated: %q", out.String())
	}
	if !strings.Contains(errBuf.String(), "diagnostic log") {
		t.Errorf("expected verbose diagnostics on stderr, got %q", errBuf.String())
	}
}

func TestComputeExitCode_Precedence(t *testing.T) {
	cases := []struct {
		assessment model.AssessmentStatus
		policy     model.PolicyStatus
		want       int
	}{
		{model.AssessmentComplete, model.PolicyPass, 0},
		{model.AssessmentComplete, model.PolicyFail, 1},
		{model.AssessmentComplete, model.PolicyNotEvaluated, 2},
		{model.AssessmentPartial, model.PolicyPass, 2},
		{model.AssessmentPartial, model.PolicyFail, 2},
		{model.AssessmentPartial, model.PolicyNotEvaluated, 2},
		{model.AssessmentFailed, model.PolicyPass, 2},
		{model.AssessmentFailed, model.PolicyFail, 2},
		{model.AssessmentFailed, model.PolicyNotEvaluated, 2},
	}
	for _, tc := range cases {
		got := model.ComputeExitCode(tc.assessment, tc.policy)
		if got != tc.want {
			t.Errorf("ComputeExitCode(%s, %s) = %d, want %d", tc.assessment, tc.policy, got, tc.want)
		}
	}
}

package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mpsoares/vigil/internal/advisory"
	"github.com/mpsoares/vigil/internal/discovery"
	"github.com/mpsoares/vigil/internal/engine"
	"github.com/mpsoares/vigil/internal/enrich"
	"github.com/mpsoares/vigil/internal/model"
	"github.com/mpsoares/vigil/internal/render"
	"github.com/mpsoares/vigil/internal/restore"
	"github.com/mpsoares/vigil/internal/version"
)

const (
	scopeDisclaimerText    = "Results apply strictly to the assessed local dependency inventories listed in this report, queried against the configured advisory source at the scan timestamp. Excluded, unassessed, unsupported, failed, and unresolved items are outside scanned coverage."
	assessmentBoundaryText = "A finding indicates that an exact resolved package version matches a published advisory. V1 does not evaluate code reachability, exploitability, or upgrade compatibility."
)

// ScanDependencies allows injecting providers, enrichers, restore runners, and deterministic clocks in tests.
type ScanDependencies struct {
	ProviderFactory  func(opts Options, verboseLog func(string, ...any)) advisory.AdvisoryProvider
	EnricherFactory  func(opts Options, verboseLog func(string, ...any)) []enrich.Enricher
	RestoreFactory   func(opts Options, verboseLog func(string, ...any)) restore.Runner
	Clock            func() time.Time
}

// ScanOutcome holds both the rendered report and the full active (unfiltered) findings list
// so interactive consumers (such as the TUI) can toggle display filters instantaneously without re-querying OSV.
type ScanOutcome struct {
	Report            model.AssessmentReport
	AllActiveFindings []model.Finding
	TargetError       error
}

// ExecuteScan runs the full discovery, exclusion, OSV advisory lookup, finding engine,
// filtering, and policy evaluation pipeline without writing to stdout/files.
func ExecuteScan(ctx context.Context, opts Options, deps ScanDependencies, verboseLog func(string, ...any)) ScanOutcome {
	if verboseLog == nil {
		verboseLog = func(string, ...any) {}
	}

	nowFn := deps.Clock
	if nowFn == nil {
		nowFn = time.Now
	}
	scanTS := model.NewUTCString(nowFn())

	var provider advisory.AdvisoryProvider
	if deps.ProviderFactory != nil {
		provider = deps.ProviderFactory(opts, verboseLog)
	} else {
		provider = buildDefaultProvider(opts, nowFn, verboseLog)
	}

	var restoreFn discovery.RestoreFunc
	if opts.AllowRestore {
		var runner restore.Runner
		if deps.RestoreFactory != nil {
			runner = deps.RestoreFactory(opts, verboseLog)
		} else {
			runner = restore.NewDotnetRunner(time.Duration(opts.TimeoutSeconds)*time.Second, verboseLog)
		}
		restoreFn = func(rctx context.Context, csprojPath string) error {
			_, err := runner.Restore(rctx, csprojPath)
			return err
		}
	}

	verboseLog("starting scan of target %q (ecosystem=%s, allow-restore=%t)", opts.Target, opts.Ecosystem, opts.AllowRestore)

	discRes, discErr := discovery.DiscoverAndParse(ctx, discovery.Options{
		Target:       opts.Target,
		Ecosystem:    opts.Ecosystem,
		ExcludePaths: opts.ExcludePaths,
		AllowRestore: opts.AllowRestore,
		RestoreFn:    restoreFn,
		VerboseLog:   verboseLog,
	})

	displayTarget := opts.Target
	if abs, err := filepath.Abs(opts.Target); err == nil {
		displayTarget = abs
	}

	report := model.AssessmentReport{
		Metadata: model.ReportMetadata{
			SchemaVersion:      version.SchemaVersion,
			ToolVersion:        version.Version,
			ScanTimestamp:      scanTS,
			TargetPath:         displayTarget,
			AdvisorySource:     provider.Name(),
			EffectiveOptions:   opts.ToEffectiveOptions(),
			AssessedFiles:      discRes.AssessedFiles,
			ScopeDisclaimer:    scopeDisclaimerText,
			AssessmentBoundary: assessmentBoundaryText,
		},
		Coverage:          discRes.Coverage,
		Findings:          []model.Finding{},
		OperationalErrors: append([]model.OperationalError{}, discRes.OperationalErrors...),
	}

	if discErr != nil {
		report.AssessmentStatus = model.AssessmentFailed
		report.PolicyStatus = model.PolicyNotEvaluated
		report.OperationalErrors = append(report.OperationalErrors, model.OperationalError{
			Code:    "TARGET_ERROR",
			Scope:   opts.Target,
			Message: discErr.Error(),
		})
		return ScanOutcome{Report: report, AllActiveFindings: []model.Finding{}, TargetError: discErr}
	}

	// Apply --exclude-package rules (excluded from OSV queries, retained in coverage summary)
	rules := make([]engine.PackageExclusionRule, len(opts.ExcludePackages))
	for i, pe := range opts.ExcludePackages {
		rules[i] = engine.PackageExclusionRule{
			Raw:       pe.Raw,
			Ecosystem: pe.Ecosystem,
			Pattern:   pe.Pattern,
		}
	}
	queryableOccs, excludedPkgs := engine.FilterExcludedPackages(discRes.Occurrences, rules)
	report.Coverage.ExcludedPackages = excludedPkgs

	// Check if no assessable projects were found
	if report.Coverage.Assessed == 0 {
		report.AssessmentStatus = model.AssessmentFailed
		report.PolicyStatus = model.PolicyNotEvaluated
		report.OperationalErrors = append(report.OperationalErrors, model.OperationalError{
			Code:    "NO_ASSESSABLE_PROJECTS",
			Scope:   opts.Target,
			Message: "no assessable NuGet or npm dependency inventories were found in target",
		})
		return ScanOutcome{Report: report, AllActiveFindings: []model.Finding{}}
	}

	// Extract coordinates and query advisory provider
	coords := make([]model.PackageCoordinate, len(queryableOccs))
	for i, occ := range queryableOccs {
		coords[i] = model.PackageCoordinate{
			Ecosystem:       occ.Ecosystem,
			Name:            occ.Name,
			ResolvedVersion: occ.ResolvedVersion,
		}
	}

	queryRes, qErr := provider.QueryAdvisories(ctx, coords)
	if qErr != nil {
		report.AssessmentStatus = model.AssessmentFailed
		report.PolicyStatus = model.PolicyNotEvaluated
		report.OperationalErrors = append(report.OperationalErrors, model.OperationalError{
			Code:    "ADVISORY_PROVIDER_ERROR",
			Message: qErr.Error(),
		})
		return ScanOutcome{Report: report, AllActiveFindings: []model.Finding{}}
	}

	report.Metadata.WithdrawnFiltered = queryRes.WithdrawnFiltered
	report.OperationalErrors = append(report.OperationalErrors, queryRes.OperationalErrors...)

	// Build findings, apply advisory exclusions, threat-intel enrichment, display filters, and sorting
	allFindings, _ := engine.BuildFindings(queryableOccs, queryRes)
	activeFindings, excludedAdvs := engine.ExcludeAdvisories(allFindings, opts.ExcludeAdvisories)
	report.Coverage.ExcludedAdvisories = excludedAdvs

	// Run optional threat-intelligence enrichers (CISA KEV, FIRST EPSS)
	var enrichers []enrich.Enricher
	if deps.EnricherFactory != nil {
		enrichers = deps.EnricherFactory(opts, verboseLog)
	} else {
		enrichers = buildDefaultEnrichers(opts, verboseLog)
	}
	for _, enr := range enrichers {
		report.Metadata.EnrichmentSources = append(report.Metadata.EnrichmentSources, enr.Name())
		enriched, enrErrs := enr.Enrich(ctx, activeFindings)
		activeFindings = enriched
		if len(enrErrs) > 0 {
			report.OperationalErrors = append(report.OperationalErrors, enrErrs...)
		}
	}

	filteredFindings := engine.FilterFindings(activeFindings, engine.FilterOptions{
		Severities:      opts.Severities,
		MinSeverity:     opts.MinSeverity,
		FixableOnly:     opts.FixableOnly,
		UnfixableOnly:   opts.UnfixableOnly,
		KEVOnly:         opts.KEVOnly,
		MinEPSS:         opts.MinEPSS,
		ProdOnly:            opts.ProdOnly,
		ExcludeOptional:     opts.ExcludeOptional,
		ExcludeTestProjects: opts.ExcludeTestProjects,
		QuickWinsOnly:       opts.QuickWinsOnly,
		DirectOnly:          opts.DirectOnly,
	})
	engine.SortFindings(filteredFindings, opts.Sort)

	report.Findings = filteredFindings
	report.Metrics = engine.ComputeMetrics(filteredFindings, len(activeFindings))

	// Determine assessmentStatus
	switch {
	case queryRes.Failed:
		report.AssessmentStatus = model.AssessmentFailed
	case queryRes.Partial || len(report.OperationalErrors) > 0 || report.Coverage.Failed > 0:
		report.AssessmentStatus = model.AssessmentPartial
	default:
		report.AssessmentStatus = model.AssessmentComplete
	}

	policyFindings := activeFindings
	if opts.FilterAffectsPolicy {
		policyFindings = filteredFindings
	}
	report.PolicyStatus = engine.EvaluatePolicyWithOptions(report.AssessmentStatus, policyFindings, report.Coverage, engine.PolicyOptions{
		FailOn:            opts.FailOn,
		FailOnUnknown:     opts.FailOnUnknown,
		FailOnFixableOnly: opts.FailOnFixableOnly,
		FailOnKEV:         opts.FailOnKEV,
		FailOnEPSS:        opts.FailOnEPSS,
		IgnoreDevInPolicy: opts.IgnoreDevInPolicy,
		FailOnUnassessed:  opts.FailOnUnassessed,
		MinCoverage:       opts.MinCoverage,
	})

	return ScanOutcome{
		Report:            report,
		AllActiveFindings: activeFindings,
	}
}

// NewDefaultScanHandler returns the production scan handler wired to OSV and structured dotnet restore.
func NewDefaultScanHandler(deps ScanDependencies) ScanHandler {
	return func(ctx context.Context, opts Options, stdout, stderr io.Writer) int {
		verboseLog := func(format string, args ...any) {
			if opts.Verbose {
				fmt.Fprintf(stderr, "[verbose] "+format+"\n", args...)
			}
		}

		outcome := ExecuteScan(ctx, opts, deps, verboseLog)
		if outcome.TargetError != nil {
			fmt.Fprintf(stderr, "error: %s\n", outcome.TargetError.Error())
		}
		return emitAndExit(outcome.Report, opts, stdout, stderr)
	}
}

func emitAndExit(report model.AssessmentReport, opts Options, stdout, stderr io.Writer) int {
	var formatted []byte
	var err error

	renderOpts := render.RenderOptions{
		UseColor:     !opts.NoColor && opts.Output == "" && isTerminalWriter(stdout),
		GroupBy:      opts.GroupBy,
		View:         opts.View,
		Sort:         opts.Sort,
		Limit:        opts.Limit,
		ShowCoverage: opts.ShowCoverage,
		MaxWidth:     opts.MaxWidth,
	}

	if opts.SplitBy != "" && opts.OutputDir != "" {
		summary, err := render.WriteSplitReports(report, opts.SplitBy, opts.Format, opts.OutputDir, renderOpts)
		if err != nil {
			fmt.Fprintf(stderr, "error: failed to write split reports to %q: %v\n", opts.OutputDir, err)
			return model.ExitOperationalError
		}
		fmt.Fprintf(stdout, "Generated %d %s work-item report(s) in %s (index: %s)\n",
			len(summary.Entries), opts.Format, summary.OutputDir, summary.IndexPath)
		return model.ComputeExitCode(report.AssessmentStatus, report.PolicyStatus)
	}

	switch opts.Format {
	case "json":
		formatted, err = render.FormatJSON(report)
	case "action-md":
		formatted = render.FormatActionMarkdown(report)
	case "html":
		formatted = render.FormatHTML(report)
	case "markdown":
		formatted = render.FormatMarkdown(report, renderOpts)
	case "sarif":
		formatted, err = render.FormatSARIF(report)
	case "csv":
		formatted, err = render.FormatCSV(report)
	default:
		formatted = render.FormatTableWithOptions(report, renderOpts)
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to format %s report: %v\n", opts.Format, err)
		return model.ExitOperationalError
	}

	if opts.Output != "" {
		if err := render.WriteFileAtomic(opts.Output, formatted); err != nil {
			fmt.Fprintf(stderr, "error: failed to write output file %q: %v\n", opts.Output, err)
			return model.ExitOperationalError
		}
		if opts.Verbose {
			fmt.Fprintf(stderr, "[verbose] wrote %s report atomically to %s\n", opts.Format, opts.Output)
		}
	} else {
		if _, err := stdout.Write(formatted); err != nil {
			fmt.Fprintf(stderr, "error: failed to write report to stdout: %v\n", err)
			return model.ExitOperationalError
		}
	}

	return model.ComputeExitCode(report.AssessmentStatus, report.PolicyStatus)
}

func buildDefaultProvider(opts Options, nowFn func() time.Time, verboseLog func(string, ...any)) advisory.AdvisoryProvider {
	timeout := time.Duration(opts.TimeoutSeconds) * time.Second
	sources := opts.Sources
	if len(sources) == 0 {
		sources = []string{"osv"}
	}
	providers := make([]advisory.AdvisoryProvider, 0, len(sources))
	for _, src := range sources {
		lower := strings.ToLower(src)
		switch {
		case lower == "osv":
			p := advisory.NewOSVProvider(timeout, verboseLog)
			p.Clock = nowFn
			providers = append(providers, p)
		case lower == "ghsa":
			p := advisory.NewGHSAProvider(timeout, verboseLog)
			p.Clock = nowFn
			providers = append(providers, p)
		case strings.HasPrefix(lower, "local:"):
			p := advisory.NewLocalOSVProvider(strings.TrimSpace(src[len("local:"):]), verboseLog)
			p.Clock = nowFn
			providers = append(providers, p)
		}
	}
	return advisory.NewCompositeProvider(providers...)
}

func buildDefaultEnrichers(opts Options, verboseLog func(string, ...any)) []enrich.Enricher {
	if len(opts.Enrichments) == 0 {
		return nil
	}
	timeout := time.Duration(opts.TimeoutSeconds) * time.Second
	var out []enrich.Enricher
	for _, e := range opts.Enrichments {
		switch strings.ToLower(e) {
		case "kev":
			out = append(out, enrich.NewKEVEnricher(timeout, verboseLog))
		case "epss":
			out = append(out, enrich.NewEPSSEnricher(timeout, verboseLog))
		}
	}
	return out
}

func isTerminalWriter(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	if err != nil {
		return false
	}
	return (st.Mode() & os.ModeCharDevice) != 0
}

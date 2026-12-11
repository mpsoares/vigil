package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"pkg-assess/internal/advisory"
	"pkg-assess/internal/discovery"
	"pkg-assess/internal/engine"
	"pkg-assess/internal/model"
	"pkg-assess/internal/render"
	"pkg-assess/internal/restore"
	"pkg-assess/internal/version"
)

const (
	scopeDisclaimerText    = "Results apply strictly to the assessed local dependency inventories listed in this report, queried against the configured advisory source at the scan timestamp. Excluded, unassessed, unsupported, failed, and unresolved items are outside scanned coverage."
	assessmentBoundaryText = "A finding indicates that an exact resolved package version matches a published advisory. V1 does not evaluate code reachability, exploitability, or upgrade compatibility."
)

// ScanDependencies allows injecting providers, restore runners, and deterministic clocks in tests.
type ScanDependencies struct {
	ProviderFactory func(opts Options, verboseLog func(string, ...any)) advisory.AdvisoryProvider
	RestoreFactory  func(opts Options, verboseLog func(string, ...any)) restore.Runner
	Clock           func() time.Time
}

// NewDefaultScanHandler returns the production scan handler wired to OSV and structured dotnet restore.
func NewDefaultScanHandler(deps ScanDependencies) ScanHandler {
	return func(ctx context.Context, opts Options, stdout, stderr io.Writer) int {
		verboseLog := func(format string, args ...any) {
			if opts.Verbose {
				fmt.Fprintf(stderr, "[verbose] "+format+"\n", args...)
			}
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
			p := advisory.NewOSVProvider(time.Duration(opts.TimeoutSeconds)*time.Second, verboseLog)
			p.Clock = nowFn
			provider = p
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

		report := model.AssessmentReport{
			Metadata: model.ReportMetadata{
				SchemaVersion:      version.SchemaVersion,
				ToolVersion:        version.Version,
				ScanTimestamp:      scanTS,
				TargetPath:         opts.Target,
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
			fmt.Fprintf(stderr, "error: %s\n", discErr.Error())
			return emitAndExit(report, opts, stdout, stderr)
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
			return emitAndExit(report, opts, stdout, stderr)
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
			return emitAndExit(report, opts, stdout, stderr)
		}

		report.Metadata.WithdrawnFiltered = queryRes.WithdrawnFiltered
		report.OperationalErrors = append(report.OperationalErrors, queryRes.OperationalErrors...)

		// Build findings, apply advisory exclusions, display filters, and sorting
		allFindings, _ := engine.BuildFindings(queryableOccs, queryRes)
		activeFindings, excludedAdvs := engine.ExcludeAdvisories(allFindings, opts.ExcludeAdvisories)
		report.Coverage.ExcludedAdvisories = excludedAdvs

		filteredFindings := engine.FilterFindings(activeFindings, engine.FilterOptions{
			Severities:      opts.Severities,
			MinSeverity:     opts.MinSeverity,
			FixableOnly:     opts.FixableOnly,
			UnfixableOnly:   opts.UnfixableOnly,
			ProdOnly:        opts.ProdOnly,
			ExcludeOptional: opts.ExcludeOptional,
			DirectOnly:      opts.DirectOnly,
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
			IgnoreDevInPolicy: opts.IgnoreDevInPolicy,
			FailOnUnassessed:  opts.FailOnUnassessed,
			MinCoverage:       opts.MinCoverage,
		})

		return emitAndExit(report, opts, stdout, stderr)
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

	switch opts.Format {
	case "json":
		formatted, err = render.FormatJSON(report)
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

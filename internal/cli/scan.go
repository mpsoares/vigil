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
	"github.com/mpsoares/vigil/internal/cache"
	"github.com/mpsoares/vigil/internal/config"
	"github.com/mpsoares/vigil/internal/discovery"
	"github.com/mpsoares/vigil/internal/engine"
	"github.com/mpsoares/vigil/internal/enrich"
	"github.com/mpsoares/vigil/internal/fix"
	"github.com/mpsoares/vigil/internal/health"
	"github.com/mpsoares/vigil/internal/license"
	"github.com/mpsoares/vigil/internal/model"
	"github.com/mpsoares/vigil/internal/reachability"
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
	ProviderFactory func(opts Options, verboseLog func(string, ...any)) advisory.AdvisoryProvider
	EnricherFactory func(opts Options, verboseLog func(string, ...any)) []enrich.Enricher
	RestoreFactory  func(opts Options, verboseLog func(string, ...any)) restore.Runner
	Clock           func() time.Time
	FixRunner       fix.CommandRunner
}

// ScanOutcome holds both the rendered report and the full active (unfiltered) findings list
// so interactive consumers (such as the TUI) can toggle display filters instantaneously without re-querying OSV.
type ScanOutcome struct {
	Report            model.AssessmentReport
	AllActiveFindings []model.Finding
	Occurrences       []model.PackageOccurrence
	Warnings          []string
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

	// Discover and apply repository vigil.yaml / .vigil.yaml (or explicit --config)
	cfg, cfgPath, cfgWarnings, cfgErr := config.DiscoverAndLoadWithWarnings(opts.Target, opts.ConfigPath)
	if cfgErr == nil && cfg != nil {
		cfgErr = opts.ApplyConfig(cfg, cfgPath)
	}
	if cfgErr != nil {
		report := model.AssessmentReport{
			Metadata: model.ReportMetadata{
				SchemaVersion:      version.SchemaVersion,
				ToolVersion:        version.Version,
				ScanTimestamp:      scanTS,
				TargetPath:         opts.Target,
				ConfigPath:         cfgPath,
				EffectiveOptions:   opts.ToEffectiveOptions(),
				ScopeDisclaimer:    scopeDisclaimerText,
				AssessmentBoundary: assessmentBoundaryText,
			},
			AssessmentStatus: model.AssessmentFailed,
			PolicyStatus:     model.PolicyNotEvaluated,
			Findings:         []model.Finding{},
			OperationalErrors: []model.OperationalError{{
				Code:    "CONFIG_ERROR",
				Scope:   cfgPath,
				Message: cfgErr.Error(),
			}},
		}
		return ScanOutcome{Report: report, AllActiveFindings: []model.Finding{}, TargetError: cfgErr}
	}
	if cfgPath != "" {
		verboseLog("loaded repository config from %s", cfgPath)
	}

	// Validate and load baseline JSON report up front so invalid baselines exit 2 immediately.
	var baselineReport *model.AssessmentReport
	if strings.TrimSpace(opts.Baseline) != "" {
		br, bErr := engine.LoadBaseline(opts.Baseline)
		if bErr != nil {
			report := model.AssessmentReport{
				Metadata: model.ReportMetadata{
					SchemaVersion:      version.SchemaVersion,
					ToolVersion:        version.Version,
					ScanTimestamp:      scanTS,
					TargetPath:         opts.Target,
					ConfigPath:         opts.ConfigPath,
					EffectiveOptions:   opts.ToEffectiveOptions(),
					ScopeDisclaimer:    scopeDisclaimerText,
					AssessmentBoundary: assessmentBoundaryText,
				},
				AssessmentStatus: model.AssessmentFailed,
				PolicyStatus:     model.PolicyNotEvaluated,
				Findings:         []model.Finding{},
				OperationalErrors: []model.OperationalError{{
					Code:    "BASELINE_ERROR",
					Scope:   opts.Baseline,
					Message: bErr.Error(),
				}},
			}
			return ScanOutcome{Report: report, AllActiveFindings: []model.Finding{}, TargetError: bErr}
		}
		baselineReport = &br
		verboseLog("loaded baseline report from %s (%d baseline findings)", opts.Baseline, len(br.Findings))
	} else if opts.FailOnNewOnly {
		bErr := fmt.Errorf("--fail-on-new-only requires --baseline <report.json>")
		report := model.AssessmentReport{
			Metadata: model.ReportMetadata{
				SchemaVersion:      version.SchemaVersion,
				ToolVersion:        version.Version,
				ScanTimestamp:      scanTS,
				TargetPath:         opts.Target,
				ConfigPath:         opts.ConfigPath,
				EffectiveOptions:   opts.ToEffectiveOptions(),
				ScopeDisclaimer:    scopeDisclaimerText,
				AssessmentBoundary: assessmentBoundaryText,
			},
			AssessmentStatus: model.AssessmentFailed,
			PolicyStatus:     model.PolicyNotEvaluated,
			Findings:         []model.Finding{},
			OperationalErrors: []model.OperationalError{{
				Code:    "BASELINE_ERROR",
				Message: bErr.Error(),
			}},
		}
		return ScanOutcome{Report: report, AllActiveFindings: []model.Finding{}, TargetError: bErr}
	}

	var cacheStore *cache.Store
	if !opts.NoCache && strings.TrimSpace(opts.CacheDir) != "" {
		cacheStore = cache.New(opts.CacheDir, opts.CacheTTL)
		cacheStore.Clock = nowFn
		verboseLog("local disk cache enabled (dir=%s, ttl=%s)", cacheStore.Dir, cacheStore.TTL)
		defer func() {
			gcRes := cacheStore.MaybeGC()
			if gcRes.RemovedEntries > 0 || gcRes.RemovedTemp > 0 {
				verboseLog("local disk cache GC: removed %d entries, %d temp files (%d bytes)", gcRes.RemovedEntries, gcRes.RemovedTemp, gcRes.FreedBytes)
			}
		}()
	}

	var provider advisory.AdvisoryProvider
	if deps.ProviderFactory != nil {
		provider = deps.ProviderFactory(opts, verboseLog)
		if cacheStore != nil && !isLocalOnlySources(opts.Sources) {
			provider = advisory.NewCachedProvider(provider, cacheStore, verboseLog)
		}
	} else {
		provider = buildDefaultProvider(opts, cacheStore, nowFn, verboseLog)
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
		Target:          opts.Target,
		Ecosystem:       opts.Ecosystem,
		Images:          opts.Images,
		ExcludePaths:    opts.ExcludePaths,
		AllowRestore:    opts.AllowRestore,
		IncludeLicenses: opts.Licenses,
		RestoreFn:       restoreFn,
		VerboseLog:      verboseLog,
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
			ConfigPath:         opts.ConfigPath,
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

	// Classify opt-in package licenses (zero network calls) when --licenses / license policy gates are active.
	if opts.Licenses {
		var tierOverrides map[string]string
		var allowRules []config.LicenseAllowRule
		if opts.Config != nil {
			tierOverrides = opts.Config.Licenses.Tiers
			allowRules = opts.Config.Licenses.Allow
		}
		ignoreDevLic := opts.IgnoreDevInPolicy || (opts.FilterAffectsPolicy && opts.ProdOnly)
		annotated, licSummary := license.BuildInventoryWithPolicy(discRes.Occurrences, license.PolicyOptions{
			FailOnTiers:   opts.FailOnLicense,
			AllowTiers:    opts.AllowLicenseTiers,
			DenyTiers:     opts.DenyLicenseTiers,
			AllowLicenses: opts.AllowLicenses,
			DenyLicenses:  opts.DenyLicenses,
			IgnoreDev:     ignoreDevLic,
			Overrides:     tierOverrides,
			AllowRules:    allowRules,
			Now:           nowFn(),
		})
		discRes.Occurrences = annotated
		report.Licenses = licSummary
	}

	// Optional supply-chain signals: zero-network typosquat heuristics & opt-in registry health checks.
	if opts.Typosquat {
		report.SupplyChainSignals = append(report.SupplyChainSignals, health.DetectTyposquats(discRes.Occurrences)...)
	}
	if opts.Health {
		hc := health.NewChecker(time.Duration(opts.TimeoutSeconds)*time.Second, opts.AbandonedMonths, cacheStore, verboseLog)
		hc.Clock = nowFn
		hSigs, hErrs := hc.Check(ctx, discRes.Occurrences)
		report.SupplyChainSignals = append(report.SupplyChainSignals, hSigs...)
		if len(hErrs) > 0 {
			report.OperationalErrors = append(report.OperationalErrors, hErrs...)
		}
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

	// Build findings, apply advisory exclusions, structured expiring suppressions, threat-intel enrichment, display filters, and sorting
	allFindings, _ := engine.BuildFindings(queryableOccs, queryRes)
	activeFindings, excludedAdvs := engine.ExcludeAdvisories(allFindings, opts.ExcludeAdvisories)
	report.Coverage.ExcludedAdvisories = excludedAdvs

	if opts.Config != nil && len(opts.Config.Suppressions) > 0 {
		var suppressed []model.SuppressedFinding
		var expired []model.ExpiredSuppressionWarning
		activeFindings, suppressed, expired = engine.ApplySuppressions(activeFindings, opts.Config.Suppressions, nowFn())
		report.SuppressedFindings = suppressed
		report.ExpiredSuppressions = expired
		for _, exp := range expired {
			verboseLog("warning: %s", exp.Message)
		}
	}

	// Run optional threat-intelligence enrichers (CISA KEV, FIRST EPSS)
	var enrichers []enrich.Enricher
	if deps.EnricherFactory != nil {
		enrichers = deps.EnricherFactory(opts, verboseLog)
		for i, enr := range enrichers {
			if cacheStore != nil {
				enrichers[i] = enrich.NewCachedEnricher(enr, cacheStore, verboseLog)
			}
		}
	} else {
		enrichers = buildDefaultEnrichers(opts, cacheStore, verboseLog)
	}
	for _, enr := range enrichers {
		report.Metadata.EnrichmentSources = append(report.Metadata.EnrichmentSources, enr.Name())
		enriched, enrErrs := enr.Enrich(ctx, activeFindings)
		activeFindings = enriched
		if len(enrErrs) > 0 {
			report.OperationalErrors = append(report.OperationalErrors, enrErrs...)
		}
	}

	// Classify findings against baseline report (after KEV enrichment so newly-KEV existing findings are detected).
	if baselineReport != nil {
		var baseSum *model.BaselineSummary
		activeFindings, baseSum = engine.ApplyBaseline(activeFindings, *baselineReport, opts.Baseline)
		report.BaselineSummary = baseSum
	}

	// Optional static package-level import & compiled PE assembly reference reachability analysis
	if opts.Reachability {
		activeFindings = reachability.Analyze(discRes.RootDir, activeFindings)
	}

	filteredFindings := engine.FilterFindings(activeFindings, engine.FilterOptions{
		Severities:          opts.Severities,
		MinSeverity:         opts.MinSeverity,
		FixableOnly:         opts.FixableOnly,
		UnfixableOnly:       opts.UnfixableOnly,
		KEVOnly:             opts.KEVOnly,
		MinEPSS:             opts.MinEPSS,
		ProdOnly:            opts.ProdOnly,
		ExcludeOptional:     opts.ExcludeOptional,
		ExcludeTestProjects: opts.ExcludeTestProjects,
		QuickWinsOnly:       opts.QuickWinsOnly,
		DirectOnly:          opts.DirectOnly,
		ReachableOnly:       opts.ReachableOnly,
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
		FailOnMalicious:   opts.FailOnMalicious,
		FailOnEPSS:        opts.FailOnEPSS,
		IgnoreDevInPolicy: opts.IgnoreDevInPolicy,
		FailOnUnassessed:  opts.FailOnUnassessed,
		MinCoverage:       opts.MinCoverage,
		FailOnNewOnly:     opts.FailOnNewOnly,
	})
	if report.Licenses != nil && len(report.Licenses.PolicyViolations) > 0 && report.AssessmentStatus != model.AssessmentFailed {
		report.PolicyStatus = model.PolicyFail
	}

	return ScanOutcome{
		Report:            report,
		AllActiveFindings: activeFindings,
		Occurrences:       discRes.Occurrences,
		Warnings:          cfgWarnings,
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
		for _, w := range outcome.Warnings {
			fmt.Fprintf(stderr, "warning: %s\n", w)
		}
		if outcome.TargetError != nil {
			// Fail fast on pre-scan configuration/baseline/target errors without overwriting --output.
			fmt.Fprintf(stderr, "error: %s\n", outcome.TargetError.Error())
			return model.ExitOperationalError
		}
		for _, exp := range outcome.Report.ExpiredSuppressions {
			fmt.Fprintf(stderr, "warning: %s\n", exp.Message)
		}
		if outcome.Report.Licenses != nil {
			for _, exp := range outcome.Report.Licenses.ExpiredExceptions {
				fmt.Fprintf(stderr, "warning: %s\n", exp.Message)
			}
		}
		return emitAndExit(outcome, opts, stdout, stderr)
	}
}

func emitAndExit(outcome ScanOutcome, opts Options, stdout, stderr io.Writer) int {
	report := outcome.Report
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
	case "pr-comment":
		formatted = render.FormatPRComment(report)
	case "html":
		formatted = render.FormatHTML(report)
	case "markdown":
		formatted = render.FormatMarkdown(report, renderOpts)
	case "sarif":
		formatted, err = render.FormatSARIF(report)
	case "csv":
		formatted, err = render.FormatCSV(report)
	case "cyclonedx-json":
		formatted, err = render.FormatCycloneDX(report, outcome.Occurrences)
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

func buildDefaultProvider(opts Options, cacheStore *cache.Store, nowFn func() time.Time, verboseLog func(string, ...any)) advisory.AdvisoryProvider {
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
			providers = append(providers, advisory.NewCachedProvider(p, cacheStore, verboseLog))
		case lower == "ghsa":
			p := advisory.NewGHSAProvider(timeout, verboseLog)
			p.Clock = nowFn
			providers = append(providers, advisory.NewCachedProvider(p, cacheStore, verboseLog))
		case strings.HasPrefix(lower, "local:"):
			// Never cache local advisory files so edits take effect immediately.
			p := advisory.NewLocalOSVProvider(strings.TrimSpace(src[len("local:"):]), verboseLog)
			p.Clock = nowFn
			providers = append(providers, p)
		}
	}
	return advisory.NewCompositeProvider(providers...)
}

func buildDefaultEnrichers(opts Options, cacheStore *cache.Store, verboseLog func(string, ...any)) []enrich.Enricher {
	if len(opts.Enrichments) == 0 {
		return nil
	}
	timeout := time.Duration(opts.TimeoutSeconds) * time.Second
	var out []enrich.Enricher
	for _, e := range opts.Enrichments {
		switch strings.ToLower(e) {
		case "kev":
			kev := enrich.NewKEVEnricher(timeout, verboseLog)
			kev.CacheStore = cacheStore
			out = append(out, kev)
		case "epss":
			epss := enrich.NewEPSSEnricher(timeout, verboseLog)
			out = append(out, enrich.NewCachedEnricher(epss, cacheStore, verboseLog))
		}
	}
	return out
}

func isLocalOnlySources(sources []string) bool {
	if len(sources) == 0 {
		return false
	}
	for _, s := range sources {
		if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(s)), "local:") {
			return false
		}
	}
	return true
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

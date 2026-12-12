package engine

import (
	"strings"

	"github.com/mpsoares/vigil/internal/model"
)

// PolicyOptions configures CI failure thresholds and coverage gates.
type PolicyOptions struct {
	FailOn            string
	FailOnUnknown     bool
	FailOnFixableOnly bool
	FailOnKEV         bool
	FailOnMalicious   bool
	FailOnEPSS        float64 // 0..1; 0 disables EPSS policy gate
	IgnoreDevInPolicy bool
	FailOnUnassessed  bool
	MinCoverage       float64 // 0..100; 0 disables coverage threshold
	FailOnNewOnly     bool
}

// EvaluatePolicy evaluates findings against the basic V1 threshold flags.
func EvaluatePolicy(assessmentStatus model.AssessmentStatus, findings []model.Finding, failOn string, failOnUnknown bool) model.PolicyStatus {
	return EvaluatePolicyWithOptions(assessmentStatus, findings, model.CoverageSummary{}, PolicyOptions{
		FailOn:        failOn,
		FailOnUnknown: failOnUnknown,
	})
}

// EvaluatePolicyWithOptions determines policyStatus using severity, fixability, runtime scope, and coverage gates.
func EvaluatePolicyWithOptions(assessmentStatus model.AssessmentStatus, findings []model.Finding, coverage model.CoverageSummary, opts PolicyOptions) model.PolicyStatus {
	if assessmentStatus == model.AssessmentFailed {
		return model.PolicyNotEvaluated
	}

	if opts.FailOnUnassessed && coverage.Unassessed > 0 {
		return model.PolicyFail
	}
	if opts.MinCoverage > 0 && coverage.Discovered > 0 && coverage.CoveragePercent < opts.MinCoverage {
		return model.PolicyFail
	}

	threshold := strings.ToLower(strings.TrimSpace(opts.FailOn))
	var minRank int
	hasThreshold := true
	switch threshold {
	case "low":
		minRank = model.SeverityRank(model.SeverityLow)
	case "medium":
		minRank = model.SeverityRank(model.SeverityMedium)
	case "high":
		minRank = model.SeverityRank(model.SeverityHigh)
	case "critical":
		minRank = model.SeverityRank(model.SeverityCritical)
	case "none":
		hasThreshold = false
	default:
		minRank = model.SeverityRank(model.SeverityHigh)
	}

	for _, f := range findings {
		if opts.FailOnNewOnly && f.BaselineStatus == "existing" {
			if f.NewlyKEV {
				if opts.IgnoreDevInPolicy && f.DependencyContext.IsDev != nil && *f.DependencyContext.IsDev {
					continue
				}
				return model.PolicyFail
			}
			continue
		}
		if opts.FailOnFixableOnly && !f.IsFixable {
			continue
		}
		if opts.IgnoreDevInPolicy && f.DependencyContext.IsDev != nil && *f.DependencyContext.IsDev {
			continue
		}
		if opts.FailOnMalicious && f.IsMalicious {
			return model.PolicyFail
		}
		if opts.FailOnKEV && f.ThreatIntel != nil && f.ThreatIntel.KnownExploited {
			return model.PolicyFail
		}
		if opts.FailOnEPSS > 0 && f.ThreatIntel != nil && f.ThreatIntel.EPSSScore != nil && *f.ThreatIntel.EPSSScore >= opts.FailOnEPSS {
			return model.PolicyFail
		}
		if f.Severity.Normalized == model.SeverityUnknown {
			if opts.FailOnUnknown {
				return model.PolicyFail
			}
			continue
		}
		if hasThreshold && model.SeverityRank(f.Severity.Normalized) >= minRank {
			return model.PolicyFail
		}
	}

	return model.PolicyPass
}

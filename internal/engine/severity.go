package engine

import (
	"math"
	"strconv"
	"strings"

	gocvss30 "github.com/pandatix/go-cvss/30"
	gocvss31 "github.com/pandatix/go-cvss/31"
	gocvss40 "github.com/pandatix/go-cvss/40"

	"github.com/mpsoares/vigil/internal/advisory"
	"github.com/mpsoares/vigil/internal/model"
)

// NormalizeScore maps a CVSS v3.x / v4.0 numeric base score into V1 normalized severity labels.
func NormalizeScore(score float64) model.SeverityLevel {
	if math.IsNaN(score) || math.IsInf(score, 0) {
		return model.SeverityUnknown
	}
	switch {
	case score >= 9.0 && score <= 10.0:
		return model.SeverityCritical
	case score >= 7.0 && score < 9.0:
		return model.SeverityHigh
	case score >= 4.0 && score < 7.0:
		return model.SeverityMedium
	case score >= 0.1 && score < 4.0:
		return model.SeverityLow
	default:
		// Score 0.0 or out-of-range maps to unknown per V1 specification.
		return model.SeverityUnknown
	}
}

// NormalizeQualitative maps qualitative severity strings into V1 normalized labels.
func NormalizeQualitative(label string) model.SeverityLevel {
	switch strings.ToUpper(strings.TrimSpace(label)) {
	case "CRITICAL":
		return model.SeverityCritical
	case "HIGH":
		return model.SeverityHigh
	case "MEDIUM", "MODERATE":
		return model.SeverityMedium
	case "LOW":
		return model.SeverityLow
	default:
		return model.SeverityUnknown
	}
}

// ParseSeverityCandidate parses a single CVSS v3.0/v3.1/v4.0 vector, numeric score, or qualitative label.
func ParseSeverityCandidate(typ, scoreOrVector, source string) model.SeverityInfo {
	raw := strings.TrimSpace(scoreOrVector)
	if raw == "" {
		return model.SeverityInfo{Normalized: model.SeverityUnknown}
	}

	// CVSS v4.0 vector
	if strings.HasPrefix(raw, "CVSS:4.0/") {
		parsed, err := gocvss40.ParseVector(raw)
		if err != nil {
			return model.SeverityInfo{Normalized: model.SeverityUnknown}
		}
		sc := round1(parsed.Score())
		norm := NormalizeScore(sc)
		if norm == model.SeverityUnknown {
			return model.SeverityInfo{Normalized: model.SeverityUnknown}
		}
		return model.SeverityInfo{
			Normalized: norm,
			RawScore:   &sc,
			Vector:     raw,
			Source:     formatSeveritySource("CVSS_V4", source),
		}
	}

	// CVSS v3.1 vector
	if strings.HasPrefix(raw, "CVSS:3.1/") {
		parsed, err := gocvss31.ParseVector(raw)
		if err != nil {
			return model.SeverityInfo{Normalized: model.SeverityUnknown}
		}
		sc := round1(parsed.BaseScore())
		norm := NormalizeScore(sc)
		if norm == model.SeverityUnknown {
			return model.SeverityInfo{Normalized: model.SeverityUnknown}
		}
		return model.SeverityInfo{
			Normalized: norm,
			RawScore:   &sc,
			Vector:     raw,
			Source:     formatSeveritySource("CVSS_V3", source),
		}
	}

	// CVSS v3.0 vector
	if strings.HasPrefix(raw, "CVSS:3.0/") {
		parsed, err := gocvss30.ParseVector(raw)
		if err != nil {
			return model.SeverityInfo{Normalized: model.SeverityUnknown}
		}
		sc := round1(parsed.BaseScore())
		norm := NormalizeScore(sc)
		if norm == model.SeverityUnknown {
			return model.SeverityInfo{Normalized: model.SeverityUnknown}
		}
		return model.SeverityInfo{
			Normalized: norm,
			RawScore:   &sc,
			Vector:     raw,
			Source:     formatSeveritySource("CVSS_V3", source),
		}
	}

	// Numeric base score string (e.g., "8.2") when type is CVSS_V3 / CVSS_V4 or unspecified
	upperType := strings.ToUpper(strings.TrimSpace(typ))
	if upperType == "" || upperType == "CVSS_V3" || upperType == "CVSS_V4" {
		if num, err := strconv.ParseFloat(raw, 64); err == nil {
			sc := round1(num)
			norm := NormalizeScore(sc)
			if norm == model.SeverityUnknown {
				return model.SeverityInfo{Normalized: model.SeverityUnknown}
			}
			return model.SeverityInfo{
				Normalized: norm,
				RawScore:   &sc,
				Source:     formatSeveritySource(upperType, source),
			}
		}
	}

	// Qualitative severity label (CRITICAL, HIGH, MEDIUM, MODERATE, LOW)
	if norm := NormalizeQualitative(raw); norm != model.SeverityUnknown {
		return model.SeverityInfo{
			Normalized: norm,
			Source:     formatSeveritySource(upperType, source),
		}
	}

	return model.SeverityInfo{Normalized: model.SeverityUnknown}
}

// ResolveHighestSeverity computes the highest available severity across a cluster of merged OSV records.
func ResolveHighestSeverity(records []advisory.Record) model.SeverityInfo {
	best := model.SeverityInfo{Normalized: model.SeverityUnknown}

	consider := func(cand model.SeverityInfo) {
		if isHigherSeverity(cand, best) {
			best = cand
		}
	}

	for _, rec := range records {
		for _, s := range rec.Severity {
			consider(ParseSeverityCandidate(s.Type, s.Score, rec.ID))
		}
		if rec.DatabaseSeverity != "" {
			consider(ParseSeverityCandidate("database_specific", rec.DatabaseSeverity, rec.ID))
		}
		for _, af := range rec.Affected {
			for _, s := range af.Severity {
				consider(ParseSeverityCandidate(s.Type, s.Score, rec.ID))
			}
			if af.DatabaseSeverity != "" {
				consider(ParseSeverityCandidate("database_specific", af.DatabaseSeverity, rec.ID))
			}
			if af.EcosystemSeverity != "" {
				consider(ParseSeverityCandidate("ecosystem_specific", af.EcosystemSeverity, rec.ID))
			}
		}
	}

	return best
}

func isHigherSeverity(a, b model.SeverityInfo) bool {
	if a.Normalized == model.SeverityUnknown {
		return false
	}
	if b.Normalized == model.SeverityUnknown {
		return true
	}
	ra := model.SeverityRank(a.Normalized)
	rb := model.SeverityRank(b.Normalized)
	if ra != rb {
		return ra > rb
	}
	// Tie-breaker within same normalized tier: prefer higher numeric score, then presence of vector, then lexicographical determinism.
	if a.RawScore != nil && b.RawScore == nil {
		return true
	}
	if a.RawScore == nil && b.RawScore != nil {
		return false
	}
	if a.RawScore != nil && b.RawScore != nil && *a.RawScore != *b.RawScore {
		return *a.RawScore > *b.RawScore
	}
	if a.Vector != "" && b.Vector == "" {
		return true
	}
	if a.Vector == "" && b.Vector != "" {
		return false
	}
	if a.Vector != b.Vector {
		return a.Vector < b.Vector
	}
	return a.Source < b.Source
}

func formatSeveritySource(typ, recordID string) string {
	switch {
	case typ != "" && recordID != "":
		return typ + " (" + recordID + ")"
	case typ != "":
		return typ
	default:
		return recordID
	}
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

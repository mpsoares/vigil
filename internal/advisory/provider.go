package advisory

import (
	"context"

	"github.com/mpsoares/vigil/internal/model"
)

// AdvisoryProvider abstracts vulnerability advisory lookups so additional providers can be added post-V1.
type AdvisoryProvider interface {
	Name() string
	QueryAdvisories(ctx context.Context, coords []model.PackageCoordinate) (QueryResult, error)
}

// RawSeverity captures a severity entry from an advisory provider (e.g., CVSS vector or qualitative string).
type RawSeverity struct {
	Type   string `json:"type"`
	Score  string `json:"score"`
	Source string `json:"source,omitempty"`
}

// RawRangeEvent represents an introduced / fixed / last_affected boundary from OSV.
type RawRangeEvent struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

// RawRange represents a version range entry inside an OSV affected block.
type RawRange struct {
	Type   string          `json:"type"`
	Events []RawRangeEvent `json:"events"`
}

// RawAffected represents a single affected package entry inside an advisory record.
type RawAffected struct {
	Ecosystem         string         `json:"ecosystem"`
	PackageName       string         `json:"packageName"`
	Ranges            []RawRange     `json:"ranges"`
	Severity          []RawSeverity  `json:"severity,omitempty"`
	DatabaseSeverity  string         `json:"databaseSeverity,omitempty"`
	EcosystemSeverity string         `json:"ecosystemSeverity,omitempty"`
	DatabaseSource    string         `json:"databaseSource,omitempty"`
}

// Record is a hydrated vulnerability advisory with full provenance.
type Record struct {
	ID               string                    `json:"id"`
	Aliases          []string                  `json:"aliases"`
	Summary          string                    `json:"summary"`
	Details          string                    `json:"details,omitempty"`
	Published        string                    `json:"published,omitempty"`
	Modified         string                    `json:"modified,omitempty"`
	Withdrawn        string                    `json:"withdrawn,omitempty"`
	References       []model.AdvisoryReference `json:"references"`
	Severity         []RawSeverity             `json:"severity"`
	DatabaseSeverity string                    `json:"databaseSeverity,omitempty"`
	DatabaseSource   string                    `json:"databaseSource,omitempty"`
	Affected         []RawAffected             `json:"affected"`
	RetrievedAt      string                    `json:"retrievedAt"`
}

// QueryResult is returned by an AdvisoryProvider for a batch of package coordinates.
type QueryResult struct {
	// Matches maps each queried PackageCoordinate to the list of active (non-withdrawn) hydrated advisory IDs.
	Matches map[model.PackageCoordinate][]string
	// Advisories maps each active hydrated advisory ID to its full Record.
	Advisories map[string]Record
	// WithdrawnFiltered counts hydrated advisories excluded due to a non-empty withdrawn timestamp.
	WithdrawnFiltered int
	// Partial is true when at least one chunk, pagination request, or hydration call failed,
	// while other requests succeeded.
	Partial bool
	// Failed is true when no provider queries succeeded due to operational errors.
	Failed bool
	// OperationalErrors contains detailed non-swallowed errors from the provider.
	OperationalErrors []model.OperationalError
}

package model

import "time"

// Ecosystem identifies a supported package ecosystem.
type Ecosystem string

const (
	EcosystemNuGet Ecosystem = "NuGet"
	EcosystemNPM   Ecosystem = "npm"
)

// AssessmentStatus indicates overall completeness of the assessment run.
type AssessmentStatus string

const (
	AssessmentComplete AssessmentStatus = "complete"
	AssessmentPartial  AssessmentStatus = "partial"
	AssessmentFailed   AssessmentStatus = "failed"
)

// PolicyStatus indicates the result of evaluating findings against CLI failure thresholds.
type PolicyStatus string

const (
	PolicyPass         PolicyStatus = "pass"
	PolicyFail         PolicyStatus = "fail"
	PolicyNotEvaluated PolicyStatus = "not-evaluated"
)

// SeverityLevel is the normalized V1 severity tier.
type SeverityLevel string

const (
	SeverityCritical SeverityLevel = "critical"
	SeverityHigh     SeverityLevel = "high"
	SeverityMedium   SeverityLevel = "medium"
	SeverityLow      SeverityLevel = "low"
	SeverityUnknown  SeverityLevel = "unknown"
)

// SeverityRank returns a sortable rank where higher is more severe.
// Unknown sorts below low for ordering (critical > high > medium > low > unknown).
func SeverityRank(s SeverityLevel) int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	default:
		return 1
	}
}

// DependencyContext describes how a package enters a project's dependency graph.
type DependencyContext string

const (
	DepDirect     DependencyContext = "direct"
	DepTransitive DependencyContext = "transitive"
	DepUnknown    DependencyContext = "unknown"
)

// CoverageStatus classifies the assessment outcome of a discovered project or inventory file.
type CoverageStatus string

const (
	CoverageAssessed    CoverageStatus = "assessed"
	CoverageUnassessed  CoverageStatus = "unassessed"
	CoverageExcluded    CoverageStatus = "excluded"
	CoverageUnsupported CoverageStatus = "unsupported"
	CoverageFailed      CoverageStatus = "failed"
)

// ExitCode constants matching Section 7 of the specification.
const (
	ExitOK               = 0
	ExitPolicyFailure    = 1
	ExitOperationalError = 2
)

// ComputeExitCode applies the V1 exit code precedence rules:
// Operational errors (partial or failed assessmentStatus) always take precedence over policy failure.
func ComputeExitCode(assessment AssessmentStatus, policy PolicyStatus) int {
	if assessment != AssessmentComplete {
		return ExitOperationalError
	}
	if policy == PolicyFail {
		return ExitPolicyFailure
	}
	if policy == PolicyPass {
		return ExitOK
	}
	return ExitOperationalError
}

// PackageCoordinate is the deduplicated lookup key sent to an advisory provider.
type PackageCoordinate struct {
	Ecosystem       Ecosystem `json:"ecosystem"`
	Name            string    `json:"name"`
	ResolvedVersion string    `json:"resolvedVersion"`
}

// PackageOccurrence represents one resolved dependency occurrence within a project context.
type PackageOccurrence struct {
	Ecosystem         Ecosystem         `json:"ecosystem"`
	Name              string            `json:"name"`
	ResolvedVersion   string            `json:"resolvedVersion"`
	LocalAlias        string            `json:"localAlias,omitempty"`
	ProjectPath       string            `json:"projectPath"`
	Context           string            `json:"context"`
	InventoryPath     string            `json:"inventoryPath"`
	DependencyContext DependencyContext `json:"dependencyContext"`
	DependencyPath    []string          `json:"dependencyPath,omitempty"`
	Dependencies      []string          `json:"dependencies,omitempty"`
	License           string            `json:"license,omitempty"`
	LicenseTier       string            `json:"licenseTier,omitempty"`
	IsDev             *bool             `json:"isDev,omitempty"`
	IsOptional        *bool             `json:"isOptional,omitempty"`
	IsTestProject     bool              `json:"isTestProject,omitempty"`
}

// InventoryFile captures integrity metadata for each parsed inventory file.
type InventoryFile struct {
	Path      string    `json:"path"`
	SHA256    string    `json:"sha256"`
	Kind      string    `json:"kind"`
	Ecosystem Ecosystem `json:"ecosystem"`
}

// CoverageItem records a discovered, assessed, unassessed, excluded, unsupported, or failed project/inventory.
type CoverageItem struct {
	ProjectPath   string         `json:"projectPath"`
	InventoryPath string         `json:"inventoryPath,omitempty"`
	Ecosystem     string         `json:"ecosystem"`
	Status        CoverageStatus `json:"status"`
	Reason        string         `json:"reason,omitempty"`
	Instructions  string         `json:"instructions,omitempty"`
}

// UnresolvedItem records a dependency entry that could not be queried (e.g., git+, file:, http:, missing version).
type UnresolvedItem struct {
	ProjectPath   string `json:"projectPath"`
	InventoryPath string `json:"inventoryPath"`
	Ecosystem     string `json:"ecosystem"`
	Name          string `json:"name"`
	RawSpec       string `json:"rawSpec,omitempty"`
	Reason        string `json:"reason"`
}

// ExcludedPackageItem records packages excluded from OSV queries via --exclude-package.
type ExcludedPackageItem struct {
	Ecosystem       Ecosystem `json:"ecosystem"`
	Name            string    `json:"name"`
	ResolvedVersion string    `json:"resolvedVersion"`
	Pattern         string    `json:"pattern"`
	ProjectPath     string    `json:"projectPath"`
	Context         string    `json:"context"`
}

// CoverageSummary summarizes scan coverage across all discovered inputs.
type CoverageSummary struct {
	Discovered         int                   `json:"discovered"`
	Assessed           int                   `json:"assessed"`
	Unassessed         int                   `json:"unassessed"`
	Excluded           int                   `json:"excluded"`
	Unsupported        int                   `json:"unsupported"`
	Failed             int                   `json:"failed"`
	CoveragePercent    float64               `json:"coveragePercent"`
	Items              []CoverageItem        `json:"items"`
	UnresolvedItems    []UnresolvedItem      `json:"unresolvedItems"`
	ExcludedPackages   []ExcludedPackageItem `json:"excludedPackages"`
	ExcludedAdvisories []string              `json:"excludedAdvisories"`
}

// OperationalError captures non-fatal or fatal operational issues during scanning.
type OperationalError struct {
	Code    string `json:"code"`
	Scope   string `json:"scope,omitempty"`
	Message string `json:"message"`
}

// EffectiveOptions records the normalized CLI configuration used for the scan.
type EffectiveOptions struct {
	Ecosystem           string   `json:"ecosystem"`
	Sources             []string `json:"sources,omitempty"`
	Enrichments         []string `json:"enrichments,omitempty"`
	Format              string   `json:"format"`
	Output              string   `json:"output,omitempty"`
	OutputDir           string   `json:"outputDir,omitempty"`
	SplitBy             string   `json:"splitBy,omitempty"`
	FailOn              string   `json:"failOn"`
	FailOnUnknown       bool     `json:"failOnUnknown"`
	FailOnFixableOnly   bool     `json:"failOnFixableOnly,omitempty"`
	FailOnKEV           bool     `json:"failOnKev,omitempty"`
	FailOnMalicious     bool     `json:"failOnMalicious,omitempty"`
	FailOnEPSS          float64  `json:"failOnEpss,omitempty"`
	IgnoreDevInPolicy   bool     `json:"ignoreDevInPolicy,omitempty"`
	FailOnUnassessed    bool     `json:"failOnUnassessed,omitempty"`
	MinCoverage         float64  `json:"minCoverage,omitempty"`
	FilterAffectsPolicy bool     `json:"filterAffectsPolicy,omitempty"`
	Baseline            string   `json:"baseline,omitempty"`
	FailOnNewOnly       bool     `json:"failOnNewOnly,omitempty"`
	Licenses            bool     `json:"licenses,omitempty"`
	Typosquat           bool     `json:"typosquat,omitempty"`
	Health              bool     `json:"health,omitempty"`
	AbandonedMonths     int      `json:"abandonedMonths,omitempty"`
	Reachability        bool     `json:"reachability,omitempty"`
	ReachableOnly       bool     `json:"reachableOnly,omitempty"`
	FailOnLicense       []string `json:"failOnLicense,omitempty"`
	AllowLicenses       []string `json:"allowLicenses,omitempty"`
	DenyLicenses        []string `json:"denyLicenses,omitempty"`
	Severities          []string `json:"severities,omitempty"`
	MinSeverity         string   `json:"minSeverity,omitempty"`
	FixableOnly         bool     `json:"fixableOnly,omitempty"`
	UnfixableOnly       bool     `json:"unfixableOnly,omitempty"`
	KEVOnly             bool     `json:"kevOnly,omitempty"`
	MinEPSS             float64  `json:"minEpss,omitempty"`
	ProdOnly            bool     `json:"prodOnly,omitempty"`
	ExcludeOptional     bool     `json:"excludeOptional,omitempty"`
	ExcludeTestProjects bool     `json:"excludeTestProjects,omitempty"`
	QuickWinsOnly       bool     `json:"quickWinsOnly,omitempty"`
	DirectOnly          bool     `json:"directOnly,omitempty"`
	GroupBy             string   `json:"groupBy,omitempty"`
	View                string   `json:"view,omitempty"`
	Sort                string   `json:"sort,omitempty"`
	Limit               int      `json:"limit,omitempty"`
	ShowCoverage        string   `json:"showCoverage,omitempty"`
	MaxWidth            int      `json:"maxWidth,omitempty"`
	ExcludePaths        []string `json:"excludePaths"`
	ExcludePackages     []string `json:"excludePackages"`
	ExcludeAdvisories   []string `json:"excludeAdvisories,omitempty"`
	AllowRestore        bool     `json:"allowRestore"`
	TimeoutSeconds      int      `json:"timeoutSeconds"`
	ConfigPath          string   `json:"configPath,omitempty"`
	CacheDir            string   `json:"cacheDir,omitempty"`
	CacheTTL            string   `json:"cacheTtl,omitempty"`
	NoColor             bool     `json:"noColor"`
	Verbose             bool     `json:"verbose"`
}

// ReportMetadata carries provenance, scan configuration, and snapshot integrity hashes.
type ReportMetadata struct {
	SchemaVersion      string           `json:"schemaVersion"`
	ToolVersion        string           `json:"toolVersion"`
	ScanTimestamp      string           `json:"scanTimestamp"`
	TargetPath         string           `json:"targetPath"`
	ConfigPath         string           `json:"configPath,omitempty"`
	AdvisorySource     string           `json:"advisorySource"`
	EnrichmentSources  []string         `json:"enrichmentSources,omitempty"`
	EffectiveOptions   EffectiveOptions `json:"effectiveOptions"`
	AssessedFiles      []InventoryFile  `json:"assessedFiles"`
	WithdrawnFiltered  int              `json:"withdrawnFiltered"`
	ScopeDisclaimer    string           `json:"scopeDisclaimer"`
	AssessmentBoundary string           `json:"assessmentBoundary"`
}

// SeverityCounts breaks down finding counts across normalized severity tiers.
type SeverityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Unknown  int `json:"unknown"`
}

// Metrics reports the distinct V1 vulnerability metrics plus actionable triage breakdowns.
type Metrics struct {
	UniqueAdvisories        int            `json:"uniqueAdvisories"`
	AffectedPackageVersions int            `json:"affectedPackageVersions"`
	AffectedOccurrences     int            `json:"affectedOccurrences"`
	TotalFindings           int            `json:"totalFindings"`
	DisplayedFindings       int            `json:"displayedFindings"`
	FilteredOutFindings     int            `json:"filteredOutFindings"`
	BySeverity              SeverityCounts `json:"bySeverity"`
	DirectFindings          int            `json:"directFindings"`
	TransitiveFindings      int            `json:"transitiveFindings"`
	ProdFindings            int            `json:"prodFindings"`
	DevOnlyFindings         int            `json:"devOnlyFindings"`
	OptionalFindings        int            `json:"optionalFindings"`
	FixableFindings         int            `json:"fixableFindings"`
	UnfixableFindings       int            `json:"unfixableFindings"`
	QuickWinFindings        int            `json:"quickWinFindings"`
	MajorUpgradeFindings    int            `json:"majorUpgradeFindings"`
	TestOnlyFindings        int            `json:"testOnlyFindings"`
	KnownExploitedFindings  int            `json:"knownExploitedFindings"`
	MaliciousFindings       int            `json:"maliciousFindings,omitempty"`
	ImportedFindings        int            `json:"importedFindings,omitempty"`
	UnusedDirectFindings    int            `json:"unusedDirectFindings,omitempty"`
}

// FindingPackage identifies the vulnerable package version.
type FindingPackage struct {
	Ecosystem       Ecosystem `json:"ecosystem"`
	Name            string    `json:"name"`
	ResolvedVersion string    `json:"resolvedVersion"`
	LocalAlias      string    `json:"localAlias,omitempty"`
	License         string    `json:"license,omitempty"`
	LicenseTier     string    `json:"licenseTier,omitempty"`
}

// FindingLocation identifies an affected project/framework/workspace location.
type FindingLocation struct {
	ProjectPath       string            `json:"projectPath"`
	Context           string            `json:"context"`
	InventoryPath     string            `json:"inventoryPath"`
	LocalAlias        string            `json:"localAlias,omitempty"`
	DependencyContext DependencyContext `json:"dependencyContext"`
	DependencyPath    []string          `json:"dependencyPath,omitempty"`
	IsDev             *bool             `json:"isDev,omitempty"`
	IsOptional        *bool             `json:"isOptional,omitempty"`
	IsTestProject     bool              `json:"isTestProject,omitempty"`
}

// FindingDependencyContext summarizes how the package is referenced across locations.
type FindingDependencyContext struct {
	Relationship DependencyContext `json:"relationship"`
	IsDev        *bool             `json:"isDev,omitempty"`
	IsOptional   *bool             `json:"isOptional,omitempty"`
}

// AdvisoryReference links to external advisory information.
type AdvisoryReference struct {
	Type string `json:"type,omitempty"`
	URL  string `json:"url"`
}

// FindingAdvisory carries normalized advisory identity and provenance.
type FindingAdvisory struct {
	ID          string              `json:"id"`
	Aliases     []string            `json:"aliases"`
	Summary     string              `json:"summary"`
	References  []AdvisoryReference `json:"references"`
	Published   string              `json:"published,omitempty"`
	Modified    string              `json:"modified,omitempty"`
	Sources     []string            `json:"sources"`
	RetrievedAt string              `json:"retrievedAt"`
}

// SeverityInfo stores both normalized V1 severity and raw source scoring info.
type SeverityInfo struct {
	Normalized SeverityLevel `json:"normalized"`
	RawScore   *float64      `json:"rawScore,omitempty"`
	Vector     string        `json:"vector,omitempty"`
	Source     string        `json:"source,omitempty"`
}

// RemediationCandidate represents a published fixed version or affected-range upper bound from OSV.
type RemediationCandidate struct {
	Type       string `json:"type"` // "fixed" | "last_affected"
	Version    string `json:"version"`
	RangeType  string `json:"rangeType,omitempty"`
	AdvisoryID string `json:"advisoryId,omitempty"`
}

// ThreatIntel captures optional threat-intelligence enrichment (CISA KEV and FIRST EPSS).
type ThreatIntel struct {
	KnownExploited bool     `json:"knownExploited,omitempty"`
	KEVDateAdded   string   `json:"kevDateAdded,omitempty"`
	KEVDueDate     string   `json:"kevDueDate,omitempty"`
	KEVRansomware  string   `json:"kevRansomwareUse,omitempty"`
	EPSSScore      *float64 `json:"epssScore,omitempty"`
	EPSSPercentile *float64 `json:"epssPercentile,omitempty"`
	EPSSDate       string   `json:"epssDate,omitempty"`
}

// ReachabilityInfo summarizes static package-level import/assembly-reference reachability.
type ReachabilityInfo struct {
	Status   string   `json:"status"` // imported | transitive-only | unused-direct | unknown
	Method   string   `json:"method,omitempty"`
	Evidence []string `json:"evidence,omitempty"`
}

// Finding represents a single deduplicated vulnerability finding for a package version.
type Finding struct {
	Package           FindingPackage           `json:"package"`
	Locations         []FindingLocation        `json:"locations"`
	DependencyContext FindingDependencyContext `json:"dependencyContext"`
	DependencyPath    []string                 `json:"dependencyPath,omitempty"`
	Advisory          FindingAdvisory          `json:"advisory"`
	Severity          SeverityInfo             `json:"severity"`
	ThreatIntel       *ThreatIntel             `json:"threatIntel,omitempty"`
	Reachability      *ReachabilityInfo        `json:"reachability,omitempty"`
	Remediation       []RemediationCandidate   `json:"remediation"`
	RecommendedFix    string                   `json:"recommendedFix,omitempty"`
	UpgradeType       string                   `json:"upgradeType,omitempty"` // patch | minor | major
	IsFixable         bool                     `json:"isFixable"`
	TestOnly          bool                     `json:"testOnly,omitempty"`
	IsMalicious       bool                     `json:"isMalicious,omitempty"`
	BaselineStatus    string                   `json:"baselineStatus,omitempty"` // new | existing
	NewlyKEV          bool                     `json:"newlyKev,omitempty"`
	Limitations       []string                 `json:"limitations"`
}

// ResolvedFindingSummary summarizes a finding present in the baseline report that is no longer present.
type ResolvedFindingSummary struct {
	AdvisoryID      string        `json:"advisoryId"`
	Ecosystem       Ecosystem     `json:"ecosystem"`
	Package         string        `json:"package"`
	ResolvedVersion string        `json:"resolvedVersion"`
	Severity        SeverityLevel `json:"severity"`
	Projects        []string      `json:"projects,omitempty"`
}

// BaselineSummary captures differential scan metrics against a previous vigil JSON report.
type BaselineSummary struct {
	BaselinePath     string                   `json:"baselinePath"`
	NewCount         int                      `json:"new"`
	ExistingCount    int                      `json:"existing"`
	ResolvedCount    int                      `json:"resolved"`
	NewlyKEVCount    int                      `json:"newlyKev,omitempty"`
	ResolvedFindings []ResolvedFindingSummary `json:"resolvedFindings,omitempty"`
}

// SuppressedFinding records a vulnerability finding suppressed by an active vigil.yaml rule.
type SuppressedFinding struct {
	Finding Finding `json:"finding"`
	RuleID  string  `json:"ruleId"`
	Package string  `json:"package,omitempty"`
	Reason  string  `json:"reason"`
	Author  string  `json:"author,omitempty"`
	Expires string  `json:"expires"`
}

// ExpiredSuppressionWarning records a suppression rule whose expiration date has passed.
type ExpiredSuppressionWarning struct {
	ID      string `json:"id"`
	Package string `json:"package,omitempty"`
	Reason  string `json:"reason"`
	Author  string `json:"author,omitempty"`
	Expires string `json:"expires"`
	Message string `json:"message"`
}

// LicenseTierCounts breaks down resolved packages across the 4 license risk tiers.
type LicenseTierCounts struct {
	Permissive     int `json:"permissive"`
	WeakCopyleft   int `json:"weakCopyleft"`
	StrongCopyleft int `json:"strongCopyleft"`
	Unknown        int `json:"unknown"`
}

// LicenseInventoryItem represents one resolved package version's license metadata.
type LicenseInventoryItem struct {
	Ecosystem       Ecosystem         `json:"ecosystem"`
	Name            string            `json:"name"`
	ResolvedVersion string            `json:"resolvedVersion"`
	License         string            `json:"license"`
	Tier            string            `json:"tier"` // permissive | weak-copyleft | strong-copyleft | unknown
	Relationship    DependencyContext `json:"relationship"`
	IsDev           *bool             `json:"isDev,omitempty"`
	Projects        []string          `json:"projects,omitempty"`
	Allowed         bool              `json:"allowed,omitempty"`
	AllowReason     string            `json:"allowReason,omitempty"`
}

// LicenseViolation records a package failing the license policy gate.
type LicenseViolation struct {
	Ecosystem       Ecosystem `json:"ecosystem"`
	Package         string    `json:"package"`
	ResolvedVersion string    `json:"resolvedVersion"`
	License         string    `json:"license"`
	Tier            string    `json:"tier"`
	Reason          string    `json:"reason,omitempty"`
	Projects        []string  `json:"projects,omitempty"`
}

// ExpiredLicenseException records a license allow-list exception whose expiration date has passed.
type ExpiredLicenseException struct {
	Package string `json:"package"`
	Reason  string `json:"reason,omitempty"`
	Author  string `json:"author,omitempty"`
	Expires string `json:"expires"`
	Message string `json:"message"`
}

// LicenseSummary holds opt-in (--licenses) package license inventory and policy violations.
type LicenseSummary struct {
	TotalPackages     int                       `json:"totalPackages"`
	ByTier            LicenseTierCounts         `json:"byTier"`
	PolicyViolations  []LicenseViolation        `json:"policyViolations,omitempty"`
	ExpiredExceptions []ExpiredLicenseException `json:"expiredExceptions,omitempty"`
	Packages          []LicenseInventoryItem    `json:"packages"`
}

// SupplyChainSignal represents a non-CVE package risk signal (typosquat, deprecated, unlisted, abandoned).
type SupplyChainSignal struct {
	Kind            string        `json:"kind"` // typosquat | deprecated | unlisted | abandoned
	Severity        SeverityLevel `json:"severity"`
	Ecosystem       Ecosystem     `json:"ecosystem"`
	Package         string        `json:"package"`
	ResolvedVersion string        `json:"resolvedVersion"`
	SimilarTo       string        `json:"similarTo,omitempty"`
	Alternative     string        `json:"alternative,omitempty"`
	LastPublished   string        `json:"lastPublished,omitempty"`
	Message         string        `json:"message"`
	Projects        []string      `json:"projects,omitempty"`
}

// AssessmentReport is the canonical root output structure for both JSON and Table renderers.
type AssessmentReport struct {
	Metadata            ReportMetadata              `json:"metadata"`
	AssessmentStatus    AssessmentStatus            `json:"assessmentStatus"`
	PolicyStatus        PolicyStatus                `json:"policyStatus"`
	Metrics             Metrics                     `json:"metrics"`
	Coverage            CoverageSummary             `json:"coverage"`
	Findings            []Finding                   `json:"findings"`
	SupplyChainSignals  []SupplyChainSignal         `json:"supplyChainSignals,omitempty"`
	BaselineSummary     *BaselineSummary            `json:"baselineSummary,omitempty"`
	Licenses            *LicenseSummary             `json:"licenses,omitempty"`
	SuppressedFindings  []SuppressedFinding         `json:"suppressedFindings,omitempty"`
	ExpiredSuppressions []ExpiredSuppressionWarning `json:"expiredSuppressions,omitempty"`
	OperationalErrors   []OperationalError          `json:"operationalErrors"`
}

// NewUTCString formats a timestamp in deterministic RFC3339 UTC format.
func NewUTCString(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

// BoolPtr returns a pointer to b.
func BoolPtr(b bool) *bool {
	return &b
}

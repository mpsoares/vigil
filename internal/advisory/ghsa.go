package advisory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mpsoares/vigil/internal/model"
	"github.com/mpsoares/vigil/internal/semver"
)

const (
	DefaultGHSABaseURL = "https://api.github.com"
	ghsaBatchSize      = 20
	ghsaMaxConc        = 4
)

// GHSAProvider queries the GitHub Advisory Database REST API (GET /advisories).
// Supports optional GITHUB_TOKEN environment variable for higher rate limits.
type GHSAProvider struct {
	BaseURL        string
	Token          string
	HTTPClient     *http.Client
	MaxBatchSize   int
	MaxConcurrency int
	MaxRetries     int
	RetryBaseDelay time.Duration
	Clock          func() time.Time
	VerboseLog     func(format string, args ...any)
}

// NewGHSAProvider constructs a GHSAProvider with timeout and optional GITHUB_TOKEN auth.
func NewGHSAProvider(timeout time.Duration, verboseLog func(format string, args ...any)) *GHSAProvider {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &GHSAProvider{
		BaseURL:        DefaultGHSABaseURL,
		Token:          strings.TrimSpace(os.Getenv("GITHUB_TOKEN")),
		HTTPClient:     &http.Client{Timeout: timeout},
		MaxBatchSize:   ghsaBatchSize,
		MaxConcurrency: ghsaMaxConc,
		MaxRetries:     OSVMaxRetries,
		RetryBaseDelay: defaultRetryBaseDelay,
		Clock:          time.Now,
		VerboseLog:     verboseLog,
	}
}

func (p *GHSAProvider) Name() string {
	return fmt.Sprintf("GHSA (%s/advisories)", sanitizeURL(p.baseURL()))
}

func (p *GHSAProvider) baseURL() string {
	b := strings.TrimSpace(p.BaseURL)
	if b == "" {
		return DefaultGHSABaseURL
	}
	return strings.TrimRight(b, "/")
}

func (p *GHSAProvider) client() *http.Client {
	if p.HTTPClient != nil {
		return p.HTTPClient
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (p *GHSAProvider) nowUTC() string {
	if p.Clock != nil {
		return model.NewUTCString(p.Clock())
	}
	return model.NewUTCString(time.Now())
}

type ghsaAdvisory struct {
	GHSAID          string              `json:"ghsa_id"`
	CVEID           string              `json:"cve_id"`
	HTMLURL         string              `json:"html_url"`
	Summary         string              `json:"summary"`
	Description     string              `json:"description"`
	Severity        string              `json:"severity"`
	PublishedAt     string              `json:"published_at"`
	UpdatedAt       string              `json:"updated_at"`
	WithdrawnAt     *string             `json:"withdrawn_at"`
	References      []string            `json:"references"`
	CVSS            *ghsaCVSS           `json:"cvss"`
	CVSSSeverities  *ghsaCVSSSeverities `json:"cvss_severities"`
	Vulnerabilities []ghsaVulnerability `json:"vulnerabilities"`
}

type ghsaCVSS struct {
	VectorString string   `json:"vector_string"`
	Score        *float64 `json:"score"`
}

type ghsaCVSSSeverities struct {
	CVSSV3 *ghsaCVSS `json:"cvss_v3"`
	CVSSV4 *ghsaCVSS `json:"cvss_v4"`
}

type ghsaVulnerability struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	VulnerableVersionRange string `json:"vulnerable_version_range"`
	FirstPatchedVersion    string `json:"first_patched_version"`
}

func (p *GHSAProvider) QueryAdvisories(ctx context.Context, coords []model.PackageCoordinate) (QueryResult, error) {
	res := QueryResult{
		Matches:           make(map[model.PackageCoordinate][]string),
		Advisories:        make(map[string]Record),
		OperationalErrors: []model.OperationalError{},
	}

	unique := deduplicateCoordinates(coords)
	if len(unique) == 0 {
		return res, nil
	}

	// Group coordinates by GHSA ecosystem slug
	byEco := make(map[string][]model.PackageCoordinate)
	for _, c := range unique {
		slug := ghsaEcosystemSlug(c.Ecosystem)
		if slug == "" {
			continue
		}
		byEco[slug] = append(byEco[slug], c)
	}

	type batchJob struct {
		ecoSlug string
		chunk   []model.PackageCoordinate
	}
	batchSz := p.MaxBatchSize
	if batchSz <= 0 {
		batchSz = ghsaBatchSize
	}

	var jobs []batchJob
	ecoSlugs := make([]string, 0, len(byEco))
	for slug := range byEco {
		ecoSlugs = append(ecoSlugs, slug)
	}
	sort.Strings(ecoSlugs)
	for _, slug := range ecoSlugs {
		list := byEco[slug]
		for start := 0; start < len(list); start += batchSz {
			end := start + batchSz
			if end > len(list) {
				end = len(list)
			}
			jobs = append(jobs, batchJob{ecoSlug: slug, chunk: list[start:end]})
		}
	}

	if p.VerboseLog != nil {
		p.VerboseLog("querying GitHub Advisory API across %d batches for %d unique coordinates", len(jobs), len(unique))
	}

	conc := p.MaxConcurrency
	if conc <= 0 || conc > OSVMaxHydrateConc {
		conc = ghsaMaxConc
	}

	var (
		mu            sync.Mutex
		wg            sync.WaitGroup
		sem           = make(chan struct{}, conc)
		succeededJobs int
		hadErrors     bool
	)

	nowStr := p.nowUTC()
	sourceURL := sanitizeURL(p.baseURL()) + "/advisories"

	for idx, job := range jobs {
		idx, job := idx, job
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()

			advs, err := p.fetchBatch(ctx, job.ecoSlug, job.chunk)
			mu.Lock()
			defer mu.Unlock()

			if err != nil {
				hadErrors = true
				res.OperationalErrors = append(res.OperationalErrors, model.OperationalError{
					Code:    "GHSA_QUERY_ERROR",
					Scope:   fmt.Sprintf("%s batch %d/%d", job.ecoSlug, idx+1, len(jobs)),
					Message: sanitizeErrorText(err.Error()),
				})
				return
			}
			succeededJobs++
			for _, ga := range advs {
				id := strings.TrimSpace(ga.GHSAID)
				if id == "" {
					continue
				}
				if ga.WithdrawnAt != nil && strings.TrimSpace(*ga.WithdrawnAt) != "" {
					res.WithdrawnFiltered++
					continue
				}

				matchedAny := false
				for _, coord := range job.chunk {
					if ghsaMatchesCoordinate(ga, coord) {
						matchedAny = true
						res.Matches[coord] = appendUniqueString(res.Matches[coord], id)
					}
				}
				if !matchedAny {
					continue
				}
				if _, exists := res.Advisories[id]; !exists {
					res.Advisories[id] = convertGHSARecord(ga, nowStr, sourceURL)
				}
			}
		}()
	}
	wg.Wait()

	for coord := range res.Matches {
		sort.Strings(res.Matches[coord])
	}
	sort.Slice(res.OperationalErrors, func(i, j int) bool {
		if res.OperationalErrors[i].Scope != res.OperationalErrors[j].Scope {
			return res.OperationalErrors[i].Scope < res.OperationalErrors[j].Scope
		}
		return res.OperationalErrors[i].Message < res.OperationalErrors[j].Message
	})

	if succeededJobs == 0 && len(jobs) > 0 {
		res.Failed = true
	} else if hadErrors {
		res.Partial = true
	}
	return res, nil
}

func (p *GHSAProvider) fetchBatch(ctx context.Context, ecoSlug string, chunk []model.PackageCoordinate) ([]ghsaAdvisory, error) {
	q := url.Values{}
	q.Set("ecosystem", ecoSlug)
	q.Set("per_page", "100")
	for _, c := range chunk {
		// Repeated scalar parameters only filter the last package on GitHub.
		// Use the documented array encoding so every coordinate is queried.
		q.Add("affects[]", c.Name+"@"+c.ResolvedVersion)
	}
	nextURL := p.baseURL() + "/advisories?" + q.Encode()

	var all []ghsaAdvisory
	seenPages := make(map[string]bool)

	for nextURL != "" {
		if seenPages[nextURL] {
			break
		}
		seenPages[nextURL] = true

		pageAdvs, linkNext, err := p.doGETPage(ctx, nextURL)
		if err != nil {
			return all, err
		}
		all = append(all, pageAdvs...)
		nextURL = linkNext
	}
	return all, nil
}

func (p *GHSAProvider) doGETPage(ctx context.Context, endpoint string) ([]ghsaAdvisory, string, error) {
	maxRetries := p.MaxRetries
	if maxRetries < 0 {
		maxRetries = OSVMaxRetries
	}
	baseDelay := p.RetryBaseDelay
	if baseDelay <= 0 {
		baseDelay = defaultRetryBaseDelay
	}
	safeURL := sanitizeURL(endpoint)

	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, "", err
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		req.Header.Set("User-Agent", "github.com/mpsoares/vigil/1.3")
		if p.Token != "" {
			req.Header.Set("Authorization", "Bearer "+p.Token)
		}

		resp, err := p.client().Do(req)
		if err != nil {
			lastErr = fmt.Errorf("HTTP GET %s failed: %w", safeURL, err)
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil, "", lastErr
			}
			if attempt < maxRetries {
				if wErr := sleepWithContext(ctx, backoffDelay(baseDelay, attempt, "")); wErr != nil {
					return nil, "", wErr
				}
				continue
			}
			return nil, "", lastErr
		}

		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
		resp.Body.Close()
		if readErr != nil {
			return nil, "", readErr
		}

		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
			lastErr = fmt.Errorf("HTTP %d from %s", resp.StatusCode, safeURL)
			if attempt < maxRetries {
				if wErr := sleepWithContext(ctx, backoffDelay(baseDelay, attempt, resp.Header.Get("Retry-After"))); wErr != nil {
					return nil, "", wErr
				}
				continue
			}
			return nil, "", lastErr
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, "", fmt.Errorf("HTTP %d from %s", resp.StatusCode, safeURL)
		}

		var items []ghsaAdvisory
		if err := json.Unmarshal(body, &items); err != nil {
			return nil, "", fmt.Errorf("malformed JSON from %s: %w", safeURL, err)
		}
		return items, parseLinkNext(resp.Header.Get("Link")), nil
	}
	return nil, "", lastErr
}

func parseLinkNext(linkHeader string) string {
	if strings.TrimSpace(linkHeader) == "" {
		return ""
	}
	for _, part := range strings.Split(linkHeader, ",") {
		segs := strings.Split(strings.TrimSpace(part), ";")
		if len(segs) < 2 {
			continue
		}
		isNext := false
		for _, s := range segs[1:] {
			if strings.Contains(strings.ToLower(s), `rel="next"`) {
				isNext = true
				break
			}
		}
		if isNext {
			u := strings.TrimSpace(segs[0])
			if strings.HasPrefix(u, "<") && strings.HasSuffix(u, ">") {
				return u[1 : len(u)-1]
			}
		}
	}
	return ""
}

func ghsaEcosystemSlug(eco model.Ecosystem) string {
	switch eco {
	case model.EcosystemNPM:
		return "npm"
	case model.EcosystemNuGet:
		return "nuget"
	default:
		return ""
	}
}

func ghsaMatchesCoordinate(ga ghsaAdvisory, coord model.PackageCoordinate) bool {
	wantSlug := ghsaEcosystemSlug(coord.Ecosystem)
	for _, v := range ga.Vulnerabilities {
		if !strings.EqualFold(strings.TrimSpace(v.Package.Ecosystem), wantSlug) {
			continue
		}
		if coord.Ecosystem == model.EcosystemNuGet {
			if !strings.EqualFold(strings.TrimSpace(v.Package.Name), coord.Name) {
				continue
			}
		} else if strings.TrimSpace(v.Package.Name) != coord.Name {
			continue
		}
		if semver.MatchesGHSAVersionRange(coord.ResolvedVersion, v.VulnerableVersionRange) {
			return true
		}
	}
	return false
}

func convertGHSARecord(ga ghsaAdvisory, retrievedAt, sourceURL string) Record {
	id := strings.TrimSpace(ga.GHSAID)
	aliases := []string{}
	if cve := strings.TrimSpace(ga.CVEID); cve != "" && cve != id {
		aliases = append(aliases, cve)
	}

	var sevs []RawSeverity
	if ga.CVSSSeverities != nil {
		if ga.CVSSSeverities.CVSSV4 != nil && strings.TrimSpace(ga.CVSSSeverities.CVSSV4.VectorString) != "" {
			sevs = append(sevs, RawSeverity{Type: "CVSS_V4", Score: strings.TrimSpace(ga.CVSSSeverities.CVSSV4.VectorString), Source: id})
		}
		if ga.CVSSSeverities.CVSSV3 != nil && strings.TrimSpace(ga.CVSSSeverities.CVSSV3.VectorString) != "" {
			sevs = append(sevs, RawSeverity{Type: "CVSS_V3", Score: strings.TrimSpace(ga.CVSSSeverities.CVSSV3.VectorString), Source: id})
		}
	}
	if ga.CVSS != nil && strings.TrimSpace(ga.CVSS.VectorString) != "" {
		sevs = append(sevs, RawSeverity{Type: "CVSS_V3", Score: strings.TrimSpace(ga.CVSS.VectorString), Source: id})
	}

	refs := make([]model.AdvisoryReference, 0, len(ga.References)+1)
	if u := strings.TrimSpace(ga.HTMLURL); u != "" {
		refs = append(refs, model.AdvisoryReference{Type: "ADVISORY", URL: u})
	}
	for _, u := range ga.References {
		if tu := strings.TrimSpace(u); tu != "" {
			refs = append(refs, model.AdvisoryReference{Type: "WEB", URL: tu})
		}
	}

	affected := make([]RawAffected, 0, len(ga.Vulnerabilities))
	for _, v := range ga.Vulnerabilities {
		eco := v.Package.Ecosystem
		if strings.EqualFold(eco, "nuget") {
			eco = string(model.EcosystemNuGet)
		} else if strings.EqualFold(eco, "npm") {
			eco = string(model.EcosystemNPM)
		}
		var ranges []RawRange
		if fixed := strings.TrimSpace(v.FirstPatchedVersion); fixed != "" {
			ranges = append(ranges, RawRange{
				Type:   "SEMVER",
				Events: []RawRangeEvent{{Introduced: "0"}, {Fixed: fixed}},
			})
		}
		affected = append(affected, RawAffected{
			Ecosystem:      eco,
			PackageName:    strings.TrimSpace(v.Package.Name),
			Ranges:         ranges,
			DatabaseSource: sourceURL,
		})
	}

	return Record{
		ID:               id,
		Aliases:          aliases,
		Summary:          strings.TrimSpace(ga.Summary),
		Details:          strings.TrimSpace(ga.Description),
		Published:        strings.TrimSpace(ga.PublishedAt),
		Modified:         strings.TrimSpace(ga.UpdatedAt),
		References:       refs,
		Severity:         sevs,
		DatabaseSeverity: strings.ToUpper(strings.TrimSpace(ga.Severity)),
		DatabaseSource:   sourceURL,
		Affected:         affected,
		RetrievedAt:      retrievedAt,
	}
}

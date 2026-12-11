package advisory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mpsoares/vigil/internal/model"
)

const (
	DefaultOSVBaseURL     = "https://api.osv.dev/v1"
	OSVMaxBatchSize       = 500
	OSVMaxHydrateConc     = 8
	OSVMaxRetries         = 3
	defaultRetryBaseDelay = 250 * time.Millisecond
)

// OSVProvider implements AdvisoryProvider against the OSV v1 HTTP API.
type OSVProvider struct {
	BaseURL        string
	HTTPClient     *http.Client
	MaxBatchSize   int
	MaxConcurrency int
	MaxRetries     int
	RetryBaseDelay time.Duration
	Clock          func() time.Time
	VerboseLog     func(format string, args ...any)
}

// NewOSVProvider creates an OSVProvider configured with the given HTTP timeout.
func NewOSVProvider(timeout time.Duration, verboseLog func(format string, args ...any)) *OSVProvider {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &OSVProvider{
		BaseURL:        DefaultOSVBaseURL,
		HTTPClient:     &http.Client{Timeout: timeout},
		MaxBatchSize:   OSVMaxBatchSize,
		MaxConcurrency: OSVMaxHydrateConc,
		MaxRetries:     OSVMaxRetries,
		RetryBaseDelay: defaultRetryBaseDelay,
		Clock:          time.Now,
		VerboseLog:     verboseLog,
	}
}

// Name returns a human-readable source identifier for report metadata.
func (p *OSVProvider) Name() string {
	return fmt.Sprintf("OSV (%s)", sanitizeURL(p.baseURL()))
}

func (p *OSVProvider) baseURL() string {
	b := strings.TrimSpace(p.BaseURL)
	if b == "" {
		return DefaultOSVBaseURL
	}
	return strings.TrimRight(b, "/")
}

func (p *OSVProvider) client() *http.Client {
	if p.HTTPClient != nil {
		return p.HTTPClient
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (p *OSVProvider) batchSize() int {
	if p.MaxBatchSize > 0 && p.MaxBatchSize <= OSVMaxBatchSize {
		return p.MaxBatchSize
	}
	return OSVMaxBatchSize
}

func (p *OSVProvider) concurrency() int {
	if p.MaxConcurrency > 0 && p.MaxConcurrency <= OSVMaxHydrateConc {
		return p.MaxConcurrency
	}
	return OSVMaxHydrateConc
}

func (p *OSVProvider) maxRetries() int {
	if p.MaxRetries >= 0 {
		return p.MaxRetries
	}
	return OSVMaxRetries
}

func (p *OSVProvider) retryBaseDelay() time.Duration {
	if p.RetryBaseDelay > 0 {
		return p.RetryBaseDelay
	}
	return defaultRetryBaseDelay
}

func (p *OSVProvider) nowUTC() string {
	if p.Clock != nil {
		return model.NewUTCString(p.Clock())
	}
	return model.NewUTCString(time.Now())
}

type osvPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

type osvQueryItem struct {
	Package   osvPackage `json:"package"`
	Version   string     `json:"version"`
	PageToken string     `json:"page_token,omitempty"`
}

type osvQueryBatchRequest struct {
	Queries []osvQueryItem `json:"queries"`
}

type osvVulnStub struct {
	ID       string `json:"id"`
	Modified string `json:"modified,omitempty"`
}

type osvQueryBatchEntry struct {
	Vulns         []osvVulnStub `json:"vulns"`
	NextPageToken string        `json:"next_page_token,omitempty"`
}

type osvQueryBatchResponse struct {
	Results []osvQueryBatchEntry `json:"results"`
}

type osvQueryResponse struct {
	Vulns         []osvVulnStub `json:"vulns"`
	NextPageToken string        `json:"next_page_token,omitempty"`
}

type osvVulnFull struct {
	ID               string                 `json:"id"`
	Aliases          []string               `json:"aliases"`
	Summary          string                 `json:"summary"`
	Details          string                 `json:"details"`
	Published        string                 `json:"published"`
	Modified         string                 `json:"modified"`
	Withdrawn        *string                `json:"withdrawn"`
	References       []osvReference         `json:"references"`
	Severity         []osvSeverity          `json:"severity"`
	DatabaseSpecific map[string]any         `json:"database_specific"`
	Affected         []osvAffected          `json:"affected"`
}

type osvReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type osvAffected struct {
	Package           osvPackage     `json:"package"`
	Ranges            []RawRange     `json:"ranges"`
	Severity          []osvSeverity  `json:"severity"`
	DatabaseSpecific  map[string]any `json:"database_specific"`
	EcosystemSpecific map[string]any `json:"ecosystem_specific"`
}

// QueryAdvisories deduplicates coordinates, executes chunked querybatch requests, follows
// next_page_token pagination via POST /v1/query, hydrates unique advisories via GET /v1/vulns/{id}
// with bounded concurrency, and filters withdrawn records.
func (p *OSVProvider) QueryAdvisories(ctx context.Context, coords []model.PackageCoordinate) (QueryResult, error) {
	res := QueryResult{
		Matches:           make(map[model.PackageCoordinate][]string),
		Advisories:        make(map[string]Record),
		OperationalErrors: []model.OperationalError{},
	}

	unique := deduplicateCoordinates(coords)
	if len(unique) == 0 {
		return res, nil
	}

	if p.VerboseLog != nil {
		p.VerboseLog("querying OSV for %d unique package coordinates (from %d input occurrences)", len(unique), len(coords))
	}

	chunkSize := p.batchSize()
	totalChunks := (len(unique) + chunkSize - 1) / chunkSize
	succeededChunks := 0
	hadErrors := false

	rawMatches := make(map[model.PackageCoordinate]map[string]bool)
	uniqueVulnIDs := make(map[string]bool)

	for start := 0; start < len(unique); start += chunkSize {
		end := start + chunkSize
		if end > len(unique) {
			end = len(unique)
		}
		chunk := unique[start:end]
		chunkNum := (start / chunkSize) + 1

		batchReq := osvQueryBatchRequest{Queries: make([]osvQueryItem, len(chunk))}
		for i, c := range chunk {
			batchReq.Queries[i] = osvQueryItem{
				Package: osvPackage{
					Ecosystem: string(c.Ecosystem),
					Name:      c.Name,
				},
				Version: c.ResolvedVersion,
			}
		}

		var batchResp osvQueryBatchResponse
		err := p.doJSONRequest(ctx, http.MethodPost, p.baseURL()+"/querybatch", batchReq, &batchResp)
		if err != nil {
			hadErrors = true
			res.OperationalErrors = append(res.OperationalErrors, model.OperationalError{
				Code:    "OSV_QUERYBATCH_ERROR",
				Scope:   fmt.Sprintf("chunk %d/%d", chunkNum, totalChunks),
				Message: sanitizeErrorText(err.Error()),
			})
			continue
		}

		if len(batchResp.Results) != len(chunk) {
			hadErrors = true
			res.OperationalErrors = append(res.OperationalErrors, model.OperationalError{
				Code:    "OSV_QUERYBATCH_MISMATCH",
				Scope:   fmt.Sprintf("chunk %d/%d", chunkNum, totalChunks),
				Message: fmt.Sprintf("OSV querybatch returned %d results for %d queries", len(batchResp.Results), len(chunk)),
			})
			continue
		}

		succeededChunks++
		for i, entry := range batchResp.Results {
			coord := chunk[i]
			for _, v := range entry.Vulns {
				id := strings.TrimSpace(v.ID)
				if id == "" {
					continue
				}
				if rawMatches[coord] == nil {
					rawMatches[coord] = make(map[string]bool)
				}
				rawMatches[coord][id] = true
				uniqueVulnIDs[id] = true
			}

			// Follow pagination via POST /v1/query if next_page_token is present
			if strings.TrimSpace(entry.NextPageToken) != "" {
				pageIDs, pageErr := p.followPagination(ctx, coord, entry.NextPageToken)
				if pageErr != nil {
					hadErrors = true
					res.OperationalErrors = append(res.OperationalErrors, model.OperationalError{
						Code:    "OSV_PAGINATION_ERROR",
						Scope:   fmt.Sprintf("%s:%s@%s", coord.Ecosystem, coord.Name, coord.ResolvedVersion),
						Message: sanitizeErrorText(pageErr.Error()),
					})
				}
				for _, id := range pageIDs {
					if rawMatches[coord] == nil {
						rawMatches[coord] = make(map[string]bool)
					}
					rawMatches[coord][id] = true
					uniqueVulnIDs[id] = true
				}
			}
		}
	}

	if succeededChunks == 0 && totalChunks > 0 {
		res.Failed = true
		return res, nil
	}

	// Hydrate unique advisory IDs via GET /v1/vulns/{id} with bounded concurrency (max 8)
	ids := make([]string, 0, len(uniqueVulnIDs))
	for id := range uniqueVulnIDs {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	if len(ids) > 0 && p.VerboseLog != nil {
		p.VerboseLog("hydrating %d unique OSV advisories (max concurrency %d)", len(ids), p.concurrency())
	}

	var (
		mu             sync.Mutex
		wg             sync.WaitGroup
		sem            = make(chan struct{}, p.concurrency())
		withdrawnSet   = make(map[string]bool)
		hydratedCount  int
	)

	for _, id := range ids {
		id := id
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()

			rec, err := p.hydrateAdvisory(ctx, id)
			mu.Lock()
			defer mu.Unlock()

			if err != nil {
				hadErrors = true
				res.OperationalErrors = append(res.OperationalErrors, model.OperationalError{
					Code:    "OSV_HYDRATION_ERROR",
					Scope:   id,
					Message: sanitizeErrorText(err.Error()),
				})
				return
			}
			hydratedCount++
			if strings.TrimSpace(rec.Withdrawn) != "" {
				withdrawnSet[id] = true
				res.WithdrawnFiltered++
				return
			}
			res.Advisories[id] = rec
		}()
	}
	wg.Wait()

	if p.VerboseLog != nil && res.WithdrawnFiltered > 0 {
		p.VerboseLog("filtered %d withdrawn OSV advisories", res.WithdrawnFiltered)
	}

	// Map only active, successfully hydrated advisories back to their coordinates
	for coord, idSet := range rawMatches {
		active := make([]string, 0, len(idSet))
		for id := range idSet {
			if withdrawnSet[id] {
				continue
			}
			if _, ok := res.Advisories[id]; ok {
				active = append(active, id)
			}
		}
		if len(active) > 0 {
			sort.Strings(active)
			res.Matches[coord] = active
		}
	}

	// Sort operational errors deterministically
	sort.Slice(res.OperationalErrors, func(i, j int) bool {
		if res.OperationalErrors[i].Code != res.OperationalErrors[j].Code {
			return res.OperationalErrors[i].Code < res.OperationalErrors[j].Code
		}
		if res.OperationalErrors[i].Scope != res.OperationalErrors[j].Scope {
			return res.OperationalErrors[i].Scope < res.OperationalErrors[j].Scope
		}
		return res.OperationalErrors[i].Message < res.OperationalErrors[j].Message
	})

	if hadErrors {
		if len(ids) > 0 && hydratedCount == 0 && succeededChunks == 0 {
			res.Failed = true
		} else {
			res.Partial = true
		}
	}

	return res, nil
}

func (p *OSVProvider) followPagination(ctx context.Context, coord model.PackageCoordinate, initialToken string) ([]string, error) {
	seenTokens := make(map[string]bool)
	token := strings.TrimSpace(initialToken)
	var ids []string

	for token != "" {
		if seenTokens[token] {
			return ids, fmt.Errorf("OSV pagination loop detected: repeated next_page_token")
		}
		seenTokens[token] = true

		req := osvQueryItem{
			Package: osvPackage{
				Ecosystem: string(coord.Ecosystem),
				Name:      coord.Name,
			},
			Version:   coord.ResolvedVersion,
			PageToken: token,
		}
		var resp osvQueryResponse
		if err := p.doJSONRequest(ctx, http.MethodPost, p.baseURL()+"/query", req, &resp); err != nil {
			return ids, err
		}
		for _, v := range resp.Vulns {
			if id := strings.TrimSpace(v.ID); id != "" {
				ids = append(ids, id)
			}
		}
		token = strings.TrimSpace(resp.NextPageToken)
	}
	return ids, nil
}

func (p *OSVProvider) hydrateAdvisory(ctx context.Context, id string) (Record, error) {
	endpoint := p.baseURL() + "/vulns/" + url.PathEscape(id)
	var full osvVulnFull
	if err := p.doJSONRequest(ctx, http.MethodGet, endpoint, nil, &full); err != nil {
		return Record{}, err
	}
	if strings.TrimSpace(full.ID) == "" {
		return Record{}, fmt.Errorf("hydrated OSV record for %s is missing 'id' field", id)
	}

	rec := Record{
		ID:          strings.TrimSpace(full.ID),
		Aliases:     nonNilStrings(full.Aliases),
		Summary:     strings.TrimSpace(full.Summary),
		Details:     strings.TrimSpace(full.Details),
		Published:   strings.TrimSpace(full.Published),
		Modified:    strings.TrimSpace(full.Modified),
		References:  make([]model.AdvisoryReference, 0, len(full.References)),
		Severity:    make([]RawSeverity, 0, len(full.Severity)),
		Affected:    make([]RawAffected, 0, len(full.Affected)),
		RetrievedAt: p.nowUTC(),
	}

	if full.Withdrawn != nil {
		rec.Withdrawn = strings.TrimSpace(*full.Withdrawn)
	}

	for _, r := range full.References {
		if u := strings.TrimSpace(r.URL); u != "" {
			rec.References = append(rec.References, model.AdvisoryReference{
				Type: strings.TrimSpace(r.Type),
				URL:  u,
			})
		}
	}

	for _, s := range full.Severity {
		rec.Severity = append(rec.Severity, RawSeverity{
			Type:   strings.TrimSpace(s.Type),
			Score:  strings.TrimSpace(s.Score),
			Source: rec.ID,
		})
	}

	rec.DatabaseSeverity = extractStringField(full.DatabaseSpecific, "severity")
	rec.DatabaseSource = extractStringField(full.DatabaseSpecific, "source")

	for _, af := range full.Affected {
		rawAf := RawAffected{
			Ecosystem:         strings.TrimSpace(af.Package.Ecosystem),
			PackageName:       strings.TrimSpace(af.Package.Name),
			Ranges:            af.Ranges,
			Severity:          make([]RawSeverity, 0, len(af.Severity)),
			DatabaseSeverity:  extractStringField(af.DatabaseSpecific, "severity"),
			EcosystemSeverity: extractStringField(af.EcosystemSpecific, "severity"),
			DatabaseSource:    extractStringField(af.DatabaseSpecific, "source"),
		}
		for _, s := range af.Severity {
			rawAf.Severity = append(rawAf.Severity, RawSeverity{
				Type:   strings.TrimSpace(s.Type),
				Score:  strings.TrimSpace(s.Score),
				Source: rec.ID,
			})
		}
		rec.Affected = append(rec.Affected, rawAf)
	}

	return rec, nil
}

func (p *OSVProvider) doJSONRequest(ctx context.Context, method, endpoint string, body any, out any) error {
	var payload []byte
	var err error
	if body != nil {
		payload, err = json.Marshal(body)
		if err != nil {
			return fmt.Errorf("marshal request: %w", err)
		}
	}

	maxRetries := p.maxRetries()
	baseDelay := p.retryBaseDelay()
	safeURL := sanitizeURL(endpoint)

	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		var bodyReader io.Reader
		if payload != nil {
			bodyReader = bytes.NewReader(payload)
		}

		req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
		if err != nil {
			return fmt.Errorf("create request %s %s: %w", method, safeURL, err)
		}
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "github.com/mpsoares/vigil/1.0")

		resp, err := p.client().Do(req)
		if err != nil {
			lastErr = fmt.Errorf("HTTP %s %s failed: %w", method, safeURL, err)
			// Only retry network errors if not context canceled/deadline exceeded
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return lastErr
			}
			if attempt < maxRetries {
				if waitErr := sleepWithContext(ctx, backoffDelay(baseDelay, attempt, "")); waitErr != nil {
					return waitErr
				}
				continue
			}
			return lastErr
		}

		respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
		resp.Body.Close()

		if readErr != nil {
			return fmt.Errorf("read response from %s %s: %w", method, safeURL, readErr)
		}

		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
			lastErr = fmt.Errorf("HTTP %d from %s %s", resp.StatusCode, method, safeURL)
			if attempt < maxRetries {
				delay := backoffDelay(baseDelay, attempt, resp.Header.Get("Retry-After"))
				if p.VerboseLog != nil {
					p.VerboseLog("received HTTP %d from %s; retrying (%d/%d) after %s", resp.StatusCode, safeURL, attempt+1, maxRetries, delay)
				}
				if waitErr := sleepWithContext(ctx, delay); waitErr != nil {
					return waitErr
				}
				continue
			}
			return lastErr
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("HTTP %d from %s %s", resp.StatusCode, method, safeURL)
		}

		if err := json.Unmarshal(respBytes, out); err != nil {
			return fmt.Errorf("malformed JSON response from %s %s: %w", method, safeURL, err)
		}
		return nil
	}

	return lastErr
}

func backoffDelay(base time.Duration, attempt int, retryAfter string) time.Duration {
	if ra := strings.TrimSpace(retryAfter); ra != "" {
		if secs, err := strconv.Atoi(ra); err == nil && secs >= 0 {
			return time.Duration(secs) * time.Second
		}
		if t, err := http.ParseTime(ra); err == nil {
			d := time.Until(t)
			if d > 0 {
				return d
			}
			return 0
		}
	}
	return base * (1 << attempt)
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func deduplicateCoordinates(coords []model.PackageCoordinate) []model.PackageCoordinate {
	seen := make(map[model.PackageCoordinate]bool, len(coords))
	out := make([]model.PackageCoordinate, 0, len(coords))
	for _, c := range coords {
		if c.Name == "" || c.ResolvedVersion == "" {
			continue
		}
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Ecosystem != out[j].Ecosystem {
			return out[i].Ecosystem < out[j].Ecosystem
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].ResolvedVersion < out[j].ResolvedVersion
	})
	return out
}

func extractStringField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func nonNilStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// sanitizeURL strips embedded userinfo credentials and query parameters from URLs before logging.
func sanitizeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	u.User = nil
	u.RawQuery = ""
	return u.String()
}

// sanitizeErrorText removes any credentials embedded in URLs inside error strings.
func sanitizeErrorText(msg string) string {
	fields := strings.Fields(msg)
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

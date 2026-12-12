package enrich

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mpsoares/vigil/internal/cache"
	"github.com/mpsoares/vigil/internal/model"
)

const (
	DefaultKEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	DefaultEPSSURL = "https://api.first.org/data/v1/epss"
	epssBatchSize  = 100
)

// Enricher attaches threat-intelligence metadata (such as CISA KEV and FIRST EPSS) to findings.
type Enricher interface {
	Name() string
	Enrich(ctx context.Context, findings []model.Finding) ([]model.Finding, []model.OperationalError)
}

// KEVEnricher cross-references matched CVEs against the CISA Known Exploited Vulnerabilities catalog.
type KEVEnricher struct {
	FeedURL    string
	HTTPClient *http.Client
	CacheStore *cache.Store
	VerboseLog func(format string, args ...any)
}

func NewKEVEnricher(timeout time.Duration, verboseLog func(format string, args ...any)) *KEVEnricher {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &KEVEnricher{
		FeedURL:    DefaultKEVURL,
		HTTPClient: &http.Client{Timeout: timeout},
		VerboseLog: verboseLog,
	}
}

func (e *KEVEnricher) Name() string {
	return "CISA KEV"
}

type kevFeed struct {
	Vulnerabilities []kevEntry `json:"vulnerabilities"`
}

type kevEntry struct {
	CVEID                      string `json:"cveID"`
	DateAdded                  string `json:"dateAdded"`
	DueDate                    string `json:"dueDate"`
	KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
}

func (e *KEVEnricher) Enrich(ctx context.Context, findings []model.Finding) ([]model.Finding, []model.OperationalError) {
	if len(findings) == 0 || len(collectUniqueCVEs(findings)) == 0 {
		return findings, nil
	}

	endpoint := strings.TrimSpace(e.FeedURL)
	if endpoint == "" {
		endpoint = DefaultKEVURL
	}
	client := e.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}

	var feed kevFeed
	cacheKey := sanitizeURL(endpoint)
	cacheHit := e.CacheStore != nil && e.CacheStore.Get("kev-catalog", cacheKey, &feed)

	if cacheHit {
		if e.VerboseLog != nil {
			e.VerboseLog("CISA KEV catalog loaded from local disk cache (%d entries)", len(feed.Vulnerabilities))
		}
	} else {
		if e.VerboseLog != nil {
			e.VerboseLog("fetching CISA KEV catalog from %s", cacheKey)
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return findings, []model.OperationalError{{Code: "KEV_ENRICH_ERROR", Scope: "CISA KEV", Message: err.Error()}}
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "github.com/mpsoares/vigil/1.5")

		resp, err := client.Do(req)
		if err != nil {
			return findings, []model.OperationalError{{Code: "KEV_ENRICH_ERROR", Scope: "CISA KEV", Message: err.Error()}}
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
		resp.Body.Close()
		if readErr != nil {
			return findings, []model.OperationalError{{Code: "KEV_ENRICH_ERROR", Scope: "CISA KEV", Message: readErr.Error()}}
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return findings, []model.OperationalError{{Code: "KEV_ENRICH_ERROR", Scope: "CISA KEV", Message: fmt.Sprintf("HTTP %d from CISA KEV feed", resp.StatusCode)}}
		}

		if err := json.Unmarshal(body, &feed); err != nil {
			return findings, []model.OperationalError{{Code: "KEV_ENRICH_ERROR", Scope: "CISA KEV", Message: fmt.Sprintf("malformed CISA KEV JSON: %v", err)}}
		}
		if e.CacheStore != nil {
			if setErr := e.CacheStore.Set("kev-catalog", cacheKey, feed); setErr != nil && e.VerboseLog != nil {
				e.VerboseLog("CISA KEV cache write skipped: %v", setErr)
			}
		}
	}

	byCVE := make(map[string]kevEntry, len(feed.Vulnerabilities))
	for _, v := range feed.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(v.CVEID))
		if id != "" {
			byCVE[id] = v
		}
	}

	out := make([]model.Finding, len(findings))
	copy(out, findings)
	matchedCount := 0
	for i := range out {
		for _, cve := range extractFindingCVEs(out[i]) {
			if entry, ok := byCVE[cve]; ok {
				if out[i].ThreatIntel == nil {
					out[i].ThreatIntel = &model.ThreatIntel{}
				}
				out[i].ThreatIntel.KnownExploited = true
				out[i].ThreatIntel.KEVDateAdded = strings.TrimSpace(entry.DateAdded)
				out[i].ThreatIntel.KEVDueDate = strings.TrimSpace(entry.DueDate)
				out[i].ThreatIntel.KEVRansomware = strings.TrimSpace(entry.KnownRansomwareCampaignUse)
				matchedCount++
				break
			}
		}
	}
	if e.VerboseLog != nil {
		e.VerboseLog("CISA KEV enrichment matched %d findings", matchedCount)
	}
	return out, nil
}

// EPSSEnricher fetches 30-day exploitation probability scores from the FIRST EPSS v1 API.
type EPSSEnricher struct {
	BaseURL    string
	HTTPClient *http.Client
	BatchSize  int
	VerboseLog func(format string, args ...any)
}

func NewEPSSEnricher(timeout time.Duration, verboseLog func(format string, args ...any)) *EPSSEnricher {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &EPSSEnricher{
		BaseURL:    DefaultEPSSURL,
		HTTPClient: &http.Client{Timeout: timeout},
		BatchSize:  epssBatchSize,
		VerboseLog: verboseLog,
	}
}

func (e *EPSSEnricher) Name() string {
	return "FIRST EPSS"
}

type epssResponse struct {
	Data []epssItem `json:"data"`
}

type epssItem struct {
	CVE        string `json:"cve"`
	EPSS       string `json:"epss"`
	Percentile string `json:"percentile"`
	Date       string `json:"date"`
}

type parsedEPSS struct {
	score      float64
	percentile float64
	date       string
}

func (e *EPSSEnricher) Enrich(ctx context.Context, findings []model.Finding) ([]model.Finding, []model.OperationalError) {
	cves := collectUniqueCVEs(findings)
	if len(findings) == 0 || len(cves) == 0 {
		return findings, nil
	}

	base := strings.TrimRight(strings.TrimSpace(e.BaseURL), "/")
	if base == "" {
		base = DefaultEPSSURL
	}
	client := e.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	batchSz := e.BatchSize
	if batchSz <= 0 || batchSz > epssBatchSize {
		batchSz = epssBatchSize
	}

	if e.VerboseLog != nil {
		e.VerboseLog("querying FIRST EPSS for %d unique CVEs", len(cves))
	}

	scores := make(map[string]parsedEPSS, len(cves))
	var opErrs []model.OperationalError

	for start := 0; start < len(cves); start += batchSz {
		end := start + batchSz
		if end > len(cves) {
			end = len(cves)
		}
		chunk := cves[start:end]
		endpoint := base + "?cve=" + url.QueryEscape(strings.Join(chunk, ","))

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			opErrs = append(opErrs, model.OperationalError{Code: "EPSS_ENRICH_ERROR", Scope: "FIRST EPSS", Message: err.Error()})
			continue
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "github.com/mpsoares/vigil/1.3")

		resp, err := client.Do(req)
		if err != nil {
			opErrs = append(opErrs, model.OperationalError{Code: "EPSS_ENRICH_ERROR", Scope: "FIRST EPSS", Message: err.Error()})
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
		resp.Body.Close()
		if readErr != nil {
			opErrs = append(opErrs, model.OperationalError{Code: "EPSS_ENRICH_ERROR", Scope: "FIRST EPSS", Message: readErr.Error()})
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			opErrs = append(opErrs, model.OperationalError{Code: "EPSS_ENRICH_ERROR", Scope: "FIRST EPSS", Message: fmt.Sprintf("HTTP %d from FIRST EPSS API", resp.StatusCode)})
			continue
		}

		var parsed epssResponse
		if err := json.Unmarshal(body, &parsed); err != nil {
			opErrs = append(opErrs, model.OperationalError{Code: "EPSS_ENRICH_ERROR", Scope: "FIRST EPSS", Message: fmt.Sprintf("malformed EPSS JSON: %v", err)})
			continue
		}

		for _, item := range parsed.Data {
			cve := strings.ToUpper(strings.TrimSpace(item.CVE))
			sc, err1 := strconv.ParseFloat(strings.TrimSpace(item.EPSS), 64)
			pct, err2 := strconv.ParseFloat(strings.TrimSpace(item.Percentile), 64)
			if cve == "" || err1 != nil || err2 != nil {
				continue
			}
			scores[cve] = parsedEPSS{
				score:      sc,
				percentile: pct,
				date:       strings.TrimSpace(item.Date),
			}
		}
	}

	out := make([]model.Finding, len(findings))
	copy(out, findings)
	for i := range out {
		var best *parsedEPSS
		for _, cve := range extractFindingCVEs(out[i]) {
			if s, ok := scores[cve]; ok {
				if best == nil || s.score > best.score {
					cp := s
					best = &cp
				}
			}
		}
		if best != nil {
			if out[i].ThreatIntel == nil {
				out[i].ThreatIntel = &model.ThreatIntel{}
			}
			sc := best.score
			pct := best.percentile
			out[i].ThreatIntel.EPSSScore = &sc
			out[i].ThreatIntel.EPSSPercentile = &pct
			out[i].ThreatIntel.EPSSDate = best.date
		}
	}

	return out, opErrs
}

func collectUniqueCVEs(findings []model.Finding) []string {
	seen := make(map[string]bool)
	for _, f := range findings {
		for _, cve := range extractFindingCVEs(f) {
			seen[cve] = true
		}
	}
	out := make([]string, 0, len(seen))
	for cve := range seen {
		out = append(out, cve)
	}
	sort.Strings(out)
	return out
}

func extractFindingCVEs(f model.Finding) []string {
	var cves []string
	if id := strings.ToUpper(strings.TrimSpace(f.Advisory.ID)); strings.HasPrefix(id, "CVE-") {
		cves = append(cves, id)
	}
	for _, al := range f.Advisory.Aliases {
		if u := strings.ToUpper(strings.TrimSpace(al)); strings.HasPrefix(u, "CVE-") {
			cves = append(cves, u)
		}
	}
	return cves
}

func sanitizeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	u.User = nil
	u.RawQuery = ""
	return u.String()
}

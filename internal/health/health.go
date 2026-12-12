package health

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mpsoares/vigil/internal/cache"
	"github.com/mpsoares/vigil/internal/model"
)

const (
	DefaultNuGetRegBaseURL = "https://api.nuget.org/v3/registration5-gz-semver2"
	DefaultNPMRegBaseURL   = "https://registry.npmjs.org"
	DefaultAbandonedMonths = 36
	maxHealthConcurrency   = 8
)

// Popular high-value npm packages for zero-network typosquatting heuristics.
var popularNPMPackages = []string{
	"lodash", "express", "react", "react-dom", "axios", "chalk", "commander", "debug",
	"dotenv", "fs-extra", "glob", "inquirer", "jest", "jsonwebtoken", "moment", "mongoose",
	"next", "nodemon", "prettier", "qs", "request", "rxjs", "semver", "socket.io",
	"styled-components", "tailwindcss", "tslib", "typescript", "underscore", "uuid",
	"vite", "vue", "webpack", "ws", "yargs", "zod", "async", "bluebird", "body-parser",
	"cheerio", "classnames", "colors", "cookie-parser", "core-js", "cors", "cross-env",
	"crypto-js", "date-fns", "dayjs", "ejs", "eslint", "fastify", "form-data", "got",
	"graphql", "handlebars", "helmet", "http-proxy", "ioredis", "joi", "jquery", "js-yaml",
	"knex", "koa", "less", "lru-cache", "minimist", "mkdirp", "mocha", "morgan", "multer",
	"mysql2", "nanoid", "node-fetch", "nodemailer", "ora", "pg", "pino", "postcss",
	"prisma", "puppeteer", "ramda", "redis", "rimraf", "rollup", "sass", "sequelize",
	"sharp", "shelljs", "sinon", "stripe", "superagent", "supertest", "tar", "through2",
	"tslint", "uglify-js", "validator", "winston", "xml2js", "yaml",
}

// Popular high-value NuGet packages for zero-network typosquatting heuristics.
var popularNuGetPackages = []string{
	"Newtonsoft.Json", "Serilog", "AutoMapper", "Dapper", "FluentValidation", "Polly",
	"MediatR", "NLog", "RestSharp", "StackExchange.Redis", "Swashbuckle.AspNetCore",
	"EntityFramework", "xunit", "NUnit", "Moq", "NSubstitute", "FluentAssertions",
	"Bogus", "Castle.Core", "CsvHelper", "EPPlus", "Hangfire", "Humanizer", "MailKit",
	"MassTransit", "MimeKit", "MongoDB.Driver", "MySqlConnector", "Npgsql", "Oracle.ManagedDataAccess",
	"Quartz", "RabbitMQ.Client", "Refit", "Scrutor", "Sentry", "SixLabors.ImageSharp",
	"SkiaSharp", "System.Text.Json", "System.IdentityModel.Tokens.Jwt", "Azure.Identity",
	"Azure.Storage.Blobs", "AWSSDK.S3", "AWSSDK.Core", "Grpc.Net.Client", "Google.Protobuf",
	"HtmlAgilityPack", "IdentityModel", "JWT", "LiteDB", "Mapster", "NodaTime",
	"OpenTelemetry", "PDFsharp", "Protobuf-net", "QuestPDF", "SharpZipLib", "YamlDotNet",
}

// DetectTyposquats runs zero-network Damerau-Levenshtein, delimiter-swap, and homoglyph
// checks against a built-in corpus of high-value npm and NuGet packages.
func DetectTyposquats(occurrences []model.PackageOccurrence) []model.SupplyChainSignal {
	type pkgKey struct {
		eco  model.Ecosystem
		name string
		ver  string
	}
	projsByPkg := make(map[pkgKey]map[string]bool)
	for _, occ := range occurrences {
		if occ.Ecosystem != model.EcosystemNPM && occ.Ecosystem != model.EcosystemNuGet {
			continue
		}
		k := pkgKey{eco: occ.Ecosystem, name: occ.Name, ver: occ.ResolvedVersion}
		if projsByPkg[k] == nil {
			projsByPkg[k] = make(map[string]bool)
		}
		if occ.ProjectPath != "" {
			projsByPkg[k][occ.ProjectPath] = true
		}
	}

	npmExact := make(map[string]bool, len(popularNPMPackages))
	for _, p := range popularNPMPackages {
		npmExact[strings.ToLower(p)] = true
	}
	nugetExact := make(map[string]bool, len(popularNuGetPackages))
	for _, p := range popularNuGetPackages {
		nugetExact[strings.ToLower(p)] = true
	}

	var signals []model.SupplyChainSignal
	for k, projMap := range projsByPkg {
		var corpus []string
		var exactMap map[string]bool
		if k.eco == model.EcosystemNPM {
			corpus = popularNPMPackages
			exactMap = npmExact
		} else {
			corpus = popularNuGetPackages
			exactMap = nugetExact
		}

		// Skip legitimate well-known namespaces or exact corpus matches.
		lower := strings.ToLower(strings.TrimSpace(k.name))
		if lower == "" || exactMap[lower] {
			continue
		}
		if strings.HasPrefix(lower, "@types/") || strings.HasPrefix(lower, "microsoft.") || strings.HasPrefix(lower, "system.") {
			continue
		}

		// Compare base package name (stripping scope only for scoped-confusion check).
		compareName := lower
		isScoped := false
		if k.eco == model.EcosystemNPM && strings.HasPrefix(lower, "@") {
			if slash := strings.IndexByte(lower, '/'); slash > 0 && slash < len(lower)-1 {
				compareName = lower[slash+1:]
				isScoped = true
			}
		}

		matchedTarget := ""
		matchReason := ""
		normPkg := normalizeTypoToken(compareName)

		for _, target := range corpus {
			tLower := strings.ToLower(target)
			if compareName == tLower {
				// Scoped package copying an unscoped popular name (e.g., @evil/lodash)
				// Skip official-looking scopes like @lodash/lodash or @jest/jest.
				if isScoped && !strings.HasPrefix(lower, "@"+tLower+"/") {
					matchedTarget = target
					matchReason = fmt.Sprintf("scoped package %q mirrors popular unscoped package %q", k.name, target)
					break
				}
				continue
			}

			// Delimiter / homoglyph match (e.g., lo-dash / 1odash vs lodash)
			normTarget := normalizeTypoToken(tLower)
			if len(normTarget) >= 4 && normPkg == normTarget && !isScoped {
				matchedTarget = target
				matchReason = fmt.Sprintf("package name %q closely mimics popular package %q via delimiter or homoglyph substitution", k.name, target)
				break
			}

			// Edit-distance check (only on unscoped names or full NuGet IDs, skipping short names to avoid false positives).
			if isScoped || len(tLower) < 5 {
				continue
			}
			maxDist := 1
			if len(tLower) >= 9 {
				maxDist = 2
			}
			// Guard against wildly different lengths.
			diff := len(compareName) - len(tLower)
			if diff < -maxDist || diff > maxDist {
				continue
			}
			if d := damerauLevenshtein(compareName, tLower); d > 0 && d <= maxDist {
				matchedTarget = target
				matchReason = fmt.Sprintf("package name %q is edit-distance %d from popular package %q (possible typosquat)", k.name, d, target)
				break
			}
		}

		if matchedTarget != "" {
			signals = append(signals, model.SupplyChainSignal{
				Kind:            "typosquat",
				Severity:        model.SeverityHigh,
				Ecosystem:       k.eco,
				Package:         k.name,
				ResolvedVersion: k.ver,
				SimilarTo:       matchedTarget,
				Message:         matchReason,
				Projects:        sortedKeys(projMap),
			})
		}
	}

	sortSignals(signals)
	return signals
}

// Checker queries public NuGet and npm registries (opt-in only) for deprecation,
// unlisted status, and package abandonment signals.
type Checker struct {
	NuGetBaseURL    string
	NPMBaseURL      string
	AbandonedMonths int
	HTTPClient      *http.Client
	CacheStore      *cache.Store
	Clock           func() time.Time
	VerboseLog      func(format string, args ...any)
}

// NewChecker constructs an opt-in registry health checker.
func NewChecker(timeout time.Duration, abandonedMonths int, cacheStore *cache.Store, verboseLog func(format string, args ...any)) *Checker {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	if abandonedMonths <= 0 {
		abandonedMonths = DefaultAbandonedMonths
	}
	return &Checker{
		NuGetBaseURL:    DefaultNuGetRegBaseURL,
		NPMBaseURL:      DefaultNPMRegBaseURL,
		AbandonedMonths: abandonedMonths,
		HTTPClient:      &http.Client{Timeout: timeout},
		CacheStore:      cacheStore,
		Clock:           time.Now,
		VerboseLog:      verboseLog,
	}
}

type cachedHealthInfo struct {
	Deprecated    bool   `json:"deprecated,omitempty"`
	DepMessage    string `json:"depMessage,omitempty"`
	Alternative   string `json:"alternative,omitempty"`
	Unlisted      bool   `json:"unlisted,omitempty"`
	LastPublished string `json:"lastPublished,omitempty"` // RFC3339
}

// Check inspects unique NuGet and npm package coordinates against public registries.
func (c *Checker) Check(ctx context.Context, occurrences []model.PackageOccurrence) ([]model.SupplyChainSignal, []model.OperationalError) {
	type pkgKey struct {
		eco  model.Ecosystem
		name string
		ver  string
	}
	projsByPkg := make(map[pkgKey]map[string]bool)
	var keys []pkgKey
	for _, occ := range occurrences {
		if occ.Ecosystem != model.EcosystemNPM && occ.Ecosystem != model.EcosystemNuGet {
			continue
		}
		k := pkgKey{eco: occ.Ecosystem, name: occ.Name, ver: occ.ResolvedVersion}
		if projsByPkg[k] == nil {
			projsByPkg[k] = make(map[string]bool)
			keys = append(keys, k)
		}
		if occ.ProjectPath != "" {
			projsByPkg[k][occ.ProjectPath] = true
		}
	}
	if len(keys) == 0 {
		return nil, nil
	}

	sort.Slice(keys, func(i, j int) bool {
		if keys[i].eco != keys[j].eco {
			return keys[i].eco < keys[j].eco
		}
		if keys[i].name != keys[j].name {
			return keys[i].name < keys[j].name
		}
		return keys[i].ver < keys[j].ver
	})

	now := time.Now().UTC()
	if c.Clock != nil {
		now = c.Clock().UTC()
	}
	abandonedMonths := c.AbandonedMonths
	if abandonedMonths <= 0 {
		abandonedMonths = DefaultAbandonedMonths
	}
	cutoff := now.AddDate(0, -abandonedMonths, 0)

	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		sem     = make(chan struct{}, maxHealthConcurrency)
		signals []model.SupplyChainSignal
		opErrs  []model.OperationalError
	)

	for _, k := range keys {
		k := k
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()

			info, err := c.fetchPackageHealth(ctx, k.eco, k.name, k.ver)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				opErrs = append(opErrs, model.OperationalError{
					Code:    "HEALTH_CHECK_ERROR",
					Scope:   fmt.Sprintf("%s:%s@%s", k.eco, k.name, k.ver),
					Message: err.Error(),
				})
				return
			}
			projs := sortedKeys(projsByPkg[k])
			if info.Deprecated {
				msg := info.DepMessage
				if msg == "" {
					msg = "package version is marked deprecated upstream"
				}
				signals = append(signals, model.SupplyChainSignal{
					Kind:            "deprecated",
					Severity:        model.SeverityMedium,
					Ecosystem:       k.eco,
					Package:         k.name,
					ResolvedVersion: k.ver,
					Alternative:     info.Alternative,
					Message:         msg,
					Projects:        projs,
				})
			}
			if info.Unlisted {
				signals = append(signals, model.SupplyChainSignal{
					Kind:            "unlisted",
					Severity:        model.SeverityMedium,
					Ecosystem:       k.eco,
					Package:         k.name,
					ResolvedVersion: k.ver,
					Message:         "package version is unlisted on NuGet registry",
					Projects:        projs,
				})
			}
			if info.LastPublished != "" {
				if pubTime, pErr := parseFlexibleTime(info.LastPublished); pErr == nil && pubTime.Before(cutoff) {
					signals = append(signals, model.SupplyChainSignal{
						Kind:            "abandoned",
						Severity:        model.SeverityLow,
						Ecosystem:       k.eco,
						Package:         k.name,
						ResolvedVersion: k.ver,
						LastPublished:   pubTime.UTC().Format("2006-01-02"),
						Message:         fmt.Sprintf("no upstream release since %s (> %d months ago)", pubTime.UTC().Format("2006-01-02"), abandonedMonths),
						Projects:        projs,
					})
				}
			}
		}()
	}
	wg.Wait()

	sortSignals(signals)
	sort.Slice(opErrs, func(i, j int) bool {
		if opErrs[i].Scope != opErrs[j].Scope {
			return opErrs[i].Scope < opErrs[j].Scope
		}
		return opErrs[i].Message < opErrs[j].Message
	})
	return signals, opErrs
}

func (c *Checker) fetchPackageHealth(ctx context.Context, eco model.Ecosystem, name, ver string) (cachedHealthInfo, error) {
	cacheKey := strings.ToLower(string(eco)) + ":" + strings.ToLower(name) + "@" + ver
	if c.CacheStore != nil {
		var hit cachedHealthInfo
		if c.CacheStore.Get("pkg-health-v1", cacheKey, &hit) {
			return hit, nil
		}
	}

	var info cachedHealthInfo
	var err error
	if eco == model.EcosystemNuGet {
		info, err = c.fetchNuGetHealth(ctx, name, ver)
	} else {
		info, err = c.fetchNPMHealth(ctx, name, ver)
	}
	if err != nil {
		return info, err
	}
	if c.CacheStore != nil {
		_ = c.CacheStore.Set("pkg-health-v1", cacheKey, info)
	}
	return info, nil
}

type nugetRegIndex struct {
	Items []nugetRegPage `json:"items"`
}
type nugetRegPage struct {
	ID    string          `json:"@id"`
	Items []nugetRegLeafW `json:"items"`
}
type nugetRegLeafW struct {
	CatalogEntry nugetCatalogEntry `json:"catalogEntry"`
}
type nugetCatalogEntry struct {
	Version     string            `json:"version"`
	Listed      *bool             `json:"listed"`
	Published   string            `json:"published"`
	Deprecation *nugetDeprecation `json:"deprecation"`
}
type nugetDeprecation struct {
	Reasons          []string `json:"reasons"`
	Message          string   `json:"message"`
	AlternatePackage *struct {
		ID string `json:"id"`
	} `json:"alternatePackage"`
}

func (c *Checker) fetchNuGetHealth(ctx context.Context, name, ver string) (cachedHealthInfo, error) {
	base := strings.TrimRight(strings.TrimSpace(c.NuGetBaseURL), "/")
	if base == "" {
		base = DefaultNuGetRegBaseURL
	}
	endpoint := base + "/" + url.PathEscape(strings.ToLower(name)) + "/index.json"
	body, status, err := c.doGET(ctx, endpoint)
	if err != nil {
		return cachedHealthInfo{}, err
	}
	if status == http.StatusNotFound {
		// Private/internal package not on nuget.org: do not treat as operational failure.
		return cachedHealthInfo{}, nil
	}
	if status < 200 || status >= 300 {
		return cachedHealthInfo{}, fmt.Errorf("HTTP %d from NuGet registration API", status)
	}

	var idx nugetRegIndex
	if err := json.Unmarshal(body, &idx); err != nil {
		return cachedHealthInfo{}, fmt.Errorf("malformed NuGet registration JSON: %w", err)
	}

	var out cachedHealthInfo
	var latestPub time.Time

	inspectEntries := func(leaves []nugetRegLeafW) {
		for _, leaf := range leaves {
			ce := leaf.CatalogEntry
			if ce.Published != "" {
				if pt, err := parseFlexibleTime(ce.Published); err == nil && pt.Year() > 1990 && pt.After(latestPub) {
					latestPub = pt
				}
			}
			if strings.EqualFold(strings.TrimSpace(ce.Version), ver) {
				if ce.Listed != nil && !*ce.Listed {
					out.Unlisted = true
				}
				if ce.Deprecation != nil {
					out.Deprecated = true
					parts := append([]string(nil), ce.Deprecation.Reasons...)
					if m := strings.TrimSpace(ce.Deprecation.Message); m != "" {
						parts = append(parts, m)
					}
					out.DepMessage = strings.Join(parts, ": ")
					if ce.Deprecation.AlternatePackage != nil {
						out.Alternative = strings.TrimSpace(ce.Deprecation.AlternatePackage.ID)
					}
				}
			}
		}
	}

	for _, page := range idx.Items {
		if len(page.Items) > 0 {
			inspectEntries(page.Items)
		}
	}
	if !latestPub.IsZero() {
		out.LastPublished = latestPub.UTC().Format(time.RFC3339)
	}
	return out, nil
}

type npmRegistryDoc struct {
	Time     map[string]string `json:"time"`
	Versions map[string]struct {
		Deprecated any `json:"deprecated"`
	} `json:"versions"`
}

func (c *Checker) fetchNPMHealth(ctx context.Context, name, ver string) (cachedHealthInfo, error) {
	base := strings.TrimRight(strings.TrimSpace(c.NPMBaseURL), "/")
	if base == "" {
		base = DefaultNPMRegBaseURL
	}
	escaped := url.PathEscape(name)
	endpoint := base + "/" + escaped
	body, status, err := c.doGET(ctx, endpoint)
	if err != nil {
		return cachedHealthInfo{}, err
	}
	if status == http.StatusNotFound {
		return cachedHealthInfo{}, nil
	}
	if status < 200 || status >= 300 {
		return cachedHealthInfo{}, fmt.Errorf("HTTP %d from npm registry", status)
	}

	var doc npmRegistryDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return cachedHealthInfo{}, fmt.Errorf("malformed npm registry JSON: %w", err)
	}

	var out cachedHealthInfo
	if vDoc, ok := doc.Versions[ver]; ok && vDoc.Deprecated != nil {
		switch dv := vDoc.Deprecated.(type) {
		case string:
			if strings.TrimSpace(dv) != "" {
				out.Deprecated = true
				out.DepMessage = strings.TrimSpace(dv)
			}
		case bool:
			if dv {
				out.Deprecated = true
				out.DepMessage = "package version is marked deprecated on npm"
			}
		}
	}

	var latestPub time.Time
	for k, ts := range doc.Time {
		if k == "created" || k == "modified" {
			continue
		}
		if pt, err := parseFlexibleTime(ts); err == nil && pt.After(latestPub) {
			latestPub = pt
		}
	}
	if latestPub.IsZero() && doc.Time["modified"] != "" {
		if pt, err := parseFlexibleTime(doc.Time["modified"]); err == nil {
			latestPub = pt
		}
	}
	if !latestPub.IsZero() {
		out.LastPublished = latestPub.UTC().Format(time.RFC3339)
	}
	return out, nil
}

func (c *Checker) doGET(ctx context.Context, endpoint string) ([]byte, int, error) {
	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("User-Agent", "github.com/mpsoares/vigil/2.0")

	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	var r io.Reader = resp.Body
	if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		gz, gErr := gzip.NewReader(resp.Body)
		if gErr != nil {
			return nil, resp.StatusCode, gErr
		}
		defer gz.Close()
		r = gz
	}
	body, err := io.ReadAll(io.LimitReader(r, 16*1024*1024))
	return body, resp.StatusCode, err
}

func normalizeTypoToken(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range strings.ToLower(s) {
		switch r {
		case '-', '_', '.':
			continue
		case '0':
			b.WriteByte('o')
		case '1':
			b.WriteByte('l')
		case '3':
			b.WriteByte('e')
		case '5':
			b.WriteByte('s')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// damerauLevenshtein computes optimal string alignment edit distance (insertions, deletions,
// substitutions, and adjacent transpositions).
func damerauLevenshtein(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	la, lb := len(ra), len(rb)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}
	d := make([][]int, la+1)
	for i := range d {
		d[i] = make([]int, lb+1)
		d[i][0] = i
	}
	for j := 0; j <= lb; j++ {
		d[0][j] = j
	}
	for i := 1; i <= la; i++ {
		for j := 1; j <= lb; j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			del := d[i-1][j] + 1
			ins := d[i][j-1] + 1
			sub := d[i-1][j-1] + cost
			best := del
			if ins < best {
				best = ins
			}
			if sub < best {
				best = sub
			}
			if i > 1 && j > 1 && ra[i-1] == rb[j-2] && ra[i-2] == rb[j-1] {
				trans := d[i-2][j-2] + 1
				if trans < best {
					best = trans
				}
			}
			d[i][j] = best
		}
	}
	return d[la][lb]
}

func parseFlexibleTime(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("unparseable timestamp %q", raw)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortSignals(signals []model.SupplyChainSignal) {
	sort.Slice(signals, func(i, j int) bool {
		a, b := signals[i], signals[j]
		ra, rb := model.SeverityRank(a.Severity), model.SeverityRank(b.Severity)
		if ra != rb {
			return ra > rb
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Package != b.Package {
			return a.Package < b.Package
		}
		return a.ResolvedVersion < b.ResolvedVersion
	})
}

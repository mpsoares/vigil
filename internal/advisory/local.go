package advisory

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mpsoares/vigil/internal/model"
	"github.com/mpsoares/vigil/internal/semver"
)

// LocalOSVProvider loads OSV-formatted JSON advisories from a local file or directory,
// enabling offline scans, air-gapped CI, and custom internal package advisories.
type LocalOSVProvider struct {
	Path       string
	Clock      func() time.Time
	VerboseLog func(format string, args ...any)
}

// NewLocalOSVProvider creates a local file/directory advisory provider.
func NewLocalOSVProvider(path string, verboseLog func(format string, args ...any)) *LocalOSVProvider {
	return &LocalOSVProvider{
		Path:       path,
		Clock:      time.Now,
		VerboseLog: verboseLog,
	}
}

func (p *LocalOSVProvider) Name() string {
	return fmt.Sprintf("Local (%s)", filepath.ToSlash(p.Path))
}

func (p *LocalOSVProvider) nowUTC() string {
	if p.Clock != nil {
		return model.NewUTCString(p.Clock())
	}
	return model.NewUTCString(time.Now())
}

type localOSVAffected struct {
	Package           osvPackage     `json:"package"`
	Versions          []string       `json:"versions"`
	Ranges            []RawRange     `json:"ranges"`
	Severity          []osvSeverity  `json:"severity"`
	DatabaseSpecific  map[string]any `json:"database_specific"`
	EcosystemSpecific map[string]any `json:"ecosystem_specific"`
}

type localOSVRecord struct {
	ID               string             `json:"id"`
	Aliases          []string           `json:"aliases"`
	Summary          string             `json:"summary"`
	Details          string             `json:"details"`
	Published        string             `json:"published"`
	Modified         string             `json:"modified"`
	Withdrawn        *string            `json:"withdrawn"`
	References       []osvReference     `json:"references"`
	Severity         []osvSeverity      `json:"severity"`
	DatabaseSpecific map[string]any     `json:"database_specific"`
	Affected         []localOSVAffected `json:"affected"`
}

func (p *LocalOSVProvider) QueryAdvisories(_ context.Context, coords []model.PackageCoordinate) (QueryResult, error) {
	res := QueryResult{
		Matches:           make(map[model.PackageCoordinate][]string),
		Advisories:        make(map[string]Record),
		OperationalErrors: []model.OperationalError{},
	}

	unique := deduplicateCoordinates(coords)
	if len(unique) == 0 {
		return res, nil
	}

	files, err := collectLocalJSONFiles(p.Path)
	if err != nil {
		res.Failed = true
		res.OperationalErrors = append(res.OperationalErrors, model.OperationalError{
			Code:    "LOCAL_ADVISORY_READ_ERROR",
			Scope:   p.Path,
			Message: err.Error(),
		})
		return res, nil
	}

	var parsedRecords []localOSVRecord
	hadParseErrors := false
	loadedFiles := 0

	for _, f := range files {
		raw, rErr := os.ReadFile(f)
		if rErr != nil {
			hadParseErrors = true
			res.OperationalErrors = append(res.OperationalErrors, model.OperationalError{
				Code:    "LOCAL_ADVISORY_READ_ERROR",
				Scope:   f,
				Message: rErr.Error(),
			})
			continue
		}
		recs, pErr := parseLocalOSVPayload(raw)
		if pErr != nil {
			hadParseErrors = true
			res.OperationalErrors = append(res.OperationalErrors, model.OperationalError{
				Code:    "LOCAL_ADVISORY_PARSE_ERROR",
				Scope:   f,
				Message: pErr.Error(),
			})
			continue
		}
		loadedFiles++
		parsedRecords = append(parsedRecords, recs...)
	}

	if loadedFiles == 0 && len(files) > 0 {
		res.Failed = true
		return res, nil
	}
	if hadParseErrors {
		res.Partial = true
	}

	nowStr := p.nowUTC()
	sourceLabel := "local:" + filepath.ToSlash(p.Path)

	for _, lr := range parsedRecords {
		id := strings.TrimSpace(lr.ID)
		if id == "" {
			continue
		}
		if lr.Withdrawn != nil && strings.TrimSpace(*lr.Withdrawn) != "" {
			res.WithdrawnFiltered++
			continue
		}

		matchedAny := false
		for _, coord := range unique {
			if localRecordAffects(lr, coord) {
				matchedAny = true
				res.Matches[coord] = appendUniqueString(res.Matches[coord], id)
			}
		}
		if !matchedAny {
			continue
		}

		rec := Record{
			ID:               id,
			Aliases:          nonNilStrings(lr.Aliases),
			Summary:          strings.TrimSpace(lr.Summary),
			Details:          strings.TrimSpace(lr.Details),
			Published:        strings.TrimSpace(lr.Published),
			Modified:         strings.TrimSpace(lr.Modified),
			References:       make([]model.AdvisoryReference, 0, len(lr.References)),
			Severity:         make([]RawSeverity, 0, len(lr.Severity)),
			DatabaseSeverity: extractStringField(lr.DatabaseSpecific, "severity"),
			DatabaseSource:   firstNonEmptyStr(extractStringField(lr.DatabaseSpecific, "source"), sourceLabel),
			Affected:         make([]RawAffected, 0, len(lr.Affected)),
			RetrievedAt:      nowStr,
		}
		for _, r := range lr.References {
			if u := strings.TrimSpace(r.URL); u != "" {
				rec.References = append(rec.References, model.AdvisoryReference{Type: strings.TrimSpace(r.Type), URL: u})
			}
		}
		for _, s := range lr.Severity {
			rec.Severity = append(rec.Severity, RawSeverity{Type: strings.TrimSpace(s.Type), Score: strings.TrimSpace(s.Score), Source: id})
		}
		for _, af := range lr.Affected {
			rawAf := RawAffected{
				Ecosystem:         strings.TrimSpace(af.Package.Ecosystem),
				PackageName:       strings.TrimSpace(af.Package.Name),
				Ranges:            af.Ranges,
				DatabaseSeverity:  extractStringField(af.DatabaseSpecific, "severity"),
				EcosystemSeverity: extractStringField(af.EcosystemSpecific, "severity"),
				DatabaseSource:    firstNonEmptyStr(extractStringField(af.DatabaseSpecific, "source"), sourceLabel),
			}
			for _, s := range af.Severity {
				rawAf.Severity = append(rawAf.Severity, RawSeverity{Type: strings.TrimSpace(s.Type), Score: strings.TrimSpace(s.Score), Source: id})
			}
			rec.Affected = append(rec.Affected, rawAf)
		}
		res.Advisories[id] = rec
	}

	for coord := range res.Matches {
		sort.Strings(res.Matches[coord])
	}
	if p.VerboseLog != nil {
		p.VerboseLog("local source %q matched %d advisories across %d unique coordinates", p.Path, len(res.Advisories), len(unique))
	}
	return res, nil
}

func collectLocalJSONFiles(path string) ([]string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("local advisory source %q not accessible: %w", path, err)
	}
	if !st.IsDir() {
		return []string{path}, nil
	}
	var files []string
	err = filepath.WalkDir(path, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !d.IsDir() && strings.HasSuffix(strings.ToLower(d.Name()), ".json") {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	return files, nil
}

func parseLocalOSVPayload(raw []byte) ([]localOSVRecord, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, nil
	}
	// JSON array of OSV records
	if strings.HasPrefix(trimmed, "[") {
		var list []localOSVRecord
		if err := json.Unmarshal([]byte(trimmed), &list); err != nil {
			return nil, err
		}
		return list, nil
	}
	// Wrapper object {"advisories": [...]} or {"vulns": [...]}
	var wrapper struct {
		ID         string           `json:"id"`
		Advisories []localOSVRecord `json:"advisories"`
		Vulns      []localOSVRecord `json:"vulns"`
	}
	if err := json.Unmarshal([]byte(trimmed), &wrapper); err != nil {
		return nil, err
	}
	if len(wrapper.Advisories) > 0 {
		return wrapper.Advisories, nil
	}
	if len(wrapper.Vulns) > 0 {
		return wrapper.Vulns, nil
	}
	// Single OSV record
	var single localOSVRecord
	if err := json.Unmarshal([]byte(trimmed), &single); err != nil {
		return nil, err
	}
	if strings.TrimSpace(single.ID) == "" {
		return nil, fmt.Errorf("JSON file does not contain a valid OSV record or array")
	}
	return []localOSVRecord{single}, nil
}

func localRecordAffects(rec localOSVRecord, coord model.PackageCoordinate) bool {
	for _, af := range rec.Affected {
		if !strings.EqualFold(strings.TrimSpace(af.Package.Ecosystem), string(coord.Ecosystem)) {
			continue
		}
		if coord.Ecosystem == model.EcosystemNuGet {
			if !strings.EqualFold(strings.TrimSpace(af.Package.Name), coord.Name) {
				continue
			}
		} else if strings.TrimSpace(af.Package.Name) != coord.Name {
			continue
		}

		// Exact versions list
		for _, v := range af.Versions {
			if strings.TrimSpace(v) == coord.ResolvedVersion {
				return true
			}
		}
		// OSV ranges (SEMVER / ECOSYSTEM)
		for _, rng := range af.Ranges {
			if osvRangeContains(rng, coord.ResolvedVersion) {
				return true
			}
		}
	}
	return false
}

// osvRangeContains evaluates OSV range events sequentially per the OSV specification:
// introduced starts an affected span ("0" = from beginning), fixed ends it exclusively, last_affected ends it inclusively.
func osvRangeContains(rng RawRange, version string) bool {
	pv := semver.Parse(version)
	if !pv.Valid {
		return false
	}
	inRange := false
	for _, ev := range rng.Events {
		if intro := strings.TrimSpace(ev.Introduced); intro != "" {
			if intro == "0" {
				inRange = true
			} else if pi := semver.Parse(intro); pi.Valid && semver.CompareParsed(pv, pi) >= 0 {
				inRange = true
			}
		}
		if fixed := strings.TrimSpace(ev.Fixed); fixed != "" {
			if pf := semver.Parse(fixed); pf.Valid && semver.CompareParsed(pv, pf) >= 0 {
				inRange = false
			}
		}
		if last := strings.TrimSpace(ev.LastAffected); last != "" {
			if pl := semver.Parse(last); pl.Valid && semver.CompareParsed(pv, pl) > 0 {
				inRange = false
			}
		}
	}
	return inRange
}

func appendUniqueString(slice []string, val string) []string {
	for _, s := range slice {
		if s == val {
			return slice
		}
	}
	return append(slice, val)
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

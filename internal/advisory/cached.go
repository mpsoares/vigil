package advisory

import (
	"context"
	"fmt"
	"strings"

	"github.com/mpsoares/vigil/internal/cache"
	"github.com/mpsoares/vigil/internal/model"
)

// CachedProvider wraps an AdvisoryProvider with a local disk cache keyed by
// (providerName, ecosystem, packageName, resolvedVersion) and hydrated advisory ID.
type CachedProvider struct {
	Inner      AdvisoryProvider
	Store      *cache.Store
	VerboseLog func(format string, args ...any)
}

// coordNamespace is versioned so that match lists written by a release with a
// query bug are not reused. v2: earlier GHSA batches cached "no advisories" for
// every package but the last.
const coordNamespace = "advisory-coord-v2"

type cachedCoordEntry struct {
	AdvisoryIDs []string `json:"advisoryIds"`
}

// NewCachedProvider returns a cached wrapper around inner. If store is nil or has an empty dir,
// inner is returned directly.
func NewCachedProvider(inner AdvisoryProvider, store *cache.Store, verboseLog func(format string, args ...any)) AdvisoryProvider {
	if inner == nil || store == nil || store.Dir == "" {
		return inner
	}
	return &CachedProvider{
		Inner:      inner,
		Store:      store,
		VerboseLog: verboseLog,
	}
}

func (p *CachedProvider) Name() string {
	return p.Inner.Name()
}

func (p *CachedProvider) QueryAdvisories(ctx context.Context, coords []model.PackageCoordinate) (QueryResult, error) {
	result := QueryResult{
		Matches:    make(map[model.PackageCoordinate][]string),
		Advisories: make(map[string]Record),
	}
	if len(coords) == 0 {
		return result, nil
	}

	providerKey := strings.ToLower(strings.TrimSpace(p.Inner.Name()))
	uniqueCoords := deduplicateCoordinates(coords)

	var misses []model.PackageCoordinate
	hitCount := 0

	for _, c := range uniqueCoords {
		ck := coordCacheKey(providerKey, c)
		var entry cachedCoordEntry
		if !p.Store.Get(coordNamespace, ck, &entry) {
			misses = append(misses, c)
			continue
		}
		allHydrated := true
		records := make(map[string]Record, len(entry.AdvisoryIDs))
		for _, id := range entry.AdvisoryIDs {
			var rec Record
			if !p.Store.Get("advisory-record", providerKey+":"+id, &rec) {
				allHydrated = false
				break
			}
			records[id] = rec
		}
		if !allHydrated {
			misses = append(misses, c)
			continue
		}
		hitCount++
		if len(entry.AdvisoryIDs) > 0 {
			result.Matches[c] = append([]string(nil), entry.AdvisoryIDs...)
			for id, rec := range records {
				result.Advisories[id] = rec
			}
		}
	}

	if p.VerboseLog != nil {
		p.VerboseLog("advisory cache (%s): %d hits, %d misses", p.Inner.Name(), hitCount, len(misses))
	}

	if len(misses) == 0 {
		return result, nil
	}

	upstream, err := p.Inner.QueryAdvisories(ctx, misses)
	if err != nil {
		return upstream, err
	}

	for id, rec := range upstream.Advisories {
		result.Advisories[id] = rec
		if rec.Withdrawn == "" {
			if setErr := p.Store.Set("advisory-record", providerKey+":"+id, rec); setErr != nil && p.VerboseLog != nil {
				p.VerboseLog("advisory cache write skipped for %s: %v", id, setErr)
			}
		}
	}
	for c, ids := range upstream.Matches {
		result.Matches[c] = append([]string(nil), ids...)
	}
	result.WithdrawnFiltered += upstream.WithdrawnFiltered
	result.OperationalErrors = append(result.OperationalErrors, upstream.OperationalErrors...)

	// Only cache coordinate match lists when upstream completed cleanly (never cache partial/failed responses).
	if !upstream.Failed && !upstream.Partial {
		for _, c := range misses {
			ck := coordCacheKey(providerKey, c)
			ids := upstream.Matches[c]
			if ids == nil {
				ids = []string{}
			}
			if setErr := p.Store.Set(coordNamespace, ck, cachedCoordEntry{AdvisoryIDs: ids}); setErr != nil && p.VerboseLog != nil {
				p.VerboseLog("advisory cache write skipped for %s@%s: %v", c.Name, c.ResolvedVersion, setErr)
			}
		}
	} else {
		if upstream.Failed && hitCount == 0 {
			result.Failed = true
		} else {
			result.Partial = true
		}
	}

	return result, nil
}

func coordCacheKey(providerKey string, c model.PackageCoordinate) string {
	return fmt.Sprintf("%s|%s|%s|%s", providerKey, c.Ecosystem, c.Name, c.ResolvedVersion)
}

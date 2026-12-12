package enrich

import (
	"context"
	"strings"

	"github.com/mpsoares/vigil/internal/cache"
	"github.com/mpsoares/vigil/internal/model"
)

// CachedEnricher wraps an Enricher with a local disk cache keyed by enricher name and finding CVE set.
type CachedEnricher struct {
	Inner      Enricher
	Store      *cache.Store
	VerboseLog func(format string, args ...any)
}

type cachedThreatDelta struct {
	HasKEV         bool     `json:"hasKev,omitempty"`
	KnownExploited bool     `json:"knownExploited,omitempty"`
	KEVDateAdded   string   `json:"kevDateAdded,omitempty"`
	KEVDueDate     string   `json:"kevDueDate,omitempty"`
	KEVRansomware  string   `json:"kevRansomware,omitempty"`
	HasEPSS        bool     `json:"hasEpss,omitempty"`
	EPSSScore      *float64 `json:"epssScore,omitempty"`
	EPSSPercentile *float64 `json:"epssPercentile,omitempty"`
	EPSSDate       string   `json:"epssDate,omitempty"`
}

// NewCachedEnricher wraps inner with a local disk cache if store is active.
func NewCachedEnricher(inner Enricher, store *cache.Store, verboseLog func(format string, args ...any)) Enricher {
	if inner == nil || store == nil || store.Dir == "" {
		return inner
	}
	return &CachedEnricher{
		Inner:      inner,
		Store:      store,
		VerboseLog: verboseLog,
	}
}

func (e *CachedEnricher) Name() string {
	return e.Inner.Name()
}

func (e *CachedEnricher) Enrich(ctx context.Context, findings []model.Finding) ([]model.Finding, []model.OperationalError) {
	if len(findings) == 0 {
		return findings, nil
	}

	out := make([]model.Finding, len(findings))
	copy(out, findings)

	ns := "enrich:" + strings.ToLower(strings.TrimSpace(e.Inner.Name()))
	var missIdx []int
	var missFindings []model.Finding
	hitCount := 0

	for i := range out {
		cves := extractFindingCVEs(out[i])
		if len(cves) == 0 {
			continue
		}
		key := strings.Join(cves, ",")
		var delta cachedThreatDelta
		if e.Store.Get(ns, key, &delta) {
			applyThreatDelta(&out[i], delta)
			hitCount++
			continue
		}
		missIdx = append(missIdx, i)
		// Pass a clean copy with nil ThreatIntel so we capture only this enricher's delta.
		clean := out[i]
		clean.ThreatIntel = nil
		missFindings = append(missFindings, clean)
	}

	if e.VerboseLog != nil {
		e.VerboseLog("enrichment cache (%s): %d hits, %d misses", e.Inner.Name(), hitCount, len(missFindings))
	}

	if len(missFindings) == 0 {
		return out, nil
	}

	enrichedMisses, errs := e.Inner.Enrich(ctx, missFindings)
	for j, idx := range missIdx {
		if j >= len(enrichedMisses) {
			break
		}
		delta := extractThreatDelta(enrichedMisses[j].ThreatIntel)
		applyThreatDelta(&out[idx], delta)
		if len(errs) == 0 {
			cves := extractFindingCVEs(out[idx])
			if len(cves) > 0 {
				if setErr := e.Store.Set(ns, strings.Join(cves, ","), delta); setErr != nil && e.VerboseLog != nil {
					e.VerboseLog("enrichment cache write skipped (%s): %v", e.Inner.Name(), setErr)
				}
			}
		}
	}

	return out, errs
}

func extractThreatDelta(ti *model.ThreatIntel) cachedThreatDelta {
	if ti == nil {
		return cachedThreatDelta{}
	}
	d := cachedThreatDelta{
		HasKEV:         ti.KnownExploited,
		KnownExploited: ti.KnownExploited,
		KEVDateAdded:   ti.KEVDateAdded,
		KEVDueDate:     ti.KEVDueDate,
		KEVRansomware:  ti.KEVRansomware,
		HasEPSS:        ti.EPSSScore != nil,
		EPSSDate:       ti.EPSSDate,
	}
	if ti.EPSSScore != nil {
		v := *ti.EPSSScore
		d.EPSSScore = &v
	}
	if ti.EPSSPercentile != nil {
		v := *ti.EPSSPercentile
		d.EPSSPercentile = &v
	}
	return d
}

func applyThreatDelta(f *model.Finding, d cachedThreatDelta) {
	if !d.HasKEV && !d.HasEPSS {
		return
	}
	if f.ThreatIntel == nil {
		f.ThreatIntel = &model.ThreatIntel{}
	} else {
		cp := *f.ThreatIntel
		f.ThreatIntel = &cp
	}
	if d.HasKEV {
		f.ThreatIntel.KnownExploited = d.KnownExploited
		f.ThreatIntel.KEVDateAdded = d.KEVDateAdded
		f.ThreatIntel.KEVDueDate = d.KEVDueDate
		f.ThreatIntel.KEVRansomware = d.KEVRansomware
	}
	if d.HasEPSS && d.EPSSScore != nil {
		sc := *d.EPSSScore
		f.ThreatIntel.EPSSScore = &sc
		if d.EPSSPercentile != nil {
			pc := *d.EPSSPercentile
			f.ThreatIntel.EPSSPercentile = &pc
		}
		f.ThreatIntel.EPSSDate = d.EPSSDate
	}
}

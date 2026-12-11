package advisory

import (
	"context"
	"sort"
	"strings"
	"sync"

	"github.com/mpsoares/vigil/internal/model"
)

// CompositeProvider fans out advisory queries across multiple AdvisoryProvider backends,
// merges overlapping records deterministically, and preserves operational error semantics.
type CompositeProvider struct {
	Providers []AdvisoryProvider
}

// NewCompositeProvider returns a provider combining multiple sources.
// If only one provider is given, it is returned directly.
func NewCompositeProvider(providers ...AdvisoryProvider) AdvisoryProvider {
	clean := make([]AdvisoryProvider, 0, len(providers))
	for _, p := range providers {
		if p != nil {
			clean = append(clean, p)
		}
	}
	if len(clean) == 1 {
		return clean[0]
	}
	return &CompositeProvider{Providers: clean}
}

func (c *CompositeProvider) Name() string {
	names := make([]string, 0, len(c.Providers))
	for _, p := range c.Providers {
		names = append(names, p.Name())
	}
	return strings.Join(names, " + ")
}

func (c *CompositeProvider) QueryAdvisories(ctx context.Context, coords []model.PackageCoordinate) (QueryResult, error) {
	out := QueryResult{
		Matches:           make(map[model.PackageCoordinate][]string),
		Advisories:        make(map[string]Record),
		OperationalErrors: []model.OperationalError{},
	}
	if len(c.Providers) == 0 {
		out.Failed = true
		return out, nil
	}

	type providerResult struct {
		idx int
		res QueryResult
		err error
	}

	results := make([]providerResult, len(c.Providers))
	var wg sync.WaitGroup
	for i, p := range c.Providers {
		i, p := i, p
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := p.QueryAdvisories(ctx, coords)
			results[i] = providerResult{idx: i, res: r, err: err}
		}()
	}
	wg.Wait()

	succeededProviders := 0
	anyPartial := false

	for _, pr := range results {
		if pr.err != nil {
			anyPartial = true
			out.OperationalErrors = append(out.OperationalErrors, model.OperationalError{
				Code:    "PROVIDER_ERROR",
				Scope:   c.Providers[pr.idx].Name(),
				Message: sanitizeErrorText(pr.err.Error()),
			})
			continue
		}
		out.WithdrawnFiltered += pr.res.WithdrawnFiltered
		out.OperationalErrors = append(out.OperationalErrors, pr.res.OperationalErrors...)

		if pr.res.Failed {
			anyPartial = true
			continue
		}
		succeededProviders++
		if pr.res.Partial {
			anyPartial = true
		}

		for coord, ids := range pr.res.Matches {
			for _, id := range ids {
				out.Matches[coord] = appendUniqueString(out.Matches[coord], id)
			}
		}
		for id, rec := range pr.res.Advisories {
			if existing, exists := out.Advisories[id]; exists {
				out.Advisories[id] = mergeAdvisoryRecords(existing, rec)
			} else {
				out.Advisories[id] = rec
			}
		}
	}

	for coord := range out.Matches {
		sort.Strings(out.Matches[coord])
	}
	sort.Slice(out.OperationalErrors, func(i, j int) bool {
		if out.OperationalErrors[i].Code != out.OperationalErrors[j].Code {
			return out.OperationalErrors[i].Code < out.OperationalErrors[j].Code
		}
		if out.OperationalErrors[i].Scope != out.OperationalErrors[j].Scope {
			return out.OperationalErrors[i].Scope < out.OperationalErrors[j].Scope
		}
		return out.OperationalErrors[i].Message < out.OperationalErrors[j].Message
	})

	if succeededProviders == 0 {
		out.Failed = true
	} else if anyPartial || len(out.OperationalErrors) > 0 {
		out.Partial = true
	}
	return out, nil
}

// mergeAdvisoryRecords combines provenance, aliases, severity, references, and affected ranges
// when multiple providers return the same advisory ID.
func mergeAdvisoryRecords(a, b Record) Record {
	for _, al := range b.Aliases {
		a.Aliases = appendUniqueString(a.Aliases, al)
	}
	sort.Strings(a.Aliases)
	if a.Summary == "" {
		a.Summary = b.Summary
	}
	if a.Details == "" {
		a.Details = b.Details
	}
	if b.Published != "" && (a.Published == "" || b.Published < a.Published) {
		a.Published = b.Published
	}
	if b.Modified != "" && (a.Modified == "" || b.Modified > a.Modified) {
		a.Modified = b.Modified
	}
	if b.RetrievedAt != "" && (a.RetrievedAt == "" || b.RetrievedAt > a.RetrievedAt) {
		a.RetrievedAt = b.RetrievedAt
	}
	if a.DatabaseSeverity == "" {
		a.DatabaseSeverity = b.DatabaseSeverity
	}
	if b.DatabaseSource != "" && !strings.Contains(a.DatabaseSource, b.DatabaseSource) {
		if a.DatabaseSource == "" {
			a.DatabaseSource = b.DatabaseSource
		} else {
			a.DatabaseSource = a.DatabaseSource + ", " + b.DatabaseSource
		}
	}
	a.Severity = append(a.Severity, b.Severity...)
	a.Affected = append(a.Affected, b.Affected...)
	refSet := make(map[model.AdvisoryReference]bool, len(a.References)+len(b.References))
	for _, r := range a.References {
		refSet[r] = true
	}
	for _, r := range b.References {
		if !refSet[r] {
			a.References = append(a.References, r)
			refSet[r] = true
		}
	}
	return a
}

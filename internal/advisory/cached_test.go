package advisory

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mpsoares/vigil/internal/cache"
	"github.com/mpsoares/vigil/internal/model"
)

type countingProvider struct {
	calls int
	res   QueryResult
}

func (c *countingProvider) Name() string { return "MockOSV" }
func (c *countingProvider) QueryAdvisories(ctx context.Context, coords []model.PackageCoordinate) (QueryResult, error) {
	c.calls++
	return c.res, nil
}

func TestCachedProvider_HitExpiryCorrupt(t *testing.T) {
	cacheDir := t.TempDir()
	now := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	st := cache.New(cacheDir, 1*time.Hour)
	st.Clock = func() time.Time { return now }

	coord := model.PackageCoordinate{Ecosystem: model.EcosystemNPM, Name: "lodash", ResolvedVersion: "4.17.20"}
	inner := &countingProvider{
		res: QueryResult{
			Matches: map[model.PackageCoordinate][]string{
				coord: {"GHSA-test-cache"},
			},
			Advisories: map[string]Record{
				"GHSA-test-cache": {ID: "GHSA-test-cache", Summary: "cached advisory"},
			},
		},
	}

	cp := NewCachedProvider(inner, st, nil)

	// 1st call -> cache miss, hits upstream once
	res1, err := cp.QueryAdvisories(context.Background(), []model.PackageCoordinate{coord})
	if err != nil {
		t.Fatalf("first query failed: %v", err)
	}
	if inner.calls != 1 || len(res1.Advisories) != 1 {
		t.Fatalf("expected 1 upstream call and 1 advisory, got calls=%d advs=%d", inner.calls, len(res1.Advisories))
	}

	// 2nd call within TTL -> cache hit, 0 additional upstream calls
	res2, err := cp.QueryAdvisories(context.Background(), []model.PackageCoordinate{coord})
	if err != nil {
		t.Fatalf("second query failed: %v", err)
	}
	if inner.calls != 1 || len(res2.Advisories) != 1 || res2.Advisories["GHSA-test-cache"].Summary != "cached advisory" {
		t.Fatalf("expected cache hit with 0 new upstream calls, got calls=%d res=%+v", inner.calls, res2)
	}

	// Advance past TTL -> refetches upstream
	now = now.Add(2 * time.Hour)
	_, err = cp.QueryAdvisories(context.Background(), []model.PackageCoordinate{coord})
	if err != nil {
		t.Fatalf("post-expiry query failed: %v", err)
	}
	if inner.calls != 2 {
		t.Fatalf("expected 2 upstream calls after expiry, got %d", inner.calls)
	}

	// Corrupt all sharded cache files -> falls back gracefully to upstream
	_ = filepath.WalkDir(cacheDir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			_ = os.WriteFile(p, []byte("corrupt{{{"), 0o600)
		}
		return nil
	})
	_, err = cp.QueryAdvisories(context.Background(), []model.PackageCoordinate{coord})
	if err != nil {
		t.Fatalf("corrupt cache fallback failed: %v", err)
	}
	if inner.calls != 3 {
		t.Fatalf("expected 3 upstream calls after corruption, got %d", inner.calls)
	}
}

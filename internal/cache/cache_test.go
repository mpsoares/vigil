package cache

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestStore_SetGet_Expiry_Corrupt_And_VersionMismatch(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	st := New(dir, 2*time.Hour)
	st.Clock = func() time.Time { return now }

	type sample struct {
		ID string `json:"id"`
	}

	var out sample
	if st.Get("osv", "pkg@1.0.0", &out) {
		t.Fatalf("expected initial miss")
	}

	if err := st.Set("osv", "pkg@1.0.0", sample{ID: "GHSA-1"}); err != nil {
		t.Fatalf("Set failed: %v", err)
	}
	if !st.Get("osv", "pkg@1.0.0", &out) || out.ID != "GHSA-1" {
		t.Fatalf("expected cache hit with GHSA-1, got %+v", out)
	}

	// Advance past TTL -> miss
	now = now.Add(3 * time.Hour)
	if st.Get("osv", "pkg@1.0.0", &out) {
		t.Fatalf("expected cache miss after TTL expiry")
	}

	// Corrupt cache file -> graceful miss
	entryFile := st.entryPath("osv", "pkg@1.0.0")
	if err := os.WriteFile(entryFile, []byte("{not valid json"), 0o600); err != nil {
		t.Fatal(err)
	}
	now = time.Date(2026, 6, 1, 12, 30, 0, 0, time.UTC)
	if st.Get("osv", "pkg@1.0.0", &out) {
		t.Fatalf("expected graceful cache miss on corrupt file")
	}

	// Schema version mismatch -> graceful miss
	if err := os.WriteFile(entryFile, []byte(`{"version":999,"expiresAt":"2099-01-01T00:00:00Z","payload":{"id":"GHSA-OLD"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if st.Get("osv", "pkg@1.0.0", &out) {
		t.Fatalf("expected cache miss on schema version mismatch")
	}
}

func TestStore_Stats_Clean_SafePattern_And_MaybeGC(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	st := New(dir, 1*time.Hour)
	st.Clock = func() time.Time { return now }

	// Place an unrelated user file in cache dir to verify Clean NEVER deletes non-vigil files.
	unrelated := filepath.Join(dir, "keep-me.txt")
	if err := os.WriteFile(unrelated, []byte("important"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Write entry 1 (will expire) and entry 2 (will stay valid)
	if err := st.Set("osv", "old@1.0.0", map[string]string{"id": "OLD"}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Hour)
	if err := st.Set("osv", "fresh@2.0.0", map[string]string{"id": "FRESH"}); err != nil {
		t.Fatal(err)
	}

	info, err := st.Stats()
	if err != nil {
		t.Fatalf("Stats failed: %v", err)
	}
	if info.TotalEntries != 2 || info.ValidEntries != 1 || info.ExpiredEntries != 1 {
		t.Fatalf("unexpected Stats: %+v", info)
	}

	// Clean expired-only -> removes only old@1.0.0, preserves fresh@2.0.0 and keep-me.txt
	res, err := st.Clean(true)
	if err != nil {
		t.Fatalf("Clean(expiredOnly) failed: %v", err)
	}
	if res.RemovedEntries != 1 {
		t.Fatalf("expected 1 expired entry removed, got %+v", res)
	}
	var val map[string]string
	if !st.Get("osv", "fresh@2.0.0", &val) || val["id"] != "FRESH" {
		t.Fatalf("fresh entry should remain after expired-only clean")
	}

	// Budget eviction via MaybeGC when MaxFiles exceeded
	st.MaxFiles = 2
	for i := 0; i < 4; i++ {
		_ = st.Set("osv", fmt.Sprintf("pkg-%d@1.0.0", i), map[string]int{"i": i})
	}
	gcRes := st.MaybeGC()
	if gcRes.RemovedEntries == 0 {
		t.Fatalf("expected MaybeGC to evict excess entries over MaxFiles=2")
	}

	// Full Clean removes all vigil cache files while preserving keep-me.txt
	_, err = st.Clean(false)
	if err != nil {
		t.Fatalf("Clean(all) failed: %v", err)
	}
	if _, err := os.Stat(unrelated); err != nil {
		t.Fatalf("Clean must never delete unrelated user files: %v", err)
	}
}

func TestStore_ConcurrentReadWriteStress(t *testing.T) {
	st := New(t.TempDir(), 1*time.Hour)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		g := g
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				key := fmt.Sprintf("shared-%d", i%4)
				_ = st.Set("stress", key, map[string]int{"g": g, "i": i})
				var out map[string]int
				if st.Get("stress", key, &out) {
					if _, ok := out["i"]; !ok {
						t.Errorf("corrupted payload read concurrently: %+v", out)
					}
				}
			}
		}()
	}
	wg.Wait()
}

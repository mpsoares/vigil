package cache

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStore_SetGet_Expiry_And_CorruptFallback(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	st := New(dir, 2*time.Hour)
	st.Clock = func() time.Time { return now }

	type sample struct {
		ID string `json:"id"`
	}

	// Miss initially
	var out sample
	if st.Get("osv", "pkg@1.0.0", &out) {
		t.Fatalf("expected initial miss")
	}

	// Write and hit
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
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) == 0 {
		t.Fatalf("expected cache file on disk, err=%v", err)
	}
	corruptPath := filepath.Join(dir, entries[0].Name())
	if err := os.WriteFile(corruptPath, []byte("{not valid json"), 0o600); err != nil {
		t.Fatal(err)
	}
	now = time.Date(2026, 6, 1, 12, 30, 0, 0, time.UTC)
	if st.Get("osv", "pkg@1.0.0", &out) {
		t.Fatalf("expected graceful cache miss on corrupt file")
	}
}

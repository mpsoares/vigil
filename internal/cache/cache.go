package cache

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	DefaultTTL      = 6 * time.Hour
	SchemaVersion   = 1
	DefaultMaxBytes = 100 * 1024 * 1024 // 100 MiB soft budget
	DefaultMaxFiles = 10000
	DefaultGCPeriod = 24 * time.Hour
	staleTmpAge     = 15 * time.Minute
	gcSentinelName  = ".vigil-gc-last"
)

// ErrCacheInsideTarget is returned when an auto-resolved cache directory would reside
// inside the scanned target repository (violating the zero-mutation guarantee).
var ErrCacheInsideTarget = errors.New("auto-resolved cache directory resides inside scanned target")

// Store is a lightweight, sharded file-based local disk cache with TTL expiry,
// schema versioning, lock-free atomic writes, and bounded opportunistic garbage collection.
// It stores only non-sensitive advisory and threat-intelligence payloads; credentials and
// authentication headers must never be passed to Store.
type Store struct {
	Dir      string
	TTL      time.Duration
	MaxBytes int64
	MaxFiles int
	GCPeriod time.Duration
	Clock    func() time.Time
}

type entryEnvelope struct {
	Version   int             `json:"version"`
	ExpiresAt time.Time       `json:"expiresAt"`
	Payload   json.RawMessage `json:"payload"`
}

// Info summarizes on-disk cache contents for `vigil cache info`.
type Info struct {
	Dir            string    `json:"dir"`
	Exists         bool      `json:"exists"`
	TotalEntries   int       `json:"totalEntries"`
	ValidEntries   int       `json:"validEntries"`
	ExpiredEntries int       `json:"expiredEntries"`
	CorruptEntries int       `json:"corruptEntries"`
	TempFiles      int       `json:"tempFiles"`
	TotalBytes     int64     `json:"totalBytes"`
	OldestEntry    time.Time `json:"oldestEntry,omitempty"`
	NewestEntry    time.Time `json:"newestEntry,omitempty"`
}

// CleanResult reports what was removed by Clean or MaybeGC.
type CleanResult struct {
	RemovedEntries int   `json:"removedEntries"`
	RemovedTemp    int   `json:"removedTemp"`
	FreedBytes     int64 `json:"freedBytes"`
}

// New constructs a Store rooted at dir with the given TTL (defaulting to 6h if <= 0).
func New(dir string, ttl time.Duration) *Store {
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	return &Store{
		Dir:      strings.TrimSpace(dir),
		TTL:      ttl,
		MaxBytes: DefaultMaxBytes,
		MaxFiles: DefaultMaxFiles,
		GCPeriod: DefaultGCPeriod,
		Clock:    time.Now,
	}
}

// DefaultUserDir returns the OS-standard per-user vigil cache directory via os.UserCacheDir().
func DefaultUserDir() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil || strings.TrimSpace(base) == "" {
		return "", fmt.Errorf("resolve user cache directory: %w", err)
	}
	return filepath.Join(base, "vigil", "cache"), nil
}

// ResolveDefaultDir resolves DefaultUserDir and verifies it does not reside inside targetPath.
func ResolveDefaultDir(targetPath string) (string, error) {
	dir, err := DefaultUserDir()
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(targetPath) != "" {
		absTarget, errT := filepath.Abs(targetPath)
		absCache, errC := filepath.Abs(dir)
		if errT == nil && errC == nil {
			if st, err := os.Stat(absTarget); err == nil && !st.IsDir() {
				absTarget = filepath.Dir(absTarget)
			}
			if isPathWithin(absCache, absTarget) {
				return "", ErrCacheInsideTarget
			}
		}
	}
	return dir, nil
}

func isPathWithin(child, parent string) bool {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func (s *Store) now() time.Time {
	if s != nil && s.Clock != nil {
		return s.Clock().UTC()
	}
	return time.Now().UTC()
}

func (s *Store) entryPath(namespace, key string) string {
	sum := sha256.Sum256([]byte(namespace + "\x00" + key))
	hexStr := hex.EncodeToString(sum[:])
	return filepath.Join(s.Dir, hexStr[:2], hexStr+".json")
}

// Get reads a non-expired, schema-matching entry into dst. Missing, expired, mismatched,
// or corrupt entries return false gracefully without returning an error.
func (s *Store) Get(namespace, key string, dst any) bool {
	if s == nil || s.Dir == "" {
		return false
	}
	raw, err := os.ReadFile(s.entryPath(namespace, key))
	if err != nil {
		return false
	}
	var env entryEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return false
	}
	if env.Version != SchemaVersion {
		return false
	}
	if env.ExpiresAt.IsZero() || s.now().After(env.ExpiresAt) {
		return false
	}
	if len(env.Payload) == 0 {
		return false
	}
	if err := json.Unmarshal(env.Payload, dst); err != nil {
		return false
	}
	return true
}

// Set writes val to disk atomically (temp file + rename) with the configured TTL.
// On transient contention (e.g., Windows concurrent reader holding dest), it retries rename
// with short backoff and never calls os.Remove(dest) to avoid creating a non-atomic window.
func (s *Store) Set(namespace, key string, val any) error {
	if s == nil || s.Dir == "" {
		return nil
	}
	dest := s.entryPath(namespace, key)
	shardDir := filepath.Dir(dest)
	if err := os.MkdirAll(shardDir, 0o755); err != nil {
		return err
	}
	payload, err := json.Marshal(val)
	if err != nil {
		return err
	}
	env := entryEnvelope{
		Version:   SchemaVersion,
		ExpiresAt: s.now().Add(s.TTL),
		Payload:   payload,
	}
	data, err := json.Marshal(env)
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp(shardDir, ".vigil-cache-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	var renameErr error
	backoffs := []time.Duration{0, 5 * time.Millisecond, 15 * time.Millisecond, 30 * time.Millisecond}
	for _, wait := range backoffs {
		if wait > 0 {
			time.Sleep(wait)
		}
		renameErr = os.Rename(tmpName, dest)
		if renameErr == nil {
			cleanup = false
			return nil
		}
	}
	return renameErr
}

// MaybeGC runs bounded opportunistic garbage collection at most once per GCPeriod (default 24h),
// removing expired/corrupt entries, stale temp files, and enforcing MaxBytes/MaxFiles budgets.
func (s *Store) MaybeGC() CleanResult {
	if s == nil || s.Dir == "" {
		return CleanResult{}
	}
	period := s.GCPeriod
	if period <= 0 {
		period = DefaultGCPeriod
	}
	sentinel := filepath.Join(s.Dir, gcSentinelName)
	now := s.now()
	if st, err := os.Stat(sentinel); err == nil {
		if now.Sub(st.ModTime().UTC()) < period {
			return CleanResult{}
		}
	}
	if err := os.MkdirAll(s.Dir, 0o755); err != nil {
		return CleanResult{}
	}
	_ = os.WriteFile(sentinel, []byte(now.Format(time.RFC3339)+"\n"), 0o600)

	res, _ := s.Clean(true)

	// Enforce soft size & file count budget with 80% hysteresis target.
	maxBytes := s.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	maxFiles := s.MaxFiles
	if maxFiles <= 0 {
		maxFiles = DefaultMaxFiles
	}

	type liveFile struct {
		path    string
		size    int64
		modTime time.Time
	}
	var live []liveFile
	var totalBytes int64
	_ = filepath.WalkDir(s.Dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if !isVigilCacheJSON(d.Name()) {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		live = append(live, liveFile{path: p, size: info.Size(), modTime: info.ModTime()})
		totalBytes += info.Size()
		return nil
	})

	if totalBytes <= maxBytes && len(live) <= maxFiles {
		return res
	}

	targetBytes := (maxBytes * 8) / 10
	targetFiles := (maxFiles * 8) / 10
	sort.Slice(live, func(i, j int) bool {
		return live[i].modTime.Before(live[j].modTime)
	})
	remainingFiles := len(live)
	for _, f := range live {
		if totalBytes <= targetBytes && remainingFiles <= targetFiles {
			break
		}
		if os.Remove(f.path) == nil {
			totalBytes -= f.size
			remainingFiles--
			res.RemovedEntries++
			res.FreedBytes += f.size
		}
	}
	return res
}

// Stats inspects vigil-owned cache entries inside s.Dir without modifying files.
func (s *Store) Stats() (Info, error) {
	info := Info{Dir: ""}
	if s == nil || s.Dir == "" {
		return info, nil
	}
	info.Dir = s.Dir
	st, err := os.Stat(s.Dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return info, nil
		}
		return info, err
	}
	if !st.IsDir() {
		return info, fmt.Errorf("cache path %q is not a directory", s.Dir)
	}
	info.Exists = true
	now := s.now()

	err = filepath.WalkDir(s.Dir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return nil
		}
		name := d.Name()
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		if isVigilTempFile(name) {
			info.TempFiles++
			info.TotalBytes += fi.Size()
			return nil
		}
		if !isVigilCacheJSON(name) {
			return nil
		}
		info.TotalEntries++
		info.TotalBytes += fi.Size()
		mt := fi.ModTime().UTC()
		if info.OldestEntry.IsZero() || mt.Before(info.OldestEntry) {
			info.OldestEntry = mt
		}
		if info.NewestEntry.IsZero() || mt.After(info.NewestEntry) {
			info.NewestEntry = mt
		}

		raw, rErr := os.ReadFile(p)
		if rErr != nil {
			info.CorruptEntries++
			return nil
		}
		var env entryEnvelope
		if err := json.Unmarshal(raw, &env); err != nil || env.Version != SchemaVersion || env.ExpiresAt.IsZero() {
			info.CorruptEntries++
			return nil
		}
		if now.After(env.ExpiresAt) {
			info.ExpiredEntries++
		} else {
			info.ValidEntries++
		}
		return nil
	})
	return info, err
}

// Clean safely removes only vigil-owned cache files (64-hex .json, .vigil-cache-*.tmp, and GC sentinel).
// It never calls os.RemoveAll on s.Dir so unrelated files in user-specified directories are never touched.
func (s *Store) Clean(expiredOnly bool) (CleanResult, error) {
	var res CleanResult
	if s == nil || s.Dir == "" {
		return res, nil
	}
	st, err := os.Stat(s.Dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return res, nil
		}
		return res, err
	}
	if !st.IsDir() {
		return res, fmt.Errorf("cache path %q is not a directory", s.Dir)
	}

	now := s.now()
	var shardDirs []string

	err = filepath.WalkDir(s.Dir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			if p != s.Dir && isHexShardDir(d.Name()) {
				shardDirs = append(shardDirs, p)
			}
			return nil
		}
		name := d.Name()
		fi, err := d.Info()
		if err != nil {
			return nil
		}

		if isVigilTempFile(name) {
			if !expiredOnly || now.Sub(fi.ModTime().UTC()) >= staleTmpAge {
				if os.Remove(p) == nil {
					res.RemovedTemp++
					res.FreedBytes += fi.Size()
				}
			}
			return nil
		}
		if name == gcSentinelName && !expiredOnly {
			_ = os.Remove(p)
			return nil
		}
		if !isVigilCacheJSON(name) {
			return nil
		}

		shouldDelete := !expiredOnly
		if expiredOnly {
			raw, rErr := os.ReadFile(p)
			if rErr != nil {
				shouldDelete = true
			} else {
				var env entryEnvelope
				if err := json.Unmarshal(raw, &env); err != nil || env.Version != SchemaVersion || env.ExpiresAt.IsZero() || now.After(env.ExpiresAt) {
					shouldDelete = true
				}
			}
		}
		if shouldDelete {
			if os.Remove(p) == nil {
				res.RemovedEntries++
				res.FreedBytes += fi.Size()
			}
		}
		return nil
	})

	// Best-effort remove now-empty 2-hex shard subdirectories (os.Remove only deletes empty dirs).
	for _, sd := range shardDirs {
		_ = os.Remove(sd)
	}
	return res, err
}

func isVigilCacheJSON(name string) bool {
	if !strings.HasSuffix(name, ".json") || len(name) != 69 {
		return false
	}
	hexPart := name[:64]
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isVigilTempFile(name string) bool {
	return strings.HasPrefix(name, ".vigil-cache-") && strings.HasSuffix(name, ".tmp")
}

func isHexShardDir(name string) bool {
	if len(name) != 2 {
		return false
	}
	for i := 0; i < 2; i++ {
		c := name[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

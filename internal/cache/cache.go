package cache

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const DefaultTTL = 6 * time.Hour

// Store is a lightweight file-based local disk cache with TTL expiry and atomic writes.
// It stores only non-sensitive advisory and threat-intelligence payloads; credentials and
// authentication headers must never be passed to Store.
type Store struct {
	Dir   string
	TTL   time.Duration
	Clock func() time.Time
}

type entryEnvelope struct {
	ExpiresAt time.Time       `json:"expiresAt"`
	Payload   json.RawMessage `json:"payload"`
}

// New constructs a Store rooted at dir with the given TTL (defaulting to 6h if <= 0).
func New(dir string, ttl time.Duration) *Store {
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	return &Store{
		Dir:   strings.TrimSpace(dir),
		TTL:   ttl,
		Clock: time.Now,
	}
}

func (s *Store) now() time.Time {
	if s != nil && s.Clock != nil {
		return s.Clock().UTC()
	}
	return time.Now().UTC()
}

func (s *Store) entryPath(namespace, key string) string {
	sum := sha256.Sum256([]byte(namespace + "\x00" + key))
	return filepath.Join(s.Dir, hex.EncodeToString(sum[:])+".json")
}

// Get reads a non-expired entry into dst. Missing, expired, or corrupt entries
// return false gracefully without returning an error.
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
func (s *Store) Set(namespace, key string, val any) error {
	if s == nil || s.Dir == "" {
		return nil
	}
	if err := os.MkdirAll(s.Dir, 0o755); err != nil {
		return err
	}
	payload, err := json.Marshal(val)
	if err != nil {
		return err
	}
	env := entryEnvelope{
		ExpiresAt: s.now().Add(s.TTL),
		Payload:   payload,
	}
	data, err := json.Marshal(env)
	if err != nil {
		return err
	}

	dest := s.entryPath(namespace, key)
	tmp, err := os.CreateTemp(s.Dir, ".vigil-cache-*.tmp")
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
	if err := os.Rename(tmpName, dest); err != nil {
		_ = os.Remove(dest)
		if err2 := os.Rename(tmpName, dest); err2 != nil {
			return err2
		}
	}
	cleanup = false
	return nil
}

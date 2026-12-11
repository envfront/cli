// Package keystore stores the PAT and the time-boxed unlocked user key.
//
// Backend: OS keychain via go-keyring when available, otherwise a 0600 JSON
// file under $ENVFRONT_HOME (default ~/.envfront). ENVFRONT_KEYSTORE=file forces the
// file backend (CI, tests).
package keystore

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/zalando/go-keyring"
)

const service = "envfront"

var ErrNotFound = errors.New("keystore: not found")

// Store is a tiny secret map.
type Store interface {
	Set(key string, value []byte) error
	Get(key string) ([]byte, error)
	Delete(key string) error
}

// Home returns $ENVFRONT_HOME or ~/.envfront.
func Home(getenv func(string) string) (string, error) {
	if h := getenv("ENVFRONT_HOME"); h != "" {
		return h, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".envfront"), nil
}

// Open picks a backend. warn receives one-line notices (may be nil).
func Open(getenv func(string) string, warn io.Writer) (Store, error) {
	home, err := Home(getenv)
	if err != nil {
		return nil, err
	}
	fs := &fileStore{path: filepath.Join(home, "credentials.json")}
	if getenv("ENVFRONT_KEYSTORE") == "file" {
		return fs, nil
	}
	return &keyringStore{fallback: fs, warn: warn}, nil
}

// ---- keyring with fallback ----

type keyringStore struct {
	fallback *fileStore
	warn     io.Writer
	once     sync.Once
	broken   bool
}

func (k *keyringStore) note() {
	k.once.Do(func() {
		k.broken = true
		if k.warn != nil {
			fmt.Fprintf(k.warn, "warning: OS keychain unavailable, using %s (0600)\n", k.fallback.path)
		}
	})
}

func (k *keyringStore) Set(key string, value []byte) error {
	if !k.broken {
		if err := keyring.Set(service, key, string(value)); err == nil {
			_ = k.fallback.Delete(key)
			return nil
		}
		k.note()
	}
	return k.fallback.Set(key, value)
}

func (k *keyringStore) Get(key string) ([]byte, error) {
	if !k.broken {
		v, err := keyring.Get(service, key)
		if err == nil {
			return []byte(v), nil
		}
		if !errors.Is(err, keyring.ErrNotFound) {
			k.note()
		}
	}
	return k.fallback.Get(key)
}

func (k *keyringStore) Delete(key string) error {
	var kerr error
	if !k.broken {
		kerr = keyring.Delete(service, key)
		if kerr != nil && !errors.Is(kerr, keyring.ErrNotFound) {
			k.note()
		}
	}
	ferr := k.fallback.Delete(key)
	if ferr == nil || kerr == nil {
		return nil
	}
	return ErrNotFound
}

// ---- file ----

type fileStore struct {
	path string
	mu   sync.Mutex
}

func (f *fileStore) load() (map[string]string, error) {
	m := map[string]string{}
	b, err := os.ReadFile(f.path)
	if err != nil {
		if os.IsNotExist(err) {
			return m, nil
		}
		return nil, err
	}
	if len(b) == 0 {
		return m, nil
	}
	return m, json.Unmarshal(b, &m)
}

func (f *fileStore) save(m map[string]string) error {
	if err := os.MkdirAll(filepath.Dir(f.path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmp := f.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, f.path)
}

func (f *fileStore) Set(key string, value []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, err := f.load()
	if err != nil {
		return err
	}
	m[key] = string(value)
	return f.save(m)
}

func (f *fileStore) Get(key string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, err := f.load()
	if err != nil {
		return nil, err
	}
	v, ok := m[key]
	if !ok {
		return nil, ErrNotFound
	}
	return []byte(v), nil
}

func (f *fileStore) Delete(key string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, err := f.load()
	if err != nil {
		return err
	}
	if _, ok := m[key]; !ok {
		return ErrNotFound
	}
	delete(m, key)
	return f.save(m)
}

// ---- typed helpers ----

func host(apiURL string) string {
	u, err := url.Parse(apiURL)
	if err != nil || u.Host == "" {
		return apiURL
	}
	return u.Host
}

func TokenKey(apiURL string) string   { return "token:" + host(apiURL) }
func UserKeyKey(apiURL string) string { return "userkey:" + host(apiURL) }

// UnlockedUserKey is the decrypted X25519 private key with an expiry.
type UnlockedUserKey struct {
	Priv      []byte    `json:"priv"`
	ExpiresAt time.Time `json:"expires_at"`
}

func SaveToken(s Store, apiURL, token string) error {
	return s.Set(TokenKey(apiURL), []byte(token))
}

func LoadToken(s Store, apiURL string) (string, error) {
	b, err := s.Get(TokenKey(apiURL))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func SaveUnlocked(s Store, apiURL string, priv []byte, ttl time.Duration) error {
	b, err := json.Marshal(UnlockedUserKey{Priv: priv, ExpiresAt: time.Now().Add(ttl)})
	if err != nil {
		return err
	}
	return s.Set(UserKeyKey(apiURL), b)
}

// LoadUnlocked returns ErrNotFound when absent or expired (and clears it).
func LoadUnlocked(s Store, apiURL string) ([]byte, error) {
	b, err := s.Get(UserKeyKey(apiURL))
	if err != nil {
		return nil, err
	}
	var u UnlockedUserKey
	if err := json.Unmarshal(b, &u); err != nil {
		_ = s.Delete(UserKeyKey(apiURL))
		return nil, ErrNotFound
	}
	if time.Now().After(u.ExpiresAt) {
		_ = s.Delete(UserKeyKey(apiURL))
		return nil, ErrNotFound
	}
	return u.Priv, nil
}

func ClearUnlocked(s Store, apiURL string) error {
	err := s.Delete(UserKeyKey(apiURL))
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

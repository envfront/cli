// Package config loads and saves envfront.json.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/envfront/bundle"
)

const (
	FileName      = "envfront.json"
	DefaultAPIURL = "https://api.envfront.app"
	DefaultCDNURL = "https://cdn.envfront.app"
)

var ErrNotFound = errors.New("envfront.json not found (run `envfront init`)")

// Config is the committed project config. publicKeys is the SDK trust anchor.
type Config struct {
	ProjectID    string            `json:"projectId"`
	Environments map[string]string `json:"environments"`
	PublicKeys   []string          `json:"publicKeys"`
	// RetiredPublicKeys are former signing keys kept only so `envfront audit`
	// can verify historical releases offline. The SDK never trusts them.
	RetiredPublicKeys []string `json:"retiredPublicKeys,omitempty"`
	BaseURL           string   `json:"baseUrl,omitempty"`
	CDNURL            string   `json:"cdnUrl,omitempty"`
	// PublishVia records the project's publish mode at init time ("cli" or
	// "dashboard"). Commands warn when the server disagrees: a flip from
	// "cli" to "dashboard" would let browser code handle the signing key.
	PublishVia string `json:"publishVia,omitempty"`

	Path string `json:"-"`
}

// Find searches start and its parents for envfront.json.
func Find(start string) (*Config, error) {
	dir, err := filepath.Abs(start)
	if err != nil {
		return nil, err
	}
	for {
		p := filepath.Join(dir, FileName)
		if _, err := os.Stat(p); err == nil {
			return Load(p)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil, ErrNotFound
		}
		dir = parent
	}
}

// Load reads a specific file.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.Path = path
	if c.Environments == nil {
		c.Environments = map[string]string{}
	}
	return &c, nil
}

// Save writes the config to c.Path.
func (c *Config) Save() error {
	if c.Path == "" {
		return errors.New("config path not set")
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(c.Path, append(b, '\n'), 0o644)
}

// DefaultEnv returns environments.default or "production".
func (c *Config) DefaultEnv() string {
	if e := c.Environments["default"]; e != "" {
		return e
	}
	return "production"
}

// KeySet parses publicKeys.
func (c *Config) KeySet() (bundle.KeySet, error) {
	if len(c.PublicKeys) == 0 {
		return nil, errors.New("envfront.json has no publicKeys; run `envfront init` or add the project's public key")
	}
	return bundle.NewKeySet(c.PublicKeys...)
}

// AuditKeySet parses publicKeys plus retiredPublicKeys (history only).
func (c *Config) AuditKeySet() (bundle.KeySet, error) {
	if len(c.PublicKeys) == 0 {
		return nil, errors.New("envfront.json has no publicKeys; run `envfront init` or add the project's public key")
	}
	all := append(append([]string{}, c.PublicKeys...), c.RetiredPublicKeys...)
	return bundle.NewKeySet(all...)
}

// RetirePublicKey moves pub from publicKeys to retiredPublicKeys. Returns true when changed.
func (c *Config) RetirePublicKey(pub string) bool {
	changed := c.RemovePublicKey(pub)
	for _, k := range c.RetiredPublicKeys {
		if k == pub {
			return changed
		}
	}
	c.RetiredPublicKeys = append(c.RetiredPublicKeys, pub)
	return true
}

// AddPublicKey appends if missing. Returns true when changed.
func (c *Config) AddPublicKey(pub string) bool {
	for _, k := range c.PublicKeys {
		if k == pub {
			return false
		}
	}
	c.PublicKeys = append(c.PublicKeys, pub)
	return true
}

// RemovePublicKey drops pub if present. Returns true when changed.
func (c *Config) RemovePublicKey(pub string) bool {
	out := c.PublicKeys[:0]
	changed := false
	for _, k := range c.PublicKeys {
		if k == pub {
			changed = true
			continue
		}
		out = append(out, k)
	}
	c.PublicKeys = out
	return changed
}

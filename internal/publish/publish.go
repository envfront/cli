// Package publish builds, signs and posts releases.
package publish

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/feenv/frontend-env-cli/internal/api"
	"github.com/feenv/frontend-env/backend/pkg/bundle"
)

// ParseSigningKey accepts a raw 32-byte Ed25519 seed (or 64-byte seed||pub)
// encoded as base64url, standard base64 (with or without padding) or hex.
func ParseSigningKey(s string) (ed25519.PrivateKey, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty signing key")
	}
	var raw []byte
	var err error
	candidates := []func(string) ([]byte, error){
		hex.DecodeString,
		base64.RawURLEncoding.DecodeString,
		base64.URLEncoding.DecodeString,
		base64.RawStdEncoding.DecodeString,
		base64.StdEncoding.DecodeString,
	}
	for _, dec := range candidates {
		raw, err = dec(s)
		if err == nil && (len(raw) == ed25519.SeedSize || len(raw) == ed25519.PrivateKeySize) {
			break
		}
		raw = nil
	}
	if raw == nil {
		return nil, errors.New("signing key must be a 32-byte seed in base64url, base64 or hex")
	}
	if len(raw) == ed25519.PrivateKeySize {
		raw = raw[:ed25519.SeedSize]
	}
	return ed25519.NewKeyFromSeed(raw), nil
}

// EncodeSeed renders the seed as base64url (the export format).
func EncodeSeed(priv ed25519.PrivateKey) string {
	return base64.RawURLEncoding.EncodeToString(priv.Seed())
}

// BuildPayload assembles the next release payload for an environment.
func BuildPayload(pid, env string, latestVersion int64, latestHash, kid string, values map[string]string, now time.Time, expiresDays int) *bundle.Payload {
	p := &bundle.Payload{
		V:        bundle.FormatVersion,
		Project:  pid,
		Env:      env,
		Version:  latestVersion + 1,
		IssuedAt: now.Unix(),
		Kid:      kid,
		Values:   values,
	}
	if latestVersion > 0 {
		h := latestHash
		p.Prev = &h
	}
	if expiresDays > 0 {
		e := now.Add(time.Duration(expiresDays) * 24 * time.Hour).Unix()
		p.ExpiresAt = &e
	}
	if p.Values == nil {
		p.Values = map[string]string{}
	}
	return p
}

// Result describes a published release.
type Result struct {
	Release  *api.Release
	Envelope bundle.Envelope
	Payload  *bundle.Payload
	Hash     string
}

// Sign marshals and signs the payload.
func Sign(priv ed25519.PrivateKey, p *bundle.Payload) (bundle.Envelope, []byte, error) {
	if err := bundle.ValidateValues(p.Values); err != nil {
		return bundle.Envelope{}, nil, err
	}
	raw, err := bundle.Marshal(p)
	if err != nil {
		return bundle.Envelope{}, nil, err
	}
	env := bundle.Sign(priv, raw)
	if env.Kid != p.Kid {
		return bundle.Envelope{}, nil, fmt.Errorf("signing key kid %s does not match payload kid %s", env.Kid, p.Kid)
	}
	return env, raw, nil
}

// Publish signs and posts.
func Publish(ctx context.Context, c *api.Client, pid, env string, priv ed25519.PrivateKey, p *bundle.Payload) (*Result, error) {
	envlp, raw, err := Sign(priv, p)
	if err != nil {
		return nil, err
	}
	rel, err := c.PostRelease(ctx, pid, env, envlp)
	if err != nil {
		return nil, err
	}
	return &Result{Release: rel, Envelope: envlp, Payload: p, Hash: bundle.Hash(raw)}, nil
}

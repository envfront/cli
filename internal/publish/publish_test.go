package publish

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/feenv/frontend-env/backend/pkg/bundle"
)

func TestParseSigningKeyFormats(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i * 7)
	}
	want := ed25519.NewKeyFromSeed(seed)
	full := []byte(want) // 64 bytes seed||pub
	cases := map[string]string{
		"hex":        hex.EncodeToString(seed),
		"b64url":     base64.RawURLEncoding.EncodeToString(seed),
		"b64url_pad": base64.URLEncoding.EncodeToString(seed),
		"b64std":     base64.StdEncoding.EncodeToString(seed),
		"b64std_raw": base64.RawStdEncoding.EncodeToString(seed),
		"full64":     base64.RawURLEncoding.EncodeToString(full),
		"spaces":     "  " + hex.EncodeToString(seed) + "\n",
	}
	for name, in := range cases {
		got, err := ParseSigningKey(in)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !got.Equal(want) {
			t.Fatalf("%s: key mismatch", name)
		}
	}
	for _, bad := range []string{"", "abc", hex.EncodeToString(seed[:16])} {
		if _, err := ParseSigningKey(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
	if EncodeSeed(want) != cases["b64url"] {
		t.Fatal("EncodeSeed")
	}
}

func TestBuildPayloadAndSign(t *testing.T) {
	seed := make([]byte, 32)
	priv := ed25519.NewKeyFromSeed(seed)
	kid := bundle.KID(priv.Public().(ed25519.PublicKey))
	now := time.Unix(1_730_700_000, 0)
	p := BuildPayload("prj_x", "production", 0, "", kid, map[string]string{"A": "1"}, now, 0)
	if p.Version != 1 || p.Prev != nil || p.ExpiresAt != nil || p.IssuedAt != now.Unix() {
		t.Fatalf("genesis payload wrong: %+v", p)
	}
	prevOK := "sha256:" + strings.Repeat("ab", 32) // prev must be sha256:<64 hex> (hardening #30)
	p2 := BuildPayload("prj_x", "production", 4, prevOK, kid, nil, now, 7)
	if p2.Version != 5 || p2.Prev == nil || *p2.Prev != prevOK || p2.ExpiresAt == nil || *p2.ExpiresAt != now.Unix()+7*86400 || p2.Values == nil {
		t.Fatalf("next payload wrong: %+v", p2)
	}
	env, raw, err := Sign(priv, p2)
	if err != nil {
		t.Fatal(err)
	}
	ks, _ := bundle.NewKeySet(bundle.EncodePublicKey(priv.Public().(ed25519.PublicKey)))
	got, pp, err := bundle.Verify(env, ks)
	if err != nil || string(got) != string(raw) || pp.Version != 5 {
		t.Fatal("verify", err)
	}
	if _, _, err := Sign(priv, BuildPayload("p", "e", 0, "", kid, map[string]string{"bad key": "x"}, now, 0)); err == nil {
		t.Fatal("expected invalid key error")
	}
	if _, _, err := Sign(priv, BuildPayload("p", "e", 0, "", "k_other", nil, now, 0)); err == nil {
		t.Fatal("expected kid mismatch error")
	}
}

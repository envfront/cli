package cli

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/envfront/bundle"
	"github.com/envfront/bundle/keys"
	"github.com/envfront/cli/internal/audit"
	"github.com/envfront/cli/internal/publish"
)

type harness struct {
	t    *testing.T
	f    *fakeServer
	cwd  string
	home string
	env  map[string]string
	in   *bytes.Buffer
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	f := newFake(t)
	cwd := t.TempDir()
	home := t.TempDir()
	h := &harness{t: t, f: f, cwd: cwd, home: home, in: &bytes.Buffer{}, env: map[string]string{
		"ENVFRONT_HOME": home, "ENVFRONT_KEYSTORE": "file", "ENVFRONT_TOKEN": "envfront_pat_test", "NO_COLOR": "1",
	}}
	h.writeConfig()
	return h
}

func (h *harness) writeConfig() {
	cfg := map[string]any{
		"projectId": h.f.project.ID, "environments": map[string]string{"default": "production"},
		"publicKeys": []string{h.f.pubKey()}, "baseUrl": h.f.srv.URL, "cdnUrl": h.f.srv.URL,
	}
	b, _ := json.Marshal(cfg)
	if err := os.WriteFile(filepath.Join(h.cwd, "envfront.json"), b, 0o644); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) run(args ...string) (code int, stdout, stderr string) {
	var out, errb bytes.Buffer
	app := &App{
		In: h.in, Out: &out, Err: &errb,
		Getenv: func(k string) string { return h.env[k] },
		Cwd:    h.cwd, Now: time.Now, Sleep: func(time.Duration) {},
	}
	code = Run(args, app)
	return code, out.String(), errb.String()
}

func (h *harness) mustRun(args ...string) (string, string) {
	h.t.Helper()
	code, out, errs := h.run(args...)
	if code != 0 {
		h.t.Fatalf("envfront %s: exit %d\nstdout: %s\nstderr: %s", strings.Join(args, " "), code, out, errs)
	}
	return out, errs
}

func TestPublishWithSigningKeyEnv(t *testing.T) {
	h := newHarness(t)
	h.env["ENVFRONT_SIGNING_KEY"] = publish.EncodeSeed(h.f.priv)
	h.f.draft.Values = map[string]string{"API_URL": "https://api.example.com", "FEATURE_X": "true"}

	out, _ := h.mustRun("publish", "--env", "production", "-y")
	if !strings.Contains(out, "published production v1") {
		t.Fatalf("unexpected output: %s", out)
	}
	if len(h.f.rels) != 1 {
		t.Fatalf("expected 1 release, got %d", len(h.f.rels))
	}
	ks, _ := bundle.NewKeySet(h.f.pubKey())
	raw, p, err := bundle.Verify(*h.f.rels[0].Envelope, ks)
	if err != nil {
		t.Fatal(err)
	}
	if p.Version != 1 || p.Prev != nil || p.Project != h.f.project.ID || p.Env != "production" || p.Values["API_URL"] != "https://api.example.com" {
		t.Fatalf("bad payload: %s", raw)
	}
	// second publish from a file: version 2, prev links, expires set
	envFile := filepath.Join(h.cwd, ".env.production")
	os.WriteFile(envFile, []byte("API_URL=https://api2.example.com\nNEW=1\n"), 0o644)
	out, _ = h.mustRun("publish", "--from", envFile, "-y", "--expires-days", "7", "--json")
	var res struct {
		Version int64 `json:"version"`
	}
	json.Unmarshal([]byte(out), &res)
	if res.Version != 2 {
		t.Fatalf("expected v2, got %s", out)
	}
	_, p2, _ := bundle.Verify(*h.f.rels[1].Envelope, ks)
	if p2.Prev == nil || *p2.Prev != h.f.rels[0].Hash || p2.ExpiresAt == nil || p2.Values["NEW"] != "1" || len(p2.Values) != 2 {
		t.Fatalf("bad v2: %+v", p2)
	}
	// heads recorded
	heads, _ := audit.LoadHeads(h.home)
	if heads[audit.Key(h.f.project.ID, "production")].Version != 2 {
		t.Fatalf("heads: %+v", heads)
	}
	// wrong key is rejected client-side before posting
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	h.env["ENVFRONT_SIGNING_KEY"] = publish.EncodeSeed(other)
	code, _, errs := h.run("publish", "-y")
	if code != 1 || !strings.Contains(errs, "ENVFRONT_SIGNING_KEY is k_") {
		t.Fatalf("expected kid mismatch, got %d %s", code, errs)
	}
}

func TestPublishViaGrantAndPassphrase(t *testing.T) {
	h := newHarness(t)
	h.f.setupUserKey("hunter2 hunter2")
	h.env["ENVFRONT_PASSPHRASE"] = "hunter2 hunter2"
	h.f.draft.Values = map[string]string{"A": "1"}
	h.mustRun("publish", "-y")
	if len(h.f.rels) != 1 || h.f.rels[0].Kid != h.f.kid() {
		t.Fatal("release not created via grant path")
	}
	// wrong passphrase
	h.env["ENVFRONT_PASSPHRASE"] = "nope nope nope"
	code, _, errs := h.run("publish", "-y")
	if code != 1 || !strings.Contains(errs, "wrong passphrase") {
		t.Fatalf("got %d %s", code, errs)
	}
	// unlock caches the key; then publish works without passphrase env
	h.env["ENVFRONT_PASSPHRASE"] = "hunter2 hunter2"
	h.mustRun("unlock", "--ttl", "1m")
	delete(h.env, "ENVFRONT_PASSPHRASE")
	h.f.draft.Values = map[string]string{"A": "2"}
	h.mustRun("publish", "-y")
	if len(h.f.rels) != 2 {
		t.Fatal("publish after unlock failed")
	}
	h.mustRun("lock")
	code, _, errs = h.run("publish", "-y")
	if code != 1 || !strings.Contains(errs, "no input") {
		t.Fatalf("expected passphrase prompt failure after lock, got %d %s", code, errs)
	}
}

func TestPullVerifiesAndRejectsTamper(t *testing.T) {
	h := newHarness(t)
	h.f.publishDirect(map[string]string{"API_URL": "https://a", "FLAG": "on"})
	out, errs := h.mustRun("pull", "--prefix", "VITE_")
	if out != "VITE_API_URL=https://a\nVITE_FLAG=on\n" || !strings.Contains(errs, "verified v1") {
		t.Fatalf("out=%q err=%q", out, errs)
	}
	out, _ = h.mustRun("pull", "--format", "json")
	if !strings.Contains(out, `"version": 1`) {
		t.Fatal(out)
	}
	outFile := filepath.Join(h.cwd, ".env.envfront")
	h.mustRun("pull", "-o", outFile)
	if b, _ := os.ReadFile(outFile); string(b) != "API_URL=https://a\nFLAG=on\n" {
		t.Fatal(string(b))
	}

	// tamper with payload bytes: signature breaks → exit 2
	h.f.tamper = func(e *bundle.Envelope) {
		raw, _ := decodeB64url(e.Payload)
		raw = bytes.Replace(raw, []byte("https://a"), []byte("https://evil"), 1)
		e.Payload = b64url(raw)
	}
	code, _, errs := h.run("pull")
	if code != ExitVerification || !strings.Contains(errs, "bad_sig") {
		t.Fatalf("expected exit 2 bad_sig, got %d %s", code, errs)
	}
	// unknown key
	h.f.tamper = func(e *bundle.Envelope) { e.Kid = "k_deadbeef" }
	code, _, errs = h.run("pull")
	if code != ExitVerification || !strings.Contains(errs, "unknown_key") {
		t.Fatalf("got %d %s", code, errs)
	}
	// rollback: serve v1 again after v2 was observed
	h.f.tamper = nil
	h.f.publishDirect(map[string]string{"API_URL": "https://b"})
	h.mustRun("pull")
	v1 := *h.f.rels[0].Envelope
	h.f.tamper = func(e *bundle.Envelope) { *e = v1 }
	code, _, errs = h.run("pull")
	if code != ExitVerification || !strings.Contains(errs, "rollback") {
		t.Fatalf("got %d %s", code, errs)
	}
}

func TestAuditDetectsRewrittenHistory(t *testing.T) {
	h := newHarness(t)
	for i := 0; i < 3; i++ {
		h.f.publishDirect(map[string]string{"N": string(rune('a' + i))})
	}
	out, _ := h.mustRun("audit")
	if !strings.Contains(out, "3 releases, 3 signatures verified") || !strings.Contains(out, "head v3") {
		t.Fatal(out)
	}
	// pruned payloads still pass (hash links only)
	h.f.chainHook = func(items []bundle.ChainItem) []bundle.ChainItem {
		items[0].Payload = ""
		return items
	}
	out, _ = h.mustRun("audit")
	if !strings.Contains(out, "1 pruned") {
		t.Fatal(out)
	}
	// server rewrites v2 (re-signs with different values) → chain link breaks
	h.f.chainHook = func(items []bundle.ChainItem) []bundle.ChainItem {
		p := &bundle.Payload{V: 1, Project: h.f.project.ID, Env: "production", Version: 2, IssuedAt: items[1].IssuedAt, Prev: items[0].Prev, Kid: h.f.kid(), Values: map[string]string{"N": "evil"}}
		raw, _ := bundle.Marshal(p)
		e := bundle.Sign(h.f.priv, raw)
		items[1] = bundle.ChainItem{Version: 2, Hash: bundle.Hash(raw), Prev: items[1].Prev, Kid: e.Kid, Sig: e.Sig, IssuedAt: p.IssuedAt, Payload: e.Payload}
		return items
	}
	code, _, errs := h.run("audit")
	if code != ExitVerification || !strings.Contains(errs, "bad_chain") {
		t.Fatalf("got %d %s", code, errs)
	}
	// server drops v3 entirely → stored head missing
	h.f.chainHook = func(items []bundle.ChainItem) []bundle.ChainItem { return items[:2] }
	code, _, errs = h.run("audit")
	if code != ExitVerification || !strings.Contains(errs, "no longer contains v3") {
		t.Fatalf("got %d %s", code, errs)
	}
	// a consistently rewritten chain (same head version, different hash) is caught too
	h.f.chainHook = func(items []bundle.ChainItem) []bundle.ChainItem {
		var out []bundle.ChainItem
		var prev *string
		for _, it := range items {
			p := &bundle.Payload{V: 1, Project: h.f.project.ID, Env: "production", Version: it.Version, IssuedAt: it.IssuedAt, Prev: prev, Kid: h.f.kid(), Values: map[string]string{"N": "rewritten"}}
			raw, _ := bundle.Marshal(p)
			e := bundle.Sign(h.f.priv, raw)
			hh := bundle.Hash(raw)
			out = append(out, bundle.ChainItem{Version: it.Version, Hash: hh, Prev: prev, Kid: e.Kid, Sig: e.Sig, IssuedAt: p.IssuedAt, Payload: e.Payload})
			prev = &hh
		}
		return out
	}
	code, _, errs = h.run("audit")
	if code != ExitVerification || !strings.Contains(errs, "history rewritten") {
		t.Fatalf("got %d %s", code, errs)
	}
}

func TestVerifyOffline(t *testing.T) {
	h := newHarness(t)
	rel := h.f.publishDirect(map[string]string{"A": "1"})
	path := filepath.Join(h.cwd, "env.json")
	b, _ := json.Marshal(rel.Envelope)
	os.WriteFile(path, b, 0o644)
	out, _ := h.mustRun("verify", path)
	if !strings.HasPrefix(out, "OK prj_01TEST/production v1") {
		t.Fatal(out)
	}
	code, _, errs := h.run("verify", path, "--env", "staging")
	if code != ExitVerification || !strings.Contains(errs, "mismatch") {
		t.Fatalf("got %d %s", code, errs)
	}
	h.mustRun("verify", path, "--env", "staging", "--no-check")
	code, _, errs = h.run("verify", path, "--public-key", bundle.EncodePublicKey(ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)))
	if code != ExitVerification || !strings.Contains(errs, "unknown_key") {
		t.Fatalf("got %d %s", code, errs)
	}
}

func TestPushDiffReleases(t *testing.T) {
	h := newHarness(t)
	h.f.publishDirect(map[string]string{"A": "1", "B": "old"})
	envFile := filepath.Join(h.cwd, ".env")
	os.WriteFile(envFile, []byte("A=1\nB=new\nC=\"x y\"\n"), 0o644)
	_, errs := h.mustRun("push", "--from", envFile)
	if !strings.Contains(errs, "draft updated: 3 values") || h.f.draft.Values["C"] != "x y" {
		t.Fatalf("%s %+v", errs, h.f.draft)
	}
	out, _ := h.mustRun("diff")
	if out != "~ B: old -> new\n+ C=\"x y\"\n" {
		t.Fatalf("diff out: %q", out)
	}
	out, _ = h.mustRun("diff", "--json")
	if !strings.Contains(out, `"kind": "changed"`) || !strings.Contains(out, `"old": "old"`) || !strings.Contains(out, `"new": "new"`) {
		t.Fatal(out)
	}
	out, _ = h.mustRun("releases")
	if !strings.Contains(out, "VERSION") || !strings.Contains(out, "\n1  ") {
		t.Fatal(out)
	}
	// invalid key name in file is rejected before upload
	os.WriteFile(envFile, []byte("lower=1\n"), 0o644)
	if code, _, errs := h.run("push", "--from", envFile); code != ExitVerification || !strings.Contains(errs, "invalid key") {
		t.Fatalf("got %d %s", code, errs)
	}
}

func TestLoginWhoamiInit(t *testing.T) {
	h := newHarness(t)
	delete(h.env, "ENVFRONT_TOKEN")
	code, _, errs := h.run("whoami")
	if code != 1 || !strings.Contains(errs, "not logged in") {
		t.Fatalf("got %d %s", code, errs)
	}
	_, errs = h.mustRun("login")
	if !strings.Contains(errs, "ABCD-EFGH") || !strings.Contains(errs, "Logged in as me@example.com") {
		t.Fatal(errs)
	}
	out, _ := h.mustRun("whoami")
	if !strings.Contains(out, "me@example.com") || !strings.Contains(out, "org acme") {
		t.Fatal(out)
	}
	// init into a fresh dir, non-interactive with flags
	h.cwd = t.TempDir()
	h.env["ENVFRONT_CDN_URL"] = h.f.srv.URL + "/cdn"
	h.mustRun("init", "--api", h.f.srv.URL, "--org", "acme", "--team", "default", "--project", "web", "--env", "staging")
	b, _ := os.ReadFile(filepath.Join(h.cwd, "envfront.json"))
	var cfg map[string]any
	json.Unmarshal(b, &cfg)
	if cfg["projectId"] != "prj_01TEST" || cfg["environments"].(map[string]any)["default"] != "staging" || cfg["cdnUrl"] != h.f.srv.URL+"/cdn" {
		t.Fatalf("envfront.json: %s", b)
	}
	if keys := cfg["publicKeys"].([]any); len(keys) != 1 || keys[0] != h.f.pubKey() {
		t.Fatalf("publicKeys: %v", keys)
	}
	if code, _, errs := h.run("init", "--project", "prj_01TEST"); code != 1 || !strings.Contains(errs, "already exists") {
		t.Fatalf("got %d %s", code, errs)
	}
	h.mustRun("init", "--project", "prj_01TEST", "--force")
}

func TestKeySetupGenGrantExport(t *testing.T) {
	h := newHarness(t)
	h.env["ENVFRONT_PASSPHRASE"] = "a long passphrase"
	out, _ := h.mustRun("key", "setup")
	if !strings.Contains(out, "RECOVERY KEY") || h.f.userKey == nil {
		t.Fatal(out)
	}
	// recovery key printed must decrypt the uploaded blob
	line := ""
	for _, l := range strings.Split(out, "\n") {
		if strings.Count(l, "-") == 7 && len(strings.TrimSpace(l)) == 39 {
			line = strings.TrimSpace(l)
		}
	}
	if line == "" {
		t.Fatal("recovery key not printed")
	}
	if _, err := keys.DecryptUserKeyRecovery(*h.f.userKey, line); err != nil {
		t.Fatal("recovery key does not decrypt blob:", err)
	}
	if code, _, errs := h.run("key", "setup"); code != 1 || !strings.Contains(errs, "already set up") {
		t.Fatalf("got %d %s", code, errs)
	}

	// gen: registers a new key, self-grant unwrappable by our user key, envfront.json updated
	out, _ = h.mustRun("key", "gen", "--activate", "--json")
	var gen struct {
		Kid       string `json:"kid"`
		PublicKey string `json:"public_key"`
		Active    bool   `json:"active"`
	}
	json.Unmarshal([]byte(out), &gen)
	if len(h.f.addedKeys) != 1 || h.f.project.ActiveKid != h.f.addedKeys[0].Kid || !gen.Active {
		t.Fatalf("gen: %s %+v", out, h.f.addedKeys)
	}
	userPriv, _ := keys.DecryptUserKey(*h.f.userKey, "a long passphrase")
	seed, err := keys.Unwrap(h.f.addedKeys[0].SelfGrant, userPriv)
	if err != nil || len(seed) != 32 {
		t.Fatal("self grant", err)
	}
	newKid := bundle.KID(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	if newKid != h.f.addedKeys[0].Kid {
		t.Fatal("self grant seed does not match registered kid")
	}
	b, _ := os.ReadFile(filepath.Join(h.cwd, "envfront.json"))
	if !strings.Contains(string(b), h.f.addedKeys[0].Pub) {
		t.Fatal("envfront.json not updated with new public key")
	}

	// publish with the new key through the grant path
	h.f.draft.Values = map[string]string{"A": "1"}
	h.mustRun("publish", "-y")
	if h.f.rels[0].Kid != newKid {
		t.Fatal("publish did not use new active key")
	}

	// grant to a teammate: wrapped blob must unwrap with their private key to the same seed
	bobID, bobPriv := h.f.addMember("bob@example.com")
	h.mustRun("key", "grant", "bob@example.com")
	if len(h.f.created) != 1 || h.f.created[0].UserID != bobID || h.f.created[0].Kid != newKid {
		t.Fatalf("grant: %+v", h.f.created)
	}
	got, err := keys.Unwrap(h.f.created[0].Wrapped, bobPriv)
	if err != nil || !bytes.Equal(got, seed) {
		t.Fatal("bob cannot unwrap", err)
	}
	h.mustRun("key", "revoke", "bob@example.com")
	if len(h.f.grants) != 0 {
		t.Fatal("revoke")
	}
	if code, _, errs := h.run("key", "grant", "nobody@example.com"); code != 1 || !strings.Contains(errs, "not a member") {
		t.Fatalf("got %d %s", code, errs)
	}

	// export prints the seed usable as ENVFRONT_SIGNING_KEY
	out, _ = h.mustRun("key", "export")
	priv, err := publish.ParseSigningKey(strings.TrimSpace(out))
	if err != nil || !bytes.Equal(priv.Seed(), seed) {
		t.Fatal("export", err)
	}
	exp := filepath.Join(h.cwd, "seed.txt")
	h.mustRun("key", "export", "-o", exp)
	if st, _ := os.Stat(exp); st.Mode().Perm() != 0o600 {
		t.Fatal("export file perms")
	}
}

func TestRunInjectsEnv(t *testing.T) {
	h := newHarness(t)
	h.f.publishDirect(map[string]string{"API_URL": "https://run.example"})
	out, _ := h.mustRun("run", "--prefix", "VITE_", "--", "sh", "-c", "echo $VITE_API_URL $ENVFRONT_VERSION")
	if strings.TrimSpace(out) != "https://run.example 1" {
		t.Fatalf("got %q", out)
	}
	code, _, _ := h.run("run", "--", "sh", "-c", "exit 7")
	if code != 7 {
		t.Fatalf("expected child exit code 7, got %d", code)
	}
}

func TestNoConfig(t *testing.T) {
	h := newHarness(t)
	os.Remove(filepath.Join(h.cwd, "envfront.json"))
	code, _, errs := h.run("pull")
	if code != 1 || !strings.Contains(errs, "envfront.json not found") {
		t.Fatalf("got %d %s", code, errs)
	}
}

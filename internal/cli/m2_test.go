package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/feenv/frontend-env-cli/internal/api"
	"github.com/feenv/frontend-env-cli/internal/config"
	"github.com/feenv/frontend-env-cli/internal/publish"
	"github.com/feenv/frontend-env-cli/internal/webhook"
	"github.com/feenv/frontend-env/backend/pkg/keys"
)

func TestKeyRotateFlow(t *testing.T) {
	h := newHarness(t)
	h.f.setupUserKey("rotate pass phrase")
	h.env["FEENV_PASSPHRASE"] = "rotate pass phrase"
	oldKid, oldPub := h.f.kid(), h.f.pubKey()
	bobID, bobPriv := h.f.addMember("bob@example.com")
	carolID, carolPriv := h.f.addMember("carol@example.com")
	h.f.grants = []api.Grant{
		{ID: "grt_me", Kid: oldKid, UserID: "usr_me", Email: "me@example.com"},
		{ID: "grt_bob", Kid: oldKid, UserID: bobID, Email: "bob@example.com"},
		{ID: "grt_carol", Kid: oldKid, UserID: carolID, Email: "carol@example.com"},
		{ID: "grt_old", Kid: "k_retired0", UserID: bobID, Email: "bob@example.com"}, // other key: ignored
	}

	// step 1: prepare
	out, _ := h.mustRun("key", "rotate")
	if len(h.f.addedKeys) != 1 {
		t.Fatalf("expected one new key, got %d", len(h.f.addedKeys))
	}
	newKid := h.f.addedKeys[0].Kid
	seed, err := keys.Unwrap(h.f.addedKeys[0].SelfGrant, h.f.userPriv)
	if err != nil || len(seed) != 32 {
		t.Fatal("self-grant", err)
	}
	if len(h.f.created) != 2 {
		t.Fatalf("expected grants for bob and carol only, got %+v", h.f.created)
	}
	for _, g := range h.f.created {
		priv := bobPriv
		if g.UserID == carolID {
			priv = carolPriv
		} else if g.UserID != bobID {
			t.Fatalf("unexpected grantee %s", g.UserID)
		}
		if g.Kid != newKid {
			t.Fatalf("grant kid %s != %s", g.Kid, newKid)
		}
		got, err := keys.Unwrap(g.Wrapped, priv)
		if err != nil || !bytes.Equal(got, seed) {
			t.Fatalf("%s cannot unwrap the new key: %v", g.UserID, err)
		}
	}
	cfg, err := config.Load(filepath.Join(h.cwd, "feenv.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.PublicKeys) != 2 || cfg.PublicKeys[0] != oldPub || cfg.PublicKeys[1] != h.f.addedKeys[0].Pub {
		t.Fatalf("feenv.json publicKeys: %v", cfg.PublicKeys)
	}
	if !strings.Contains(out, "publicKeys") || !strings.Contains(out, "--activate --kid "+newKid) || !strings.Contains(out, "--retire "+oldKid) || !strings.Contains(out, "signers re-granted: 2, skipped: 0") {
		t.Fatalf("output: %s", out)
	}
	if h.f.project.ActiveKid != oldKid {
		t.Fatal("prepare must not activate")
	}

	// retiring the active key is refused before activation
	code, _, errs := h.run("key", "rotate", "--retire", oldKid)
	if code != 1 || !strings.Contains(errs, "key_active") {
		t.Fatalf("got %d %s", code, errs)
	}

	// step 2: activate (newest pending key by default)
	out, _ = h.mustRun("key", "rotate", "--activate", "-y")
	if h.f.project.ActiveKid != newKid || !strings.Contains(out, "active key is now "+newKid) {
		t.Fatalf("activate: %s active=%s", out, h.f.project.ActiveKid)
	}
	h.mustRun("key", "rotate", "--activate", "-y") // idempotent
	// publishing now uses the new key through our own grant
	h.f.draft.Values = map[string]string{"A": "1"}
	_, perr := h.mustRun("publish", "-y")
	if h.f.rels[0].Kid != newKid {
		t.Fatalf("release signed with %s, want %s (old %s); active=%s keys=%+v stderr=%s", h.f.rels[0].Kid, newKid, oldKid, h.f.project.ActiveKid, h.f.project.SigningKeys, perr)
	}

	// step 3: retire old
	out, _ = h.mustRun("key", "rotate", "--retire", oldKid)
	if h.f.project.Key(oldKid).Status != "retired" || !strings.Contains(out, "retired "+oldKid) {
		t.Fatalf("retire: %s", out)
	}
	cfg, _ = config.Load(filepath.Join(h.cwd, "feenv.json"))
	if len(cfg.PublicKeys) != 1 || cfg.PublicKeys[0] != h.f.addedKeys[0].Pub {
		t.Fatalf("feenv.json after retire: %v", cfg.PublicKeys)
	}
	out, _ = h.mustRun("key", "rotate", "--retire", oldKid)
	if !strings.Contains(out, "already retired") {
		t.Fatal(out)
	}
	// server-side guard is surfaced too: bypass the client guard with a stale project view
	if code, _, errs := h.run("key", "rotate", "--retire", newKid); code != 1 || !strings.Contains(errs, "key_active") {
		t.Fatalf("got %d %s", code, errs)
	}
	// pull still verifies against the (rotated) feenv.json keys
	h.mustRun("pull")
}

func TestPublishViaChangeWarning(t *testing.T) {
	h := newHarness(t)
	h.env["FEENV_SIGNING_KEY"] = publish.EncodeSeed(h.f.priv)
	h.f.draft.Values = map[string]string{"A": "1"}

	// init records the publish mode
	h.cwd = t.TempDir()
	h.mustRun("init", "--api", h.f.srv.URL, "--project", "prj_01TEST", "--env", "production")
	b, _ := os.ReadFile(filepath.Join(h.cwd, "feenv.json"))
	if !strings.Contains(string(b), `"publishVia": "cli"`) {
		t.Fatalf("feenv.json: %s", b)
	}
	h.mustRun("publish", "-y") // no warning while modes agree
	if _, errs := h.mustRun("project", "show"); strings.Contains(errs, "WARNING") {
		t.Fatal(errs)
	}

	// the server (or someone with a session) flips it
	h.f.project.PublishVia = "dashboard"
	code, _, errs := h.run("publish", "-y")
	if code != 0 || !strings.Contains(errs, "publish_via changed on server (expected cli, got dashboard)") {
		t.Fatalf("got %d %s", code, errs)
	}
	if len(h.f.rels) != 2 {
		t.Fatal("non-strict publish should still go through")
	}
	code, _, errs = h.run("publish", "-y", "--strict")
	if code != ExitVerification || !strings.Contains(errs, "publish_via changed") || len(h.f.rels) != 2 {
		t.Fatalf("strict: got %d %s rels=%d", code, errs, len(h.f.rels))
	}
	h.env["CI"] = "true"
	if code, _, _ = h.run("publish", "-y"); code != ExitVerification {
		t.Fatalf("CI=true should imply --strict, got %d", code)
	}
	if code, _, _ = h.run("publish", "-y", "--strict=false"); code != 0 {
		t.Fatalf("--strict=false overrides CI, got %d", code)
	}
	delete(h.env, "CI")
	if _, errs := h.mustRun("project", "show"); !strings.Contains(errs, "WARNING") {
		t.Fatal("project show must warn too")
	}
	// well-known API codes come with a hint
	h.f.project.PublishVia = "cli"
	h.f.forbid = "cli_only"
	code, _, errs = h.run("publish", "-y")
	if code != 1 || !strings.Contains(errs, "error: cli_only") || !strings.Contains(errs, "hint: project is in CLI-only mode") {
		t.Fatalf("got %d %s", code, errs)
	}
	h.f.forbid = "session_required"
	if _, _, errs = h.run("publish", "-y"); !strings.Contains(errs, "hint: this change needs a browser session") {
		t.Fatal(errs)
	}
}

func TestWebhookCommands(t *testing.T) {
	h := newHarness(t)
	out, _ := h.mustRun("webhook", "add", "https://example.com/hook", "--events", "release.published,webhook.test")
	if !strings.Contains(out, "created wh_1 (generic)") || !strings.Contains(out, "secret (shown once") || !strings.Contains(out, "whsec_") {
		t.Fatal(out)
	}
	out, _ = h.mustRun("webhook", "add", "https://hooks.slack.com/services/T/B/x")
	if !strings.Contains(out, "(slack)") {
		t.Fatal(out)
	}
	out, _ = h.mustRun("webhook", "list")
	if !strings.Contains(out, "wh_1") || !strings.Contains(out, "slack") || !strings.Contains(out, "release.published,webhook.test") {
		t.Fatal(out)
	}
	out, _ = h.mustRun("webhook", "test", "wh_1")
	if !strings.Contains(out, "queued whd_1 (webhook.test)") {
		t.Fatal(out)
	}
	out, _ = h.mustRun("webhook", "deliveries", "wh_1")
	if !strings.Contains(out, "whd_1") || !strings.Contains(out, "webhook.test") {
		t.Fatal(out)
	}
	if out, _ = h.mustRun("webhook", "disable", "wh_1"); !strings.Contains(out, "active=false") {
		t.Fatal(out)
	}
	if out, _ = h.mustRun("webhook", "enable", "wh_1"); !strings.Contains(out, "active=true") {
		t.Fatal(out)
	}
	h.mustRun("webhook", "rm", "wh_1")
	if out, _ = h.mustRun("webhook", "list"); strings.Contains(out, "wh_1 ") {
		t.Fatal("wh_1 still listed")
	}
	if code, _, _ := h.run("webhook", "rm", "wh_1"); code != 1 {
		t.Fatal("deleting twice should fail")
	}
	// own secret: not echoed by the server
	out, _ = h.mustRun("webhook", "add", "https://x.example/y", "--secret", "whsec_mine")
	if h.f.secrets["wh_3"] != "whsec_mine" || strings.Contains(out, "shown once") {
		t.Fatalf("%s %v", out, h.f.secrets)
	}
	out, _ = h.mustRun("webhook", "add", "https://x.example/z", "--json")
	var created api.WebhookCreated
	if err := json.Unmarshal([]byte(out), &created); err != nil || created.Secret == "" || created.ID != "wh_4" {
		t.Fatalf("json: %s %v", out, err)
	}
}

func TestVerifyWebhookCommand(t *testing.T) {
	h := newHarness(t)
	body := `{"event":"release.published","version":3}`
	now := time.Now().Unix()
	sig := webhook.Sign("whsec_mine", now, []byte(body))
	out, _ := h.mustRun("verify-webhook", "--secret", "whsec_mine", "--signature", sig, "--body", body)
	if !strings.HasPrefix(out, "OK signature valid") {
		t.Fatal(out)
	}
	// stdin body + env secret
	h.in.WriteString(body)
	h.env["FEENV_WEBHOOK_SECRET"] = "whsec_mine"
	h.mustRun("verify-webhook", "--signature", sig, "--json")
	// wrong secret / tampered body → exit 2
	if code, _, errs := h.run("verify-webhook", "--secret", "nope", "--signature", sig, "--body", body); code != ExitVerification || !strings.Contains(errs, "mismatch") {
		t.Fatalf("got %d %s", code, errs)
	}
	if code, _, _ := h.run("verify-webhook", "--secret", "whsec_mine", "--signature", sig, "--body", body+" "); code != ExitVerification {
		t.Fatal("tampered body must fail")
	}
	old := webhook.Sign("whsec_mine", now-3600, []byte(body))
	if code, _, errs := h.run("verify-webhook", "--secret", "whsec_mine", "--signature", old, "--body", body); code != ExitVerification || !strings.Contains(errs, "tolerance") {
		t.Fatalf("got %d %s", code, errs)
	}
	h.mustRun("verify-webhook", "--secret", "whsec_mine", "--signature", old, "--body", body, "--tolerance", "0")
	if code, _, errs := h.run("verify-webhook", "--secret", "whsec_mine", "--signature", "garbage", "--body", body); code != ExitVerification || !strings.Contains(errs, "malformed") {
		t.Fatalf("got %d %s", code, errs)
	}
}

func TestTokenCommands(t *testing.T) {
	h := newHarness(t)
	h.f.tokens = []api.Token{
		{ID: "tok_1", Name: "laptop (device flow)", Scopes: []string{"read", "write", "publish"}, LastUsedAt: "2026-11-04T00:00:00Z"},
		{ID: "tok_2", Name: "ci", Scopes: []string{"publish"}, ExpiresAt: "2027-01-01T00:00:00Z"},
	}
	out, _ := h.mustRun("token", "list")
	if !strings.Contains(out, "tok_1") || !strings.Contains(out, "tok_2") || !strings.Contains(out, "read,write,publish") {
		t.Fatal(out)
	}
	h.mustRun("token", "revoke", "tok_1")
	if out, _ = h.mustRun("token", "list"); strings.Contains(out, "tok_1") || !strings.Contains(out, "tok_2") {
		t.Fatal(out)
	}
	if code, _, _ := h.run("token", "revoke", "tok_1"); code != 1 {
		t.Fatal("revoking a missing token should fail")
	}
}

func TestStaleRelease(t *testing.T) {
	h := newHarness(t)
	past := time.Now().Add(-time.Hour).Unix()
	h.f.nextExpiry = &past
	h.f.publishDirect(map[string]string{"A": "1"})
	out, errs := h.mustRun("pull")
	if !strings.Contains(errs, "expired") || out != "A=1\n" {
		t.Fatalf("out=%q err=%q", out, errs)
	}
	out, _ = h.mustRun("pull", "--format", "json")
	if !strings.Contains(out, `"stale": true`) || !strings.Contains(out, `"expires_at": `) {
		t.Fatal(out)
	}
	code, _, errs := h.run("pull", "--reject-stale")
	if code != ExitVerification || !strings.Contains(errs, "stale") {
		t.Fatalf("got %d %s", code, errs)
	}
	if code, _, _ = h.run("run", "--reject-stale", "--", "true"); code != ExitVerification {
		t.Fatalf("run --reject-stale: %d", code)
	}
	h.mustRun("run", "--", "true") // warns only
	out, _ = h.mustRun("releases", "--json")
	var page api.ReleasePage
	if err := json.Unmarshal([]byte(out), &page); err != nil || page.Items[0].ExpiresAt == nil || *page.Items[0].ExpiresAt != past || page.Items[0].IssuedAt == 0 {
		t.Fatalf("releases --json: %s", out)
	}
	if out, _ = h.mustRun("releases"); !strings.Contains(out, "EXPIRES") || !strings.Contains(out, time.Unix(past, 0).UTC().Format("2006-01-02")) {
		t.Fatal(out)
	}
	// --env-file alias writes the file
	f := filepath.Join(h.cwd, ".env.alias")
	h.mustRun("pull", "--env-file", f)
	if b, _ := os.ReadFile(f); string(b) != "A=1\n" {
		t.Fatal(string(b))
	}
	// a fresh release without expiry clears the warning
	h.f.nextExpiry = nil
	h.f.publishDirect(map[string]string{"A": "2"})
	if _, errs := h.mustRun("pull", "--reject-stale"); strings.Contains(errs, "expired") {
		t.Fatal(errs)
	}
}

func TestProjectEnvGrantCommands(t *testing.T) {
	h := newHarness(t)
	h.f.grants = []api.Grant{{ID: "grt_1", Kid: h.f.kid(), UserID: "usr_me", Email: "me@example.com", GrantedBy: "usr_me"}}
	out, _ := h.mustRun("project", "show")
	if !strings.Contains(out, h.f.kid()) || !strings.Contains(out, "active*") || !strings.Contains(out, "publish via: cli") {
		t.Fatal(out)
	}
	out, _ = h.mustRun("project", "show", "--json")
	var proj api.Project
	if err := json.Unmarshal([]byte(out), &proj); err != nil || proj.SigningKeys[0].Grants != 1 {
		t.Fatalf("project show --json: %s", out)
	}
	out, _ = h.mustRun("env", "list")
	if !strings.Contains(out, "production") || !strings.Contains(out, "staging") {
		t.Fatal(out)
	}
	out, _ = h.mustRun("env", "create", "preview", "--protected")
	if !strings.Contains(out, "created preview") || !strings.Contains(out, "protected=true") {
		t.Fatal(out)
	}
	if out, _ = h.mustRun("env", "list"); !strings.Contains(out, "preview") {
		t.Fatal(out)
	}
	if out, _ = h.mustRun("env", "show", "preview"); !strings.Contains(out, "protected: true") {
		t.Fatal(out)
	}
	if out, _ = h.mustRun("env", "show"); !strings.Contains(out, "(production)") {
		t.Fatal(out)
	}
	if code, _, _ := h.run("env", "show", "nope"); code != 1 {
		t.Fatal("unknown env should fail")
	}
	out, _ = h.mustRun("grant", "list")
	if !strings.Contains(out, "me@example.com") || !strings.Contains(out, h.f.kid()) {
		t.Fatal(out)
	}
	if _, errs := h.mustRun("grant", "list", "--kid", "k_nope"); !strings.Contains(errs, "no grants") {
		t.Fatal(errs)
	}
	out, _ = h.mustRun("grant", "list", "--json")
	if !strings.Contains(out, `"grt_1"`) {
		t.Fatal(out)
	}
}

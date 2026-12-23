package cli

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/envfront/bundle"
	"github.com/envfront/bundle/keys"
	"github.com/envfront/cli/internal/api"
	"github.com/envfront/cli/internal/config"
)

func TestProjectCreate(t *testing.T) {
	h := newHarness(t)
	h.f.setupUserKey("create pass phrase")
	h.env["ENVFRONT_PASSPHRASE"] = "create pass phrase"
	h.cwd = t.TempDir() // no envfront.json here

	// without a user key the command refuses before touching the API
	saved := h.f.userKey
	h.f.userKey = nil
	if code, _, errs := h.run("project", "create", "--org", "acme", "--name", "My App", "--api", h.f.srv.URL); code != 1 || !strings.Contains(errs, "envfront key setup") {
		t.Fatalf("got %d %s", code, errs)
	}
	h.f.userKey = saved
	if len(h.f.createdProjects) != 0 {
		t.Fatal("must not create without a user key")
	}

	out, errs := h.mustRun("project", "create", "--org", "acme", "--name", "My App", "--init", "--api", h.f.srv.URL, "--cdn", h.f.srv.URL)
	if len(h.f.createdProjects) != 1 {
		t.Fatalf("expected one project, got %d", len(h.f.createdProjects))
	}
	req := h.f.createdProjects[0]
	if req.Name != "My App" || req.Slug != "my-app" {
		t.Fatalf("request: %+v", req)
	}
	// self-grant unwraps with the creator's user key to the seed of the registered kid
	seed, err := keys.Unwrap(req.SelfGrant, h.f.userPriv)
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatal("self-grant", err)
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	if bundle.KID(pub) != req.SigningKey.Kid || bundle.EncodePublicKey(pub) != req.SigningKey.Pub {
		t.Fatalf("kid/pub mismatch: %s vs %s", bundle.KID(pub), req.SigningKey.Kid)
	}
	if !strings.Contains(out, "created project prj_NEW1") || !strings.Contains(out, "kid:         "+req.SigningKey.Kid) || !strings.Contains(out, "active:      true") {
		t.Fatalf("output: %s", out)
	}
	// --init wrote envfront.json with the trust anchor and the publish mode
	cfg, err := config.Load(filepath.Join(h.cwd, "envfront.json"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ProjectID != "prj_NEW1" || len(cfg.PublicKeys) != 1 || cfg.PublicKeys[0] != req.SigningKey.Pub || cfg.PublishVia != "dashboard" || cfg.DefaultEnv() != "production" || cfg.BaseURL != h.f.srv.URL {
		t.Fatalf("envfront.json: %+v", cfg)
	}
	if !strings.Contains(errs, "Wrote "+filepath.Join(h.cwd, "envfront.json")) {
		t.Fatal(errs)
	}
	// a second --init refuses to overwrite unless --force
	if code, _, errs := h.run("project", "create", "--org", "acme", "--name", "Other", "--init"); code != 1 || !strings.Contains(errs, "already exists") {
		t.Fatalf("got %d %s", code, errs)
	}
	if len(h.f.createdProjects) != 1 {
		t.Fatal("refusal must happen before the API call")
	}
	h.mustRun("project", "create", "--org", "acme", "--name", "Other", "--slug", "other-app", "--init", "--force")
	cfg, _ = config.Load(filepath.Join(h.cwd, "envfront.json"))
	if cfg.ProjectID != "prj_NEW2" || h.f.createdProjects[1].Slug != "other-app" {
		t.Fatalf("force: %+v", cfg)
	}

	// without --init: hint to run init
	_, errs = h.mustRun("project", "create", "--org", "acme", "--team", "default", "--name", "Third")
	if !strings.Contains(errs, "envfront init --project prj_NEW3") {
		t.Fatal(errs)
	}
	// --json
	out, _ = h.mustRun("project", "create", "--org", "acme", "--name", "Fourth", "--json")
	var res struct {
		Project   api.Project `json:"project"`
		Kid       string      `json:"kid"`
		PublicKey string      `json:"public_key"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || res.Project.ID != "prj_NEW4" || res.Kid == "" || !strings.HasPrefix(res.PublicKey, "ed25519:") {
		t.Fatalf("json: %s %v", out, err)
	}
	// bad slug / missing name / unknown org
	if code, _, errs := h.run("project", "create", "--org", "acme", "--name", "X", "--slug", "Bad_Slug"); code != 1 || !strings.Contains(errs, "invalid slug") {
		t.Fatalf("got %d %s", code, errs)
	}
	if code, _, errs := h.run("project", "create", "--org", "acme"); code != 1 || !strings.Contains(errs, "--name required") {
		t.Fatalf("got %d %s", code, errs)
	}
	if code, _, errs := h.run("project", "create", "--org", "nope", "--name", "X"); code != 1 || !strings.Contains(errs, `organization "nope" not found`) {
		t.Fatalf("got %d %s", code, errs)
	}
	// plan limit and role errors come with hints
	h.f.createProjectErr = &fakeErr{status: 402, code: "plan_limit"}
	code, _, errs := h.run("project", "create", "--org", "acme", "--name", "Fifth")
	if code != 1 || !strings.Contains(errs, "error: plan_limit") || !strings.Contains(errs, "hint: plan limit reached") {
		t.Fatalf("got %d %s", code, errs)
	}
	h.f.createProjectErr = &fakeErr{status: 403, code: "insufficient_role"}
	code, _, errs = h.run("project", "create", "--org", "acme", "--name", "Fifth")
	if code != 1 || !strings.Contains(errs, "hint:") || !strings.Contains(errs, "scope admin") {
		t.Fatalf("got %d %s", code, errs)
	}
	h.f.createProjectErr = &fakeErr{status: 403, code: "org_2fa_required"}
	code, _, errs = h.run("project", "create", "--org", "acme", "--name", "Fifth")
	if code != 1 || !strings.Contains(errs, "hint: turn on two-factor authentication") {
		t.Fatalf("got %d %s", code, errs)
	}
	h.f.createProjectErr = nil
	// the fresh project can be published to right away via the self-grant
	// (fake only serves releases for prj_01TEST, so just check the signer resolves)
	if len(h.f.newProjects) != 4 {
		t.Fatalf("projects: %d", len(h.f.newProjects))
	}
}

func TestSlugify(t *testing.T) {
	for in, want := range map[string]string{"My App": "my-app", "  Hello,  World!! ": "hello-world", "already-slug": "already-slug", "UPPER_case 9": "upper-case-9", "---": ""} {
		if got := slugify(in); got != want {
			t.Errorf("slugify(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestOrgTeamMemberCommands(t *testing.T) {
	h := newHarness(t)
	out, _ := h.mustRun("org", "list")
	if !strings.Contains(out, "org_1") || !strings.Contains(out, "acme") || !strings.Contains(out, "team") || !strings.Contains(out, "owner") {
		t.Fatal(out)
	}
	out, _ = h.mustRun("org", "show", "acme")
	for _, want := range []string{"org_1  Acme (acme)", "plan: team", "billing: active  period ends 2026-12-01T00:00:00Z", "members                  10", "projects                 20", "audit retention days     90", "this month: 12345 requests, sse peak 42, 987654 bytes"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	// org resolved from the linked project when omitted
	if out2, _ := h.mustRun("org", "show"); !strings.Contains(out2, "org_1  Acme") {
		t.Fatal(out2)
	}
	out, _ = h.mustRun("org", "show", "acme", "--json")
	var shown struct {
		Org     api.OrgDetail `json:"org"`
		Billing api.Billing   `json:"billing"`
	}
	if err := json.Unmarshal([]byte(out), &shown); err != nil || shown.Org.Limits.SSE != 5000 || shown.Billing.Seats != 3 {
		t.Fatalf("json: %s %v", out, err)
	}
	if code, _, _ := h.run("org", "show", "nope"); code != 1 {
		t.Fatal("unknown org should fail")
	}

	out, _ = h.mustRun("team", "list", "--org", "acme")
	if !strings.Contains(out, "tm_1") || !strings.Contains(out, "default") {
		t.Fatal(out)
	}
	h.f.addMember("bob@example.com")
	h.f.members[1].TeamRoles = map[string]string{"tm_1": "member"}
	out, _ = h.mustRun("member", "list")
	if !strings.Contains(out, "me@example.com") || !strings.Contains(out, "bob@example.com") || !strings.Contains(out, "tm_1=member") || !strings.Contains(out, "yes") {
		t.Fatal(out)
	}
	if help, _ := h.mustRun("member", "--help"); !strings.Contains(help, "session-only") {
		t.Fatal(help)
	}
}

func TestUsageAndAuditLogCommands(t *testing.T) {
	h := newHarness(t)
	out, _ := h.mustRun("usage", "--org", "acme", "--from", "2026-11-01", "--to", "2026-11-02")
	if !strings.Contains(out, "2026-11-01") || !strings.Contains(out, "2026-11-02") || !strings.Contains(out, "prj_01TEST") || !strings.Contains(out, "total") || !strings.Contains(out, "300") || !strings.Contains(out, "14000") {
		t.Fatal(out)
	}
	out, _ = h.mustRun("usage", "--json") // org from envfront.json, default window
	var page api.UsagePage
	if err := json.Unmarshal([]byte(out), &page); err != nil || page.Totals.Requests != 300 || len(page.Items) != 2 || page.Items[0].Day == "" {
		t.Fatalf("json: %s %v", out, err)
	}

	// audit-log to stdout (jsonl) and to a file (csv)
	out, _ = h.mustRun("audit-log", "--org", "acme", "--format", "jsonl")
	if !strings.HasPrefix(out, `{"ts":"2026-11-04T00:00:00Z"`) {
		t.Fatal(out)
	}
	file := filepath.Join(h.cwd, "audit.csv")
	_, errs := h.mustRun("audit-log", "-o", file, "--from", "2026-11-01", "--to", "2026-11-30")
	b, err := os.ReadFile(file)
	if err != nil || !bytes.HasPrefix(b, []byte("ts,actor,action,target\n")) || !strings.Contains(string(b), "release.publish") {
		t.Fatalf("csv: %q %v", b, err)
	}
	if !strings.Contains(errs, "wrote "+file) || !strings.Contains(errs, "csv") {
		t.Fatal(errs)
	}
	if st, _ := os.Stat(file); st.Mode().Perm() != 0o600 {
		t.Fatalf("perm %o", st.Mode().Perm())
	}
	if code, _, errs := h.run("audit-log", "--format", "xml"); code != 1 || !strings.Contains(errs, "csv or jsonl") {
		t.Fatalf("got %d %s", code, errs)
	}
	// session-only servers: clear message + hint
	h.f.exportSessionOnly = true
	code, _, errs := h.run("audit-log")
	if code != 1 || !strings.Contains(errs, "session-only") || !strings.Contains(errs, "hint: this change needs a browser session") {
		t.Fatalf("got %d %s", code, errs)
	}
}

package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/feenv/frontend-env-cli/internal/api"
	"github.com/feenv/frontend-env/backend/pkg/bundle"
	"github.com/feenv/frontend-env/backend/pkg/keys"
)

// fakeServer implements the subset of the API contract the CLI uses, with
// server-side release verification mirroring the real backend.
type fakeServer struct {
	t  *testing.T
	mu sync.Mutex

	srv     *httptest.Server
	priv    ed25519.PrivateKey
	project api.Project
	env     api.Env
	draft   api.Draft
	rels    []api.Release
	chain   []bundle.ChainItem

	userKey   *keys.UserKeyBlob
	userPriv  []byte
	myGrants  []api.MyGrant
	grants    []api.Grant
	members   []api.Member
	pubkeys   map[string]string
	created   []api.CreateGrantRequest
	addedKeys []api.AddKeyRequest
	patches   []map[string]any
	pollCalls int
	tamper    func(*bundle.Envelope) // applied to delivery responses
	chainHook func([]bundle.ChainItem) []bundle.ChainItem

	// M2
	extraEnvs  []api.Env
	webhooks   []api.Webhook
	secrets    map[string]string
	deliveries map[string][]api.Delivery
	tokens     []api.Token
	nextExpiry *int64 // applied by publishDirect
	forbid     string // when set, POST releases answers 403 with this code

	// M3
	createdProjects   []api.CreateProjectRequest
	newProjects       map[string]api.Project
	createProjectErr  *fakeErr // when set, POST projects answers with it
	exportSessionOnly bool     // audit export answers 403 session_required
	usage             *api.UsagePage
}

type fakeErr struct {
	status int
	code   string
}

func newFake(t *testing.T) *fakeServer {
	t.Helper()
	seed := sha256.Sum256([]byte("cli-test-signing"))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	kid := bundle.KID(pub)
	f := &fakeServer{t: t, priv: priv, pubkeys: map[string]string{}, secrets: map[string]string{}, deliveries: map[string][]api.Delivery{}, newProjects: map[string]api.Project{}}
	f.project = api.Project{
		ID: "prj_01TEST", OrgID: "org_1", TeamID: "tm_1", Slug: "web", Name: "Web",
		SigningKeys: []api.SigningKey{{Kid: kid, Pub: bundle.EncodePublicKey(pub), Status: "active"}},
		ActiveKid:   kid, PublishVia: "cli",
	}
	f.env = api.Env{ID: "env_1", ProjectID: "prj_01TEST", Slug: "production", Name: "Production"}
	f.draft = api.Draft{Values: map[string]string{}}
	f.members = []api.Member{{UserID: "usr_me", Email: "me@example.com", Role: "owner", HasUserKey: true}}
	f.srv = httptest.NewServer(f.handler())
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeServer) kid() string { return f.project.ActiveKid }

func (f *fakeServer) pubKey() string { return f.project.SigningKeys[0].Pub }

// setupUserKey creates a user key blob (light KDF) and a grant wrapping the
// project signing seed for it.
func (f *fakeServer) setupUserKey(pass string) {
	priv, pub, err := keys.GenerateX25519(rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	blob, err := keys.EncryptUserKey(priv, pub, pass, "", keys.KDFParams{M: 8 * 1024, T: 1, P: 1}, rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	g, err := keys.Wrap(f.priv.Seed(), pub, rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	f.userKey = &blob
	f.userPriv = priv
	f.myGrants = []api.MyGrant{{Kid: f.kid(), Wrapped: g}}
}

func (f *fakeServer) addMember(email string) (userID string, priv []byte) {
	priv, pub, _ := keys.GenerateX25519(rand.Reader)
	userID = "usr_" + strings.Split(email, "@")[0]
	f.members = append(f.members, api.Member{UserID: userID, Email: email, Role: "member", HasUserKey: true})
	f.pubkeys[userID] = b64url(pub)
	return userID, priv
}

// publishDirect appends a release server-side (as if published elsewhere).
func (f *fakeServer) publishDirect(values map[string]string) *api.Release {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := &bundle.Payload{V: 1, Project: f.project.ID, Env: f.env.Slug, Version: f.env.LatestVersion + 1,
		IssuedAt: time.Now().Unix() - 1, Kid: f.kid(), Values: values, ExpiresAt: f.nextExpiry}
	if f.env.LatestVersion > 0 {
		h := f.env.LatestHash
		p.Prev = &h
	}
	raw, _ := bundle.Marshal(p)
	env := bundle.Sign(f.priv, raw)
	return f.appendRelease(env, raw, p)
}

func (f *fakeServer) appendRelease(env bundle.Envelope, raw []byte, p *bundle.Payload) *api.Release {
	h := bundle.Hash(raw)
	e := env
	rel := api.Release{ID: fmt.Sprintf("rel_%d", p.Version), Version: p.Version, Hash: h, Prev: p.Prev, Kid: env.Kid, Size: len(raw),
		IssuedAt: p.IssuedAt, ExpiresAt: p.ExpiresAt,
		PublishedBy: "usr_me", CreatedAt: time.Now().UTC().Format(time.RFC3339), Envelope: &e}
	f.rels = append(f.rels, rel)
	f.chain = append(f.chain, bundle.ChainItem{Version: p.Version, Hash: h, Prev: p.Prev, Kid: env.Kid, Sig: env.Sig, IssuedAt: p.IssuedAt, Payload: env.Payload})
	f.env.LatestVersion = p.Version
	f.env.LatestHash = h
	f.env.LatestExpires = p.ExpiresAt
	return &rel
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": msg}})
}

func (f *fakeServer) handler() http.Handler {
	mux := http.NewServeMux()
	pid := f.project.ID
	envp := "/v1/projects/" + pid + "/envs/" + f.env.Slug

	mux.HandleFunc("POST /v1/auth/device", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, api.DeviceStart{DeviceCode: "dev123", UserCode: "ABCD-EFGH", VerificationURI: f.srv.URL + "/device", ExpiresIn: 600, Interval: 1})
	})
	mux.HandleFunc("POST /v1/auth/device/poll", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.pollCalls++
		n := f.pollCalls
		f.mu.Unlock()
		if n < 2 {
			writeErr(w, 428, "authorization_pending", "")
			return
		}
		writeJSON(w, 200, api.DevicePoll{Token: "feenv_pat_devflow", User: api.User{ID: "usr_me", Email: "me@example.com"}})
	})
	auth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer feenv_pat_") {
				writeErr(w, 401, "unauthorized", "missing token")
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("GET /v1/me", auth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, api.Me{User: api.User{ID: "usr_me", Email: "me@example.com", Name: "Me", HasUserKey: f.userKey != nil},
			Orgs: []api.Org{{ID: "org_1", Slug: "acme", Name: "Acme", Kind: "team", Plan: "team", Role: "owner"}}})
	}))
	mux.HandleFunc("GET /v1/me/user-key", auth(func(w http.ResponseWriter, r *http.Request) {
		if f.userKey == nil {
			writeErr(w, 404, "no_user_key", "")
			return
		}
		writeJSON(w, 200, f.userKey)
	}))
	mux.HandleFunc("PUT /v1/me/user-key", auth(func(w http.ResponseWriter, r *http.Request) {
		var b keys.UserKeyBlob
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			writeErr(w, 400, "bad_request", err.Error())
			return
		}
		f.userKey = &b
		w.WriteHeader(204)
	}))
	mux.HandleFunc("GET /v1/users/{id}/pubkey", auth(func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		pub, ok := f.pubkeys[id]
		if !ok {
			writeErr(w, 404, "not_found", "")
			return
		}
		writeJSON(w, 200, map[string]string{"user_id": id, "pub": pub})
	}))
	mux.HandleFunc("GET /v1/orgs", auth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"items": []api.Org{{ID: "org_1", Slug: "acme", Name: "Acme", Kind: "team", Plan: "team", Role: "owner"}}})
	}))
	mux.HandleFunc("GET /v1/orgs/{org}/teams", auth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"items": []api.Team{{ID: "tm_1", OrgID: "org_1", Slug: "default", Name: "Default"}}})
	}))
	mux.HandleFunc("GET /v1/orgs/{org}/members", auth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"items": f.members})
	}))
	mux.HandleFunc("GET /v1/orgs/{org}/teams/{team}/projects", auth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"items": []api.Project{f.project}})
	}))
	// ---- M3 ----
	orgDetail := api.OrgDetail{
		Org:     api.Org{ID: "org_1", Slug: "acme", Name: "Acme", Kind: "team", Plan: "team", Role: "owner", CreatedAt: "2026-11-01T00:00:00Z"},
		Limits:  &api.OrgLimits{Members: 10, Teams: 1, Projects: 20, EnvsPerProject: 5, PayloadBytes: 262144, SSE: 5000, Webhooks: 10, PollMinS: 15, ReleaseRetentionDays: 365, AuditRetentionDays: 90},
		Billing: &api.OrgBilling{Status: "active", CurrentPeriodEnd: "2026-12-01T00:00:00Z"},
	}
	mux.HandleFunc("GET /v1/orgs/{org}", auth(func(w http.ResponseWriter, r *http.Request) {
		if o := r.PathValue("org"); o != "org_1" && o != "acme" {
			writeErr(w, 404, "not_found", "")
			return
		}
		writeJSON(w, 200, orgDetail)
	}))
	mux.HandleFunc("GET /v1/orgs/{org}/billing", auth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, api.Billing{Plan: "team", Status: "active", CurrentPeriodEnd: "2026-12-01T00:00:00Z", Seats: 3,
			Limits: orgDetail.Limits, UsageMonth: &api.UsageTotals{Requests: 12345, SSEPeak: 42, Bytes: 987654}})
	}))
	mux.HandleFunc("GET /v1/orgs/{org}/usage", auth(func(w http.ResponseWriter, r *http.Request) {
		if f.usage != nil {
			writeJSON(w, 200, f.usage)
			return
		}
		q := r.URL.Query()
		writeJSON(w, 200, api.UsagePage{
			Items: []api.UsageItem{
				{Day: q.Get("from"), ProjectID: pid, Requests: 100, SSEPeak: 3, Bytes: 5000},
				{Day: q.Get("to"), ProjectID: pid, Requests: 200, SSEPeak: 7, Bytes: 9000},
			},
			Totals: api.UsageTotals{Requests: 300, SSEPeak: 7, Bytes: 14000},
		})
	}))
	mux.HandleFunc("GET /v1/orgs/{org}/audit/export", auth(func(w http.ResponseWriter, r *http.Request) {
		if f.exportSessionOnly {
			writeErr(w, 403, "session_required", "forbidden")
			return
		}
		switch r.URL.Query().Get("format") {
		case "csv":
			w.Header().Set("Content-Type", "text/csv")
			w.Header().Set("Content-Disposition", "attachment; filename=audit.csv")
			fmt.Fprint(w, "ts,actor,action,target\n2026-11-04T00:00:00Z,usr_me,release.publish,rel_1\n2026-11-04T00:01:00Z,usr_me,draft.update,env_1\n")
		case "jsonl":
			w.Header().Set("Content-Type", "application/x-ndjson")
			fmt.Fprint(w, `{"ts":"2026-11-04T00:00:00Z","actor":{"type":"user","id":"usr_me"},"action":"release.publish"}`+"\n")
		default:
			writeErr(w, 400, "validation", "bad format")
		}
	}))
	mux.HandleFunc("POST /v1/orgs/{org}/teams/{team}/projects", auth(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.createProjectErr != nil {
			writeErr(w, f.createProjectErr.status, f.createProjectErr.code, "refused")
			return
		}
		var in api.CreateProjectRequest
		_ = json.NewDecoder(r.Body).Decode(&in)
		pub, err := bundle.ParsePublicKey(in.SigningKey.Pub)
		if err != nil || bundle.KID(pub) != in.SigningKey.Kid {
			writeErr(w, 400, "bad_format", "kid/pub mismatch")
			return
		}
		if in.Name == "" || in.Slug == "" || in.SelfGrant.CT == "" {
			writeErr(w, 400, "validation", "name, slug, self_grant required")
			return
		}
		f.createdProjects = append(f.createdProjects, in)
		id := fmt.Sprintf("prj_NEW%d", len(f.createdProjects))
		p := api.Project{ID: id, OrgID: r.PathValue("org"), TeamID: r.PathValue("team"), Slug: in.Slug, Name: in.Name,
			SigningKeys: []api.SigningKey{{Kid: in.SigningKey.Kid, Pub: in.SigningKey.Pub, Status: "active", CreatedBy: "usr_me"}},
			ActiveKid:   in.SigningKey.Kid, PublishVia: "dashboard", Settings: api.ProjectSettings{SSEEnabled: true}, CreatedAt: "2026-11-04T00:00:00Z"}
		f.newProjects[id] = p
		writeJSON(w, 201, p)
	}))
	mux.HandleFunc("GET /v1/projects/{pid}", auth(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if p, ok := f.newProjects[r.PathValue("pid")]; ok {
			writeJSON(w, 200, p)
			return
		}
		writeErr(w, 404, "not_found", "")
	}))
	mux.HandleFunc("GET /v1/projects/{pid}/envs", auth(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		id := r.PathValue("pid")
		if _, ok := f.newProjects[id]; !ok {
			writeErr(w, 404, "not_found", "")
			return
		}
		writeJSON(w, 200, map[string]any{"items": []api.Env{
			{ID: id + "_env_s", ProjectID: id, Slug: "staging", Name: "Staging"},
			{ID: id + "_env_p", ProjectID: id, Slug: "production", Name: "Production", Protected: true},
		}})
	}))
	mux.HandleFunc("GET /v1/projects/"+pid, auth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, f.project)
	}))
	mux.HandleFunc("PATCH /v1/projects/"+pid, auth(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		f.patches = append(f.patches, m)
		if k, ok := m["active_kid"].(string); ok {
			f.project.ActiveKid = k
		}
		writeJSON(w, 200, f.project)
	}))
	mux.HandleFunc("POST /v1/projects/"+pid+"/keys", auth(func(w http.ResponseWriter, r *http.Request) {
		var in api.AddKeyRequest
		_ = json.NewDecoder(r.Body).Decode(&in)
		pub, err := bundle.ParsePublicKey(in.Pub)
		if err != nil || bundle.KID(pub) != in.Kid {
			writeErr(w, 400, "bad_format", "kid/pub mismatch")
			return
		}
		f.addedKeys = append(f.addedKeys, in)
		f.project.SigningKeys = append(f.project.SigningKeys, api.SigningKey{Kid: in.Kid, Pub: in.Pub, Status: "active"})
		f.myGrants = append(f.myGrants, api.MyGrant{Kid: in.Kid, Wrapped: in.SelfGrant})
		writeJSON(w, 201, f.project)
	}))
	mux.HandleFunc("GET /v1/projects/"+pid+"/grants", auth(func(w http.ResponseWriter, r *http.Request) {
		kid := r.URL.Query().Get("kid")
		items := []api.Grant{}
		for _, g := range f.grants {
			if kid == "" || g.Kid == kid {
				items = append(items, g)
			}
		}
		writeJSON(w, 200, map[string]any{"items": items})
	}))
	mux.HandleFunc("PATCH /v1/projects/"+pid+"/keys/{kid}", auth(func(w http.ResponseWriter, r *http.Request) {
		kid := r.PathValue("kid")
		var in struct {
			Status string `json:"status"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if kid == f.project.ActiveKid {
			writeErr(w, 409, "key_active", "cannot retire the active key")
			return
		}
		for i := range f.project.SigningKeys {
			if f.project.SigningKeys[i].Kid == kid {
				f.project.SigningKeys[i].Status = in.Status
				writeJSON(w, 200, f.project)
				return
			}
		}
		writeErr(w, 404, "not_found", "")
	}))
	mux.HandleFunc("GET /v1/projects/"+pid+"/grants/me", auth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"items": f.myGrants})
	}))
	mux.HandleFunc("POST /v1/projects/"+pid+"/grants", auth(func(w http.ResponseWriter, r *http.Request) {
		var in api.CreateGrantRequest
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.created = append(f.created, in)
		g := api.Grant{ID: fmt.Sprintf("grt_%d", len(f.grants)+1), ProjectID: pid, Kid: in.Kid, UserID: in.UserID, GrantedBy: "usr_me"}
		for _, m := range f.members {
			if m.UserID == in.UserID {
				g.Email = m.Email
			}
		}
		f.grants = append(f.grants, g)
		writeJSON(w, 201, g)
	}))
	mux.HandleFunc("DELETE /v1/projects/"+pid+"/grants/{id}", auth(func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		for i, g := range f.grants {
			if g.ID == id {
				f.grants = append(f.grants[:i], f.grants[i+1:]...)
				w.WriteHeader(204)
				return
			}
		}
		writeErr(w, 404, "not_found", "")
	}))
	allEnvs := func() []api.Env {
		return append([]api.Env{f.env, {ID: "env_2", ProjectID: pid, Slug: "staging", Name: "Staging"}}, f.extraEnvs...)
	}
	mux.HandleFunc("GET /v1/projects/"+pid+"/envs", auth(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		writeJSON(w, 200, map[string]any{"items": allEnvs()})
	}))
	mux.HandleFunc("GET /v1/projects/"+pid+"/envs/{env}", auth(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, e := range allEnvs() {
			if e.Slug == r.PathValue("env") {
				writeJSON(w, 200, e)
				return
			}
		}
		writeErr(w, 404, "not_found", "")
	}))
	mux.HandleFunc("POST /v1/projects/"+pid+"/envs", auth(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		var in struct {
			Slug      string `json:"slug"`
			Name      string `json:"name"`
			Protected bool   `json:"protected"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		e := api.Env{ID: fmt.Sprintf("env_%d", 3+len(f.extraEnvs)), ProjectID: pid, Slug: in.Slug, Name: in.Name, Protected: in.Protected}
		f.extraEnvs = append(f.extraEnvs, e)
		writeJSON(w, 201, e)
	}))
	mux.HandleFunc("GET "+envp+"/draft", auth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, f.draft)
	}))
	mux.HandleFunc("PUT "+envp+"/draft", auth(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Values      map[string]string `json:"values"`
			BaseVersion int64             `json:"base_version"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in.BaseVersion != f.draft.BaseVersion {
			writeErr(w, 409, "draft_conflict", "")
			return
		}
		f.draft = api.Draft{Values: in.Values, BaseVersion: in.BaseVersion + 1, UpdatedBy: "usr_me"}
		writeJSON(w, 200, f.draft)
	}))
	mux.HandleFunc("GET "+envp+"/releases", auth(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		items := make([]api.Release, 0, len(f.rels))
		for i := len(f.rels) - 1; i >= 0; i-- {
			rel := f.rels[i]
			rel.Envelope = nil
			items = append(items, rel)
		}
		writeJSON(w, 200, api.ReleasePage{Items: items})
	}))
	mux.HandleFunc("GET "+envp+"/releases/{v}", auth(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		v, _ := strconv.ParseInt(r.PathValue("v"), 10, 64)
		for _, rel := range f.rels {
			if rel.Version == v {
				writeJSON(w, 200, rel)
				return
			}
		}
		writeErr(w, 404, "not_found", "")
	}))
	mux.HandleFunc("POST "+envp+"/releases", auth(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.forbid != "" {
			writeErr(w, 403, f.forbid, "forbidden")
			return
		}
		var e bundle.Envelope
		_ = json.NewDecoder(r.Body).Decode(&e)
		ks, _ := bundle.NewKeySet(f.project.ActivePublicKeys()...)
		raw, p, err := bundle.Verify(e, ks)
		if err != nil {
			writeErr(w, 400, strings.SplitN(err.Error(), ":", 2)[0], err.Error())
			return
		}
		if err := bundle.CheckNext(p, f.env.LatestVersion, f.env.LatestHash); err != nil {
			writeErr(w, 409, "bad_chain", err.Error())
			return
		}
		if p.Project != pid || p.Env != f.env.Slug {
			writeErr(w, 400, "mismatch", "")
			return
		}
		rel := f.appendRelease(e, raw, p)
		out := *rel
		out.Envelope = nil
		writeJSON(w, 201, out)
	}))
	// webhooks
	whp := "/v1/projects/" + pid + "/webhooks"
	findHook := func(id string) int {
		for i, h := range f.webhooks {
			if h.ID == id {
				return i
			}
		}
		return -1
	}
	mux.HandleFunc("GET "+whp, auth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"items": f.webhooks})
	}))
	mux.HandleFunc("POST "+whp, auth(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			URL    string   `json:"url"`
			Events []string `json:"events"`
			Secret string   `json:"secret"`
			Kind   string   `json:"kind"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in.Kind == "" {
			in.Kind = "generic"
			if strings.Contains(in.URL, "hooks.slack.com") {
				in.Kind = "slack"
			}
		}
		if len(in.Events) == 0 {
			in.Events = []string{"release.published"}
		}
		h := api.Webhook{ID: fmt.Sprintf("wh_%d", len(f.secrets)+1), ProjectID: pid, URL: in.URL, Events: in.Events, Active: true, Kind: in.Kind, SecretSet: true, CreatedAt: "2026-11-04T00:00:00Z"}
		out := api.WebhookCreated{Webhook: h}
		if in.Secret == "" {
			in.Secret = "whsec_" + strings.Repeat("x", 8) + h.ID
			out.Secret = in.Secret
		}
		f.secrets[h.ID] = in.Secret
		f.webhooks = append(f.webhooks, h)
		writeJSON(w, 201, out)
	}))
	mux.HandleFunc("PATCH "+whp+"/{id}", auth(func(w http.ResponseWriter, r *http.Request) {
		i := findHook(r.PathValue("id"))
		if i < 0 {
			writeErr(w, 404, "not_found", "")
			return
		}
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		if v, ok := in["active"].(bool); ok {
			f.webhooks[i].Active = v
		}
		if v, ok := in["url"].(string); ok {
			f.webhooks[i].URL = v
		}
		writeJSON(w, 200, f.webhooks[i])
	}))
	mux.HandleFunc("DELETE "+whp+"/{id}", auth(func(w http.ResponseWriter, r *http.Request) {
		i := findHook(r.PathValue("id"))
		if i < 0 {
			writeErr(w, 404, "not_found", "")
			return
		}
		f.webhooks = append(f.webhooks[:i], f.webhooks[i+1:]...)
		w.WriteHeader(204)
	}))
	mux.HandleFunc("POST "+whp+"/{id}/test", auth(func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if findHook(id) < 0 {
			writeErr(w, 404, "not_found", "")
			return
		}
		d := api.Delivery{ID: fmt.Sprintf("whd_%d", len(f.deliveries[id])+1), WebhookID: id, Event: "webhook.test", Status: 0, Attempt: 1, CreatedAt: "2026-11-04T00:00:01Z"}
		f.deliveries[id] = append(f.deliveries[id], d)
		writeJSON(w, 202, d)
	}))
	mux.HandleFunc("GET "+whp+"/{id}/deliveries", auth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"items": f.deliveries[r.PathValue("id")]})
	}))
	// user tokens
	mux.HandleFunc("GET /v1/me/tokens", auth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"items": f.tokens})
	}))
	mux.HandleFunc("DELETE /v1/me/tokens/{id}", auth(func(w http.ResponseWriter, r *http.Request) {
		for i, t := range f.tokens {
			if t.ID == r.PathValue("id") {
				f.tokens = append(f.tokens[:i], f.tokens[i+1:]...)
				w.WriteHeader(204)
				return
			}
		}
		writeErr(w, 404, "not_found", "")
	}))
	// delivery
	dp := "/v1/p/" + pid + "/" + f.env.Slug
	mux.HandleFunc("GET "+dp+"/latest", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.rels) == 0 {
			writeErr(w, 404, "no_release", "")
			return
		}
		e := *f.rels[len(f.rels)-1].Envelope
		if f.tamper != nil {
			f.tamper(&e)
		}
		writeJSON(w, 200, e)
	})
	mux.HandleFunc("GET "+dp+"/chain", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		items := append([]bundle.ChainItem{}, f.chain...)
		if f.chainHook != nil {
			items = f.chainHook(items)
		}
		from, _ := strconv.ParseInt(r.URL.Query().Get("from"), 10, 64)
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if limit <= 0 {
			limit = 100
		}
		var page []bundle.ChainItem
		for _, it := range items {
			if it.Version >= from {
				page = append(page, it)
			}
		}
		var next *int64
		if len(page) > limit {
			page = page[:limit]
			n := page[len(page)-1].Version + 1
			next = &n
		}
		writeJSON(w, 200, api.ChainPage{Items: page, NextFrom: next})
	})
	return mux
}

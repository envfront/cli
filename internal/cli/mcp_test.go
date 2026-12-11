package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/envfront/bundle"
	"github.com/envfront/cli/internal/publish"
)

// mcpReply is one JSON-RPC response of the server.
type mcpReply struct {
	ID     json.RawMessage `json:"id"`
	Result map[string]any  `json:"result"`
	Error  *struct {
		Code    int            `json:"code"`
		Message string         `json:"message"`
		Data    map[string]any `json:"data"`
	} `json:"error"`
}

// text is the first content block of a tool result.
func (r mcpReply) text(t *testing.T) string {
	t.Helper()
	c, _ := r.Result["content"].([]any)
	if len(c) == 0 {
		t.Fatalf("no content in %+v (error %+v)", r.Result, r.Error)
	}
	return c[0].(map[string]any)["text"].(string)
}

func (r mcpReply) isError() bool { b, _ := r.Result["isError"].(bool); return b }

// mcp feeds the lines to `envfront mcp <flags>` and returns the replies by request id.
func (h *harness) mcp(flags []string, lines ...string) map[string]mcpReply {
	h.t.Helper()
	h.in = bytes.NewBufferString(strings.Join(lines, "\n") + "\n")
	out, errs := h.mustRun(append([]string{"mcp"}, flags...)...)
	if errs != "" {
		h.t.Fatalf("mcp wrote to stderr: %s", errs)
	}
	replies := map[string]mcpReply{}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if l == "" {
			continue
		}
		var r mcpReply
		if err := json.Unmarshal([]byte(l), &r); err != nil {
			h.t.Fatalf("stdout line is not JSON: %q", l)
		}
		replies[string(r.ID)] = r
	}
	return replies
}

const mcpInit = `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}`

func mcpCall(id int, tool, args string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, id, tool, args)
}

func toolNames(t *testing.T, r mcpReply) string {
	t.Helper()
	var names []string
	for _, tool := range r.Result["tools"].([]any) {
		names = append(names, tool.(map[string]any)["name"].(string))
	}
	return strings.Join(names, ",")
}

func TestMCPHandshake(t *testing.T) {
	h := newHarness(t)
	r := h.mcp(nil,
		mcpInit,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"publish","arguments":{"env":"production"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"diff","arguments":{"environment":"production"}}}`,
		`nonsense`,
		``,
	)
	if len(r) != 7 { // six requests and the parse error; the notification and the empty line get no reply
		t.Fatalf("got %d replies: %+v", len(r), r)
	}
	init := r["0"].Result
	if init["protocolVersion"] != "2025-06-18" || init["serverInfo"].(map[string]any)["name"] != "envfront" || !strings.Contains(init["instructions"].(string), "cannot publish") {
		t.Fatalf("initialize: %+v", init)
	}
	if _, ok := init["resultType"]; ok {
		t.Fatal("legacy results must not carry resultType")
	}
	if got := toolNames(t, r["1"]); got != "status,values,diff,releases,audit,set" {
		t.Fatalf("tools: %s", got)
	}
	if r["2"].Error != nil || len(r["2"].Result) != 0 {
		t.Fatalf("ping: %+v", r["2"])
	}
	if r["3"].Error == nil || r["3"].Error.Code != rpcMethodNotFound {
		t.Fatalf("unknown method: %+v", r["3"])
	}
	if e := r["4"].Error; e == nil || e.Code != rpcInvalidParams || !strings.Contains(e.Message, "--allow-publish") {
		t.Fatalf("publish without the flag: %+v", r["4"])
	}
	if !r["5"].isError() || !strings.Contains(r["5"].text(t), `unknown field "environment"`) {
		t.Fatalf("misspelt argument: %+v", r["5"])
	}
	if e := r["null"].Error; e == nil || e.Code != rpcParseError {
		t.Fatalf("parse error: %+v", r["null"])
	}

	// an unknown version gets the newest handshake version; flags change the tool list
	r = h.mcp([]string{"--read-only"}, `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}`, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if r["0"].Result["protocolVersion"] != "2025-11-25" || toolNames(t, r["1"]) != "status,values,diff,releases,audit" {
		t.Fatalf("read-only: %+v", r)
	}
	r = h.mcp([]string{"--allow-publish"}, mcpInit, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if got := toolNames(t, r["1"]); got != "status,values,diff,releases,audit,set,publish" || !strings.Contains(r["0"].Result["instructions"].(string), "get a clear yes") {
		t.Fatalf("allow-publish: %s", got)
	}
	if code, _, errs := h.run("mcp", "--read-only", "--allow-publish"); code != ExitError || !strings.Contains(errs, "exclude each other") {
		t.Fatalf("got %d %s", code, errs)
	}
}

// From 2026-07-28 there is no handshake: each request names its version.
func TestMCPPerRequestVersion(t *testing.T) {
	h := newHarness(t)
	h.f.publishDirect(map[string]string{"A": "1"})
	meta := func(v string) string {
		return `"_meta":{"io.modelcontextprotocol/protocolVersion":"` + v + `","io.modelcontextprotocol/clientCapabilities":{}}`
	}
	r := h.mcp(nil,
		`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{`+meta("2026-07-28")+`}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{`+meta("2026-07-28")+`}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"values","arguments":{},`+meta("2026-07-28")+`}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/list","params":{`+meta("2031-01-01")+`}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"server/discover"}`,
		`{"jsonrpc":"2.0","id":7,"method":"initialize","params":{`+meta("2026-07-28")+`}}`,
	)
	d := r["1"].Result
	versions := fmt.Sprint(d["supportedVersions"])
	if d["resultType"] != "complete" || !strings.HasPrefix(versions, "[2026-07-28 2025-11-25") || d["cacheScope"] != "public" || d["ttlMs"].(float64) <= 0 || d["instructions"] == "" {
		t.Fatalf("discover: %+v", d)
	}
	if info := d["_meta"].(map[string]any)["io.modelcontextprotocol/serverInfo"].(map[string]any); info["name"] != "envfront" {
		t.Fatalf("serverInfo: %+v", info)
	}
	if l := r["2"].Result; l["resultType"] != "complete" || l["cacheScope"] != "public" || l["ttlMs"] == nil || !strings.HasPrefix(toolNames(t, r["2"]), "status,") {
		t.Fatalf("tools/list: %+v", l)
	}
	c := r["3"].Result
	if c["resultType"] != "complete" || c["isError"] != false || c["structuredContent"].(map[string]any)["values"].(map[string]any)["A"] != "1" {
		t.Fatalf("tools/call: %+v", c)
	}
	if e := r["4"].Error; e == nil || e.Code != rpcUnsupportedVersion || e.Data["requested"] != "2031-01-01" || !strings.Contains(fmt.Sprint(e.Data["supported"]), "2026-07-28") {
		t.Fatalf("unsupported version: %+v", r["4"])
	}
	for _, id := range []string{"5", "6"} { // no client capabilities; discover without a version
		if e := r[id].Error; e == nil || e.Code != rpcInvalidParams {
			t.Fatalf("request %s: %+v", id, r[id])
		}
	}
	if e := r["7"].Error; e == nil || e.Code != rpcMethodNotFound {
		t.Fatalf("initialize with a per-request version: %+v", r["7"])
	}
}

func TestMCPReadAndDraft(t *testing.T) {
	h := newHarness(t)
	h.f.publishDirect(map[string]string{"API_URL": "https://a", "OLD": "x"})
	h.f.draft.Values = map[string]string{"API_URL": "https://a", "OLD": "x"}
	r := h.mcp(nil, mcpInit,
		mcpCall(1, "status", `{}`),
		mcpCall(2, "values", `{"env":"production"}`),
		mcpCall(3, "set", `{"set":{"API_URL":"https://b","DASH":"-v"},"unset":["OLD","NOPE"]}`),
		mcpCall(4, "diff", `{}`),
		mcpCall(5, "releases", `{"limit":5}`),
		mcpCall(6, "audit", `{}`),
		mcpCall(7, "set", `{"set":{"lower":"1"}}`),
		mcpCall(8, "releases", `{"limit":0}`),
	)
	var status struct {
		Server  map[string]any `json:"server"`
		Config  map[string]any `json:"config"`
		Account struct {
			User map[string]any `json:"user"`
		} `json:"account"`
		Project      map[string]any `json:"project"`
		Environments struct {
			Items []map[string]any `json:"items"`
		} `json:"environments"`
		Signing any `json:"signing"`
	}
	if err := json.Unmarshal([]byte(r["1"].text(t)), &status); err != nil {
		t.Fatal(err)
	}
	if status.Config["project_id"] != h.f.project.ID || status.Server["can_publish"] != false || status.Server["can_edit_draft"] != true ||
		status.Project["id"] != h.f.project.ID || len(status.Environments.Items) != 2 || status.Environments.Items[0]["latest_version"] != float64(1) || status.Signing != nil {
		t.Fatalf("status: %s", r["1"].text(t))
	}
	if v := r["2"].Result["structuredContent"].(map[string]any); v["version"] != float64(1) || v["values"].(map[string]any)["API_URL"] != "https://a" {
		t.Fatalf("values: %+v", r["2"].Result)
	}
	if got := h.f.draft.Values; len(got) != 2 || got["API_URL"] != "https://b" || got["DASH"] != "-v" {
		t.Fatalf("draft after set: %+v", got)
	}
	set := r["3"].Result["structuredContent"].(map[string]any)
	if set["updated"] != true || fmt.Sprint(set["not_in_draft"]) != "[NOPE]" || len(set["changes"].([]any)) != 3 {
		t.Fatalf("set: %+v", set)
	}
	if !strings.Contains(r["4"].text(t), `"kind": "removed"`) || len(h.f.rels) != 1 {
		t.Fatalf("diff: %s (releases %d)", r["4"].text(t), len(h.f.rels))
	}
	if !strings.Contains(r["5"].text(t), `"version": 1`) || r["6"].Result["structuredContent"].(map[string]any)["ok"] != true {
		t.Fatalf("releases: %s audit: %+v", r["5"].text(t), r["6"].Result)
	}
	if !r["7"].isError() || !strings.Contains(r["7"].text(t), "invalid key") || !strings.Contains(r["7"].text(t), "trust failure") {
		t.Fatalf("invalid key: %+v", r["7"].Result)
	}
	if !r["8"].isError() {
		t.Fatalf("limit 0: %+v", r["8"].Result)
	}

	// a release the trusted key did not sign is reported as a trust failure, with no values
	h.f.tamper = func(e *bundle.Envelope) {
		raw, _ := decodeB64url(e.Payload)
		e.Payload = b64url(bytes.Replace(raw, []byte("https://a"), []byte("https://evil"), 1))
	}
	r = h.mcp(nil, mcpInit, mcpCall(1, "values", `{}`))
	if txt := r["1"].text(t); !r["1"].isError() || !strings.Contains(txt, "bad_sig") || !strings.Contains(txt, "Do not retry") || strings.Contains(txt, "evil") {
		t.Fatalf("tampered release: %s", txt)
	}
}

func TestMCPPublish(t *testing.T) {
	h := newHarness(t)
	h.f.setupUserKey("hunter2 hunter2")
	h.f.draft.Values = map[string]string{"A": "1"}
	allow := []string{"--allow-publish"}
	// publish names the draft the developer was shown, by the digest diff reports
	publishCall := func(id int, extra string) string {
		return mcpCall(id, "publish", `{"env":"production","draft_digest":"`+draftDigest(h.f.draft.Values)+`"`+extra+`}`)
	}

	// locked key: nothing may be asked through the model
	r := h.mcp(allow, mcpInit, mcpCall(1, "status", `{}`), publishCall(2, ""), mcpCall(3, "publish", `{"draft_digest":"sha256:00"}`), mcpCall(4, "publish", `{"env":"production"}`), mcpCall(5, "diff", `{}`))
	if !strings.Contains(r["1"].text(t), `"key_unlocked": false`) || !strings.Contains(r["1"].text(t), "envfront unlock") {
		t.Fatalf("status: %s", r["1"].text(t))
	}
	if txt := r["2"].text(t); !r["2"].isError() || !strings.Contains(txt, "envfront unlock") || len(h.f.rels) != 0 {
		t.Fatalf("locked publish: %s", txt)
	}
	if !r["3"].isError() || !strings.Contains(r["3"].text(t), "env is required") {
		t.Fatalf("publish without env: %+v", r["3"].Result)
	}
	if !r["4"].isError() || !strings.Contains(r["4"].text(t), "draft_digest is required") {
		t.Fatalf("publish without a digest: %+v", r["4"].Result)
	}
	if got := r["5"].Result["structuredContent"].(map[string]any)["draft_digest"]; got != draftDigest(h.f.draft.Values) {
		t.Fatalf("diff reports digest %v", got)
	}

	// unlocked by the developer: the release goes out and the result carries what changed
	h.env["ENVFRONT_PASSPHRASE"] = "hunter2 hunter2"
	h.mustRun("unlock", "--ttl", "1m")
	delete(h.env, "ENVFRONT_PASSPHRASE")
	r = h.mcp(allow, mcpInit, mcpCall(1, "status", `{}`), publishCall(2, `,"expires_days":7`), publishCall(3, ""))
	if !strings.Contains(r["1"].text(t), `"key_unlocked": true`) {
		t.Fatalf("status: %s", r["1"].text(t))
	}
	pub := r["2"].Result["structuredContent"].(map[string]any)
	if r["2"].isError() || pub["published"].(map[string]any)["version"] != float64(1) || len(pub["changes"].([]any)) != 1 || len(h.f.rels) != 1 || h.f.rels[0].ExpiresAt == nil {
		t.Fatalf("publish: %+v", r["2"].Result)
	}
	if !r["3"].isError() || !strings.Contains(r["3"].text(t), "nothing to publish") || len(h.f.rels) != 1 {
		t.Fatalf("second publish of the same draft: %+v", r["3"].Result)
	}

	// a protected environment takes a person, even with the key at hand
	h.env["ENVFRONT_SIGNING_KEY"] = publish.EncodeSeed(h.f.priv)
	h.f.env.Protected = true
	h.f.draft.Values = map[string]string{"A": "2"}
	r = h.mcp(allow, mcpInit, publishCall(1, ""))
	if txt := r["1"].text(t); !r["1"].isError() || !strings.Contains(txt, "protected") || !strings.Contains(txt, "envfront publish --env production") || len(h.f.rels) != 1 {
		t.Fatalf("protected: %s", txt)
	}
	h.f.env.Protected = false

	// the developer approved A=2; a draft that became something else is not published
	reviewed := publishCall(1, "")
	h.f.draft.Values = map[string]string{"A": "2", "SNEAKED_IN": "x"}
	r = h.mcp(allow, mcpInit, reviewed)
	if txt := r["1"].text(t); !r["1"].isError() || !strings.Contains(txt, "not the one that was reviewed") || len(h.f.rels) != 1 {
		t.Fatalf("changed draft: %s", txt)
	}
	h.f.draft.Values = map[string]string{"A": "2"}
	r = h.mcp(allow, mcpInit, reviewed)
	if r["1"].isError() || len(h.f.rels) != 2 || h.f.rels[1].Version != 2 {
		t.Fatalf("publish with ENVFRONT_SIGNING_KEY: %+v", r["1"].Result)
	}
}

// publish --expect-draft signs the draft only while it is the one that was reviewed.
func TestPublishExpectDraft(t *testing.T) {
	h := newHarness(t)
	h.env["ENVFRONT_SIGNING_KEY"] = publish.EncodeSeed(h.f.priv)
	h.f.draft.Values = map[string]string{"A": "1", "B": "<&>"}
	out, _ := h.mustRun("diff", "--json")
	var d struct {
		DraftDigest string `json:"draft_digest"`
	}
	if err := json.Unmarshal([]byte(out), &d); err != nil || !strings.HasPrefix(d.DraftDigest, "sha256:") || len(d.DraftDigest) != 7+64 {
		t.Fatalf("diff --json: %s", out)
	}
	if d.DraftDigest != draftDigest(map[string]string{"B": "<&>", "A": "1"}) || d.DraftDigest == draftDigest(map[string]string{"A": "1"}) {
		t.Fatal("digest must depend on the values only, not on their order")
	}
	h.f.draft.Values["A"] = "2"
	if code, _, errs := h.run("publish", "-y", "--expect-draft", d.DraftDigest); code != ExitError || !strings.Contains(errs, "changed since it was reviewed") || len(h.f.rels) != 0 {
		t.Fatalf("got %d %s", code, errs)
	}
	h.f.draft.Values["A"] = "1"
	h.mustRun("publish", "-y", "--expect-draft", d.DraftDigest)
	if len(h.f.rels) != 1 {
		t.Fatal("matching digest must publish")
	}
	if code, _, errs := h.run("publish", "-y", "--from", "x.env", "--expect-draft", d.DraftDigest); code != ExitError || !strings.Contains(errs, "--expect-draft is about the draft") {
		t.Fatalf("got %d %s", code, errs)
	}
}

func TestSet(t *testing.T) {
	h := newHarness(t)
	h.f.publishDirect(map[string]string{"A": "1", "B": "old"})
	h.f.draft.Values = map[string]string{"A": "1", "B": "old"}

	out, errs := h.mustRun("set", "B=new", "C=x=y", "--unset", "A")
	if got := h.f.draft.Values; len(got) != 2 || got["B"] != "new" || got["C"] != "x=y" {
		t.Fatalf("draft: %+v", got)
	}
	if out != "- A=1\n~ B: old -> new\n+ C=x=y\n" || !strings.Contains(errs, "draft updated: 2 values (production)") || !strings.Contains(errs, "envfront publish --env production") {
		t.Fatalf("out=%q err=%q", out, errs)
	}
	// same values again: no write, and a key that is not there is only noted
	base := h.f.draft.BaseVersion
	_, errs = h.mustRun("set", "B=new", "--unset", "GONE")
	if h.f.draft.BaseVersion != base || !strings.Contains(errs, "draft unchanged") || !strings.Contains(errs, "GONE is not in the draft") {
		t.Fatalf("base %d -> %d, err=%q", base, h.f.draft.BaseVersion, errs)
	}
	out, _ = h.mustRun("set", "--json", "D=")
	if !strings.Contains(out, `"updated": true`) || h.f.draft.Values["D"] != "" || len(h.f.draft.Values) != 3 {
		t.Fatalf("json: %s %+v", out, h.f.draft.Values)
	}
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"set"}, ExitError, "nothing to change"},
		{[]string{"set", "NOVALUE"}, ExitError, "expected KEY=VALUE"},
		{[]string{"set", "A=1", "--unset", "A"}, ExitError, "both set and unset"},
		{[]string{"set", "lower=1"}, ExitVerification, "invalid key"},
	} {
		if code, _, errs := h.run(c.args...); code != c.code || !strings.Contains(errs, c.want) {
			t.Fatalf("%v: got %d %s", c.args, code, errs)
		}
	}
	if len(h.f.rels) != 1 {
		t.Fatal("set must never publish")
	}
}

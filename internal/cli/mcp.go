package cli

// Model Context Protocol server on stdio, for AI coding agents that run on the
// developer's machine (`envfront mcp`).
//
// Written by hand on purpose: what it needs of the protocol (tools/list and
// tools/call over newline-delimited JSON-RPC 2.0) is small, and the CLI keeps
// its dependency list short.
//
// It speaks both eras of the protocol. Up to 2025-11-25 a client opens with an
// "initialize" handshake and the version holds for the process. From
// 2026-07-28 there is no handshake: every request names its version in
// params._meta, "server/discover" describes the server, and results carry
// resultType (plus ttlMs and cacheScope where they may be cached).
//
// Every tool runs a regular CLI command in-process with captured output, so an
// agent gets exactly the checks a person gets: verification against the
// publicKeys of envfront.json, the rollback floor in heads.json, the
// publish_via warning. Those commands cannot prompt (App.NoPrompt): a
// passphrase or a confirmation is never asked through the model.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/envfront/cli/internal/api"
	"github.com/envfront/cli/internal/keystore"
	"github.com/spf13/cobra"
)

// Protocol revisions this server speaks, newest first.
var (
	mcpModern = []string{"2026-07-28"}                                           // version per request
	mcpLegacy = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"} // initialize handshake
)

const (
	mcpStructuredSince = "2025-06-18" // first revision with structuredContent
	mcpMaxLine         = 4 << 20      // one JSON-RPC message; values are capped far below this
	mcpListTTL         = 5 * 60 * 1000

	metaVersion      = "io.modelcontextprotocol/protocolVersion"
	metaCapabilities = "io.modelcontextprotocol/clientCapabilities"
	metaServerInfo   = "io.modelcontextprotocol/serverInfo"

	rpcParseError         = -32700
	rpcInvalidRequest     = -32600
	rpcMethodNotFound     = -32601
	rpcInvalidParams      = -32602
	rpcUnsupportedVersion = -32022
)

func (a *App) cmdMCP() *cobra.Command {
	var readOnly, allowPublish bool
	cmd := &cobra.Command{
		Use:   "mcp",
		Short: "Run a Model Context Protocol server on stdio for AI coding agents",
		Long: `Serves the linked project (envfront.json) to an AI coding agent over the Model
Context Protocol, on stdin/stdout. Register it in the agent, for example:

  claude mcp add envfront -- envfront mcp

Tools: status, values, diff, releases, audit and set (edits the draft). Nothing
reaches your apps until a release is published, and by default the agent
cannot publish: you run "envfront publish" yourself.

  --read-only      drop "set" as well
  --allow-publish  add "publish" for unprotected environments. It signs with
                   your key without asking, so it only works after
                   "envfront unlock" (or with ENVFRONT_SIGNING_KEY /
                   ENVFRONT_PASSPHRASE in the server's environment). Protected
                   environments are always refused.

The passphrase, the signing key and the token never pass through the agent.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if readOnly && allowPublish {
				return errors.New("--read-only and --allow-publish exclude each other")
			}
			s := &mcpServer{app: a, readOnly: readOnly, allowPublish: allowPublish}
			return s.serve(cmd.Context(), a.In, a.Out)
		},
	}
	cmd.Flags().BoolVar(&readOnly, "read-only", false, "no tool may change anything, not even the draft")
	cmd.Flags().BoolVar(&allowPublish, "allow-publish", false, "let the agent publish unprotected environments (needs an unlocked key)")
	return cmd
}

type mcpServer struct {
	app          *App
	readOnly     bool
	allowPublish bool

	legacyStructured bool // the version agreed in initialize has structuredContent
	structured       bool // the request being answered may get structuredContent
}

// ---- JSON-RPC ----

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

var rpcNullID = json.RawMessage("null")

func rpcOK(id json.RawMessage, result any) *rpcResponse {
	return &rpcResponse{JSONRPC: "2.0", ID: id, Result: result}
}

func rpcFail(id json.RawMessage, code int, msg string) *rpcResponse {
	return &rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: msg}}
}

func (s *mcpServer) serve(ctx context.Context, in io.Reader, out io.Writer) error {
	r := bufio.NewReader(in)
	enc := json.NewEncoder(out) // one line per message: Encode never emits a raw newline inside
	enc.SetEscapeHTML(false)
	for {
		line, tooLong, err := readLine(r, mcpMaxLine)
		var resp *rpcResponse
		if tooLong {
			resp = rpcFail(rpcNullID, rpcInvalidRequest, "message too large")
		} else if line = bytes.TrimSpace(line); len(line) > 0 {
			resp = s.handle(ctx, line)
		}
		if resp != nil {
			if werr := enc.Encode(resp); werr != nil {
				return werr
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil // the client closed stdin: normal shutdown
			}
			return err
		}
	}
}

// readLine returns the next line without a size limit on the reader's buffer,
// but gives up collecting (tooLong) past max bytes and skips to the newline.
func readLine(r *bufio.Reader, max int) (line []byte, tooLong bool, err error) {
	for {
		chunk, e := r.ReadSlice('\n')
		if !tooLong {
			if line = append(line, chunk...); len(line) > max {
				line, tooLong = nil, true
			}
		}
		if errors.Is(e, bufio.ErrBufferFull) {
			continue
		}
		return line, tooLong, e
	}
}

// handle answers one message; nil means nothing is sent (notifications, stray responses).
func (s *mcpServer) handle(ctx context.Context, line []byte) *rpcResponse {
	if line[0] == '[' {
		return rpcFail(rpcNullID, rpcInvalidRequest, "batches are not supported")
	}
	var req rpcRequest
	if err := json.Unmarshal(line, &req); err != nil {
		return rpcFail(rpcNullID, rpcParseError, "parse error")
	}
	if len(req.ID) == 0 || req.Method == "" {
		return nil // a notification (initialized, cancelled, ...) or a response to a request this server never sends
	}
	if req.JSONRPC != "2.0" || bytes.Equal(req.ID, rpcNullID) {
		return rpcFail(rpcNullID, rpcInvalidRequest, "invalid request")
	}
	var params struct {
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	_ = json.Unmarshal(req.Params, &params)
	rawVersion, modern := params.Meta[metaVersion]
	if req.Method == "server/discover" && !modern {
		return rpcFail(req.ID, rpcInvalidParams, "server/discover needs params._meta."+metaVersion)
	}
	if modern {
		var version string
		_ = json.Unmarshal(rawVersion, &version)
		if !slices.Contains(mcpModern, version) {
			resp := rpcFail(req.ID, rpcUnsupportedVersion, "Unsupported protocol version")
			resp.Error.Data = map[string]any{"supported": slices.Concat(mcpModern, mcpLegacy), "requested": version}
			return resp
		}
		if _, ok := params.Meta[metaCapabilities]; !ok {
			return rpcFail(req.ID, rpcInvalidParams, "params._meta."+metaCapabilities+" is required")
		}
	}
	s.structured = modern || s.legacyStructured

	result, fail := s.dispatch(ctx, &req, modern)
	if fail != nil {
		return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: fail}
	}
	if modern {
		result["resultType"] = "complete"
		result["_meta"] = map[string]any{metaServerInfo: s.serverInfo()}
	}
	return rpcOK(req.ID, result)
}

func (s *mcpServer) serverInfo() map[string]any {
	return map[string]any{"name": "envfront", "version": Version}
}

func (s *mcpServer) dispatch(ctx context.Context, req *rpcRequest, modern bool) (map[string]any, *rpcError) {
	capabilities := map[string]any{"tools": map[string]any{}}
	switch req.Method {
	case "initialize":
		if modern {
			break // not a method of the per-request revisions
		}
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		version := mcpLegacy[0]
		if slices.Contains(mcpLegacy, p.ProtocolVersion) {
			version = p.ProtocolVersion
		}
		s.legacyStructured = version >= mcpStructuredSince
		return map[string]any{
			"protocolVersion": version, "capabilities": capabilities,
			"serverInfo": s.serverInfo(), "instructions": s.instructions(),
		}, nil
	case "server/discover":
		return map[string]any{
			"supportedVersions": slices.Concat(mcpModern, mcpLegacy), "capabilities": capabilities,
			"instructions": s.instructions(), "ttlMs": mcpListTTL, "cacheScope": "public",
		}, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		res := map[string]any{"tools": s.tools()}
		if modern {
			res["ttlMs"], res["cacheScope"] = mcpListTTL, "public"
		}
		return res, nil
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || p.Name == "" {
			return nil, &rpcError{Code: rpcInvalidParams, Message: "tools/call needs a tool name"}
		}
		for _, t := range s.tools() {
			if t.Name == p.Name {
				return t.call(ctx, p.Arguments).fields(), nil
			}
		}
		why := ""
		switch {
		case p.Name == "set" && s.readOnly:
			why = " (this server runs with --read-only)"
		case p.Name == "publish":
			why = " (this server runs without --allow-publish)"
		}
		return nil, &rpcError{Code: rpcInvalidParams, Message: "Unknown tool: " + p.Name + why}
	}
	return nil, &rpcError{Code: rpcMethodNotFound, Message: "method not found: " + req.Method}
}

func (s *mcpServer) instructions() string {
	b := &strings.Builder{}
	b.WriteString(`envfront delivers a frontend's environment values at runtime instead of baking them into the build. Values are published as releases signed with a key only the developer's team holds; the SDK in the app verifies every release. This server works on the project linked by envfront.json in the working directory, through the local envfront CLI.

- Call "status" first: it says whether the directory is linked, who is logged in and which environments exist.
- "values" is what apps receive now (the latest release, verified). "diff" is what the draft would change.`)
	if !s.readOnly {
		b.WriteString("\n- \"set\" edits the draft only. Nothing reaches an app until a release is published.")
	}
	if s.allowPublish {
		b.WriteString("\n- \"publish\" signs the draft and delivers it to every running app within seconds. Show the developer the diff and get a clear yes before calling it, then pass the draft_digest of that diff: a draft that changed in the meantime is refused, and you show the new diff. Protected environments are refused: the developer runs `envfront publish --env <env>` in a terminal. If the key is locked, ask them to run `envfront unlock`.")
	} else {
		b.WriteString("\n- This server cannot publish. When the draft is ready, ask the developer to run `envfront publish --env <env>` in a terminal.")
	}
	b.WriteString(`
- Never ask for, read or store the key passphrase, the recovery key, a signing key or a token. Never put a secret in a value: every value ships to the browser and is public.
- A result that reports a verification or trust failure (bad_sig, unknown_key, rollback, bad_chain, mismatch, a changed publish_via) is not a glitch. Stop and tell the developer; do not retry or work around it.
- Documentation for agents: https://envfront.app/llms.txt`)
	return b.String()
}

// ---- tools ----

type mcpTool struct {
	Name        string         `json:"name"`
	Title       string         `json:"title"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations"`

	call func(ctx context.Context, args json.RawMessage) mcpResult
}

type mcpContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type mcpResult struct {
	Content           []mcpContent
	StructuredContent any
	IsError           bool
}

func (r mcpResult) fields() map[string]any {
	m := map[string]any{"content": r.Content, "isError": r.IsError}
	if r.StructuredContent != nil {
		m["structuredContent"] = r.StructuredContent
	}
	return m
}

func mcpText(parts ...string) mcpResult {
	res := mcpResult{}
	for _, p := range parts {
		if p != "" {
			res.Content = append(res.Content, mcpContent{Type: "text", Text: p})
		}
	}
	return res
}

func mcpErrorf(format string, args ...any) mcpResult {
	res := mcpText(fmt.Sprintf(format, args...))
	res.IsError = true
	return res
}

func schema(required []string, props map[string]any) map[string]any {
	s := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func hints(readOnly, destructive, idempotent bool) map[string]any {
	// openWorldHint: every tool talks to the envfront API or CDN
	return map[string]any{"readOnlyHint": readOnly, "destructiveHint": destructive, "idempotentHint": idempotent, "openWorldHint": true}
}

type envArgs struct {
	Env string `json:"env"`
}

// decodeArgs is strict: a misspelt argument is an error the model can read and fix.
func decodeArgs(raw json.RawMessage, into any) error {
	if len(bytes.TrimSpace(raw)) == 0 || bytes.Equal(bytes.TrimSpace(raw), rpcNullID) {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return fmt.Errorf("invalid arguments: %w", err)
	}
	return nil
}

func (s *mcpServer) tools() []mcpTool {
	envProp := map[string]any{"type": "string", "description": "Environment slug, such as production or staging. Default: environments.default of envfront.json."}
	onlyEnv := schema(nil, map[string]any{"env": envProp})
	// envCommand builds a tool that runs one read-only CLI command with --env.
	envCommand := func(args ...string) func(context.Context, json.RawMessage) mcpResult {
		return func(ctx context.Context, raw json.RawMessage) mcpResult {
			var in envArgs
			if err := decodeArgs(raw, &in); err != nil {
				return mcpErrorf("%v", err)
			}
			return s.result(s.run(ctx, withEnv(args, in.Env)...))
		}
	}
	tools := []mcpTool{
		{
			Name: "status", Title: "envfront status",
			Description: "Where things stand: whether this directory is linked to a project (envfront.json), who is logged in, the project with its publish mode and signing keys, the environments with their latest release, and what this server may do. Call it first.",
			InputSchema: schema(nil, map[string]any{}), Annotations: hints(true, false, true),
			call: func(ctx context.Context, raw json.RawMessage) mcpResult {
				if err := decodeArgs(raw, &struct{}{}); err != nil {
					return mcpErrorf("%v", err)
				}
				return s.status(ctx)
			},
		},
		{
			Name: "values", Title: "Published values",
			Description: "The values apps receive right now: the latest release of an environment, fetched from the CDN and verified against the publicKeys of envfront.json (signature, project, environment, no rollback). Returns version, hash, expiry and every key with its value.",
			InputSchema: onlyEnv, Annotations: hints(true, false, true),
			call: envCommand("pull", "--format=json"),
		},
		{
			Name: "diff", Title: "Draft vs latest release",
			Description: "What publishing would change: the draft compared with the latest release, as a list of added, removed and changed keys (empty when they are equal), and draft_digest, which names exactly this draft.",
			InputSchema: onlyEnv, Annotations: hints(true, false, true),
			call: envCommand("diff", "--json"),
		},
		{
			Name: "releases", Title: "Release history",
			Description: "Releases of an environment, newest first: version, hash, signing key id, who published, when, expiry.",
			InputSchema: schema(nil, map[string]any{"env": envProp, "limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 100, "description": "Rows to return (default 20)."}}),
			Annotations: hints(true, false, true),
			call: func(ctx context.Context, raw json.RawMessage) mcpResult {
				in := struct {
					envArgs
					Limit int `json:"limit"`
				}{Limit: 20}
				if err := decodeArgs(raw, &in); err != nil {
					return mcpErrorf("%v", err)
				}
				if in.Limit < 1 || in.Limit > 100 {
					return mcpErrorf("limit must be between 1 and 100")
				}
				return s.result(s.run(ctx, withEnv([]string{"releases", "--json", "--limit=" + strconv.Itoa(in.Limit)}, in.Env)...))
			},
		},
		{
			Name: "audit", Title: "Verify the release chain",
			Description: "Downloads the whole release chain of an environment, verifies every signature and every link, and compares the head with the one this machine saw last. A failure means history was rewritten or a release was not signed by a trusted key.",
			InputSchema: onlyEnv, Annotations: hints(true, false, true),
			call: envCommand("audit", "--json"),
		},
	}
	if !s.readOnly {
		tools = append(tools, mcpTool{
			Name: "set", Title: "Edit the draft",
			Description: "Adds, changes or removes single keys of an environment's draft and keeps the rest. It does not publish: apps keep the latest release until a release is published. Returns the draft compared with that release, and its draft_digest. Keys match ^[A-Z][A-Z0-9_]*$. Values are public, they ship to the browser: never store a secret.",
			InputSchema: schema(nil, map[string]any{
				"env":   envProp,
				"set":   map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "Keys to add or change, with their new values."},
				"unset": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Keys to remove."},
			}),
			Annotations: hints(false, true, true),
			call: func(ctx context.Context, raw json.RawMessage) mcpResult {
				var in struct {
					envArgs
					Set   map[string]string `json:"set"`
					Unset []string          `json:"unset"`
				}
				if err := decodeArgs(raw, &in); err != nil {
					return mcpErrorf("%v", err)
				}
				args := withEnv([]string{"set", "--json"}, in.Env)
				for _, k := range in.Unset {
					args = append(args, "--unset="+k)
				}
				args = append(args, "--") // values may start with a dash
				for _, k := range slices.Sorted(mapKeys(in.Set)) {
					args = append(args, k+"="+in.Set[k])
				}
				return s.result(s.run(ctx, args...))
			},
		})
	}
	if s.allowPublish {
		tools = append(tools, mcpTool{
			Name: "publish", Title: "Publish a release",
			Description: "Signs the draft with the developer's key and publishes it as the next release. Every running app applies it within seconds and it cannot be unpublished, only followed by another release. Call it only after the developer has seen the diff and agreed, with the draft_digest of that diff: if the draft changed since, nothing is published. Refused for protected environments and when the draft equals the latest release. Needs an unlocked key (`envfront unlock`).",
			InputSchema: schema([]string{"env", "draft_digest"}, map[string]any{
				"env":          map[string]any{"type": "string", "description": "Environment slug. Required: name it, there is no default here."},
				"draft_digest": map[string]any{"type": "string", "description": "draft_digest from the diff (or set) result the developer approved."},
				"expires_days": map[string]any{"type": "integer", "minimum": 0, "description": "Mark the release stale after this many days (0 or absent: the project default)."},
			}),
			Annotations: hints(false, true, false),
			call: func(ctx context.Context, raw json.RawMessage) mcpResult {
				var in struct {
					envArgs
					DraftDigest string `json:"draft_digest"`
					ExpiresDays int    `json:"expires_days"`
				}
				if err := decodeArgs(raw, &in); err != nil {
					return mcpErrorf("%v", err)
				}
				return s.publish(ctx, in.Env, in.DraftDigest, in.ExpiresDays)
			},
		})
	}
	return tools
}

func withEnv(args []string, env string) []string {
	if env != "" {
		args = append(args, "--env="+env)
	}
	return args
}

func mapKeys(m map[string]string) func(yield func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// run executes one CLI command in-process, with the global flags this server
// was started with, and returns its exit code and captured output.
func (s *mcpServer) run(ctx context.Context, args ...string) (code int, stdout, stderr string) {
	a := s.app
	var out, errb bytes.Buffer
	child := &App{
		In: strings.NewReader(""), Out: &out, Err: &errb,
		Getenv: a.Getenv, Cwd: a.Cwd, HTTP: a.HTTP, Now: a.Now, Sleep: a.Sleep,
		NoPrompt: true,
	}
	global := []string{"--no-color"}
	if a.apiFlag != "" {
		global = append(global, "--api="+a.apiFlag)
	}
	if a.cdnFlag != "" {
		global = append(global, "--cdn="+a.cdnFlag)
	}
	if a.configFlag != "" {
		global = append(global, "--config="+a.configFlag)
	}
	if a.strict {
		global = append(global, "--strict")
	}
	code = RunContext(ctx, append(global, args...), child)
	return code, strings.TrimSpace(out.String()), strings.TrimSpace(errb.String())
}

// result turns a finished command into a tool result: stdout (JSON for most
// commands) first, then whatever the command said on stderr (the "verified
// v3 ..." line, warnings). A failed command is a tool error the model can read.
func (s *mcpServer) result(code int, stdout, stderr string) mcpResult {
	if code != ExitOK {
		msg := stderr
		if msg == "" {
			msg = stdout
		}
		if code == ExitVerification {
			msg += "\n\nThis is a verification or trust failure (exit code 2), not a glitch. Do not retry or work around it: tell the developer."
		}
		return mcpErrorf("%s", msg)
	}
	res := mcpText(stdout, stderr)
	if len(res.Content) == 0 {
		res = mcpText("ok")
	}
	if s.structured && strings.HasPrefix(stdout, "{") && json.Valid([]byte(stdout)) {
		res.StructuredContent = json.RawMessage(stdout)
	}
	return res
}

func (s *mcpServer) jsonResult(v any) mcpResult {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false) // the text is read by a model: keep < and > as they are
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return mcpErrorf("%v", err)
	}
	return s.result(ExitOK, strings.TrimSpace(b.String()), "")
}

// section runs a --json command for status: its JSON, or {"error": ...} so one
// failing part (not logged in, say) does not hide the others.
func (s *mcpServer) section(ctx context.Context, args ...string) any {
	code, stdout, stderr := s.run(ctx, append(args, "--json")...)
	if code == ExitOK && json.Valid([]byte(stdout)) {
		return json.RawMessage(stdout)
	}
	if stderr == "" {
		stderr = stdout
	}
	return map[string]any{"error": stderr}
}

func (s *mcpServer) status(ctx context.Context) mcpResult {
	a := s.app
	out := map[string]any{
		"server": map[string]any{"version": Version, "can_edit_draft": !s.readOnly, "can_publish": s.allowPublish},
	}
	cfg, err := a.loadConfigOpt()
	switch {
	case err != nil:
		out["config"] = map[string]any{"error": err.Error()}
		cfg = nil
	case cfg == nil:
		out["config"] = map[string]any{"found": false, "hint": "No envfront.json in this directory or its parents. `envfront init` links an existing project; `envfront project create --org <org> --name <name> --init` creates one. Both are run by the developer in a terminal."}
	default:
		out["config"] = map[string]any{
			"found": true, "path": cfg.Path, "project_id": cfg.ProjectID, "default_env": cfg.DefaultEnv(),
			"public_keys": len(cfg.PublicKeys), "publish_via": cfg.PublishVia, "api": a.apiURL(cfg), "cdn": a.cdnURL(cfg),
		}
	}
	out["account"] = s.section(ctx, "whoami")
	if cfg != nil {
		out["project"] = s.section(ctx, "project", "show")
		out["environments"] = s.section(ctx, "env", "list")
	}
	if s.allowPublish {
		unlocked := false
		if st, err := a.store(); err == nil {
			_, err := keystore.LoadUnlocked(st, a.apiURL(cfg))
			unlocked = err == nil
		}
		fromEnv := a.Getenv("ENVFRONT_SIGNING_KEY") != "" || a.Getenv("ENVFRONT_PASSPHRASE") != ""
		sign := map[string]any{"key_unlocked": unlocked, "key_from_environment": fromEnv}
		if !unlocked && !fromEnv {
			sign["hint"] = "publish will fail until the developer runs `envfront unlock` in a terminal"
		}
		out["signing"] = sign
	}
	return s.jsonResult(out)
}

// publish is `envfront publish -y` with what a terminal would have settled
// answered up front: a protected environment needs a person, a draft that
// changes nothing is not worth a release, and the draft must still be the one
// the developer was shown (draft_digest), whoever touched it since.
func (s *mcpServer) publish(ctx context.Context, env, digest string, expiresDays int) mcpResult {
	if env == "" {
		return mcpErrorf("env is required: name the environment to publish")
	}
	if digest == "" {
		return mcpErrorf("draft_digest is required: call diff, show the developer the changes, and pass the draft_digest of that result")
	}
	if expiresDays < 0 {
		return mcpErrorf("expires_days must not be negative")
	}
	code, stdout, stderr := s.run(ctx, "env", "show", "--json", "--", env)
	if code != ExitOK {
		return s.result(code, stdout, stderr)
	}
	var e api.Env
	if err := json.Unmarshal([]byte(stdout), &e); err != nil {
		return mcpErrorf("env show: %v", err)
	}
	if e.Protected {
		return mcpErrorf("%s is a protected environment: publishing it takes a person. Ask the developer to review `envfront diff --env %s` and run `envfront publish --env %s` in a terminal.", env, env, env)
	}
	code, stdout, stderr = s.run(ctx, "diff", "--json", "--env="+env)
	if code != ExitOK {
		return s.result(code, stdout, stderr)
	}
	var d struct {
		DraftDigest string          `json:"draft_digest"`
		Changes     json.RawMessage `json:"changes"`
	}
	if err := json.Unmarshal([]byte(stdout), &d); err != nil {
		return mcpErrorf("diff: %v", err)
	}
	if d.DraftDigest != digest {
		return mcpErrorf("the draft of %s is not the one that was reviewed (it is %s now): nothing was published. Call diff again and show the developer the changes.", env, d.DraftDigest)
	}
	var changes []json.RawMessage
	_ = json.Unmarshal(d.Changes, &changes)
	if len(changes) == 0 && e.LatestVersion > 0 {
		return mcpErrorf("nothing to publish: the draft of %s equals v%d", env, e.LatestVersion)
	}
	args := []string{"publish", "--json", "-y", "--env=" + env, "--expect-draft=" + digest}
	if expiresDays > 0 {
		args = append(args, "--expires-days="+strconv.Itoa(expiresDays))
	}
	code, stdout, stderr = s.run(ctx, args...)
	if code != ExitOK {
		return s.result(code, stdout, stderr)
	}
	res := s.jsonResult(map[string]any{"published": json.RawMessage(stdout), "changes": changes})
	if stderr != "" {
		res.Content = append(res.Content, mcpContent{Type: "text", Text: stderr})
	}
	return res
}

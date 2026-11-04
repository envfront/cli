// Package api is the HTTP client for the feenv management API and the public
// delivery (CDN) endpoints. It follows frontend-env-plan/10-api-contract.md.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/feenv/frontend-env/backend/pkg/bundle"
)

// Error is a management API error response.
type Error struct {
	Status  int
	Code    string
	Message string
}

func (e *Error) Error() string {
	if e.Code != "" {
		if e.Message != "" {
			return fmt.Sprintf("%s: %s (HTTP %d)", e.Code, e.Message, e.Status)
		}
		return fmt.Sprintf("%s (HTTP %d)", e.Code, e.Status)
	}
	return fmt.Sprintf("HTTP %d", e.Status)
}

// IsStatus reports whether err is an *Error with the given status.
func IsStatus(err error, status int) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == status
}

// IsCode reports whether err is an *Error with the given code.
func IsCode(err error, code string) bool {
	var e *Error
	return errors.As(err, &e) && e.Code == code
}

// Client talks to the management API.
type Client struct {
	BaseURL   string
	Token     string
	HTTP      *http.Client
	UserAgent string
}

// New builds a client. token may be empty for unauthenticated calls.
func New(baseURL, token string, hc *http.Client) *Client {
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), Token: token, HTTP: hc, UserAgent: "feenv-cli"}
}

// Do performs a JSON request. in may be nil; out may be nil.
func (c *Client) Do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.UserAgent)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		return parseError(resp.StatusCode, raw)
	}
	if out == nil || resp.StatusCode == http.StatusNoContent || len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("%s %s: decode response: %w", method, path, err)
	}
	return nil
}

func parseError(status int, raw []byte) error {
	var env struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(raw, &env)
	e := &Error{Status: status, Code: env.Error.Code, Message: env.Error.Message}
	if e.Code == "" && len(raw) > 0 && len(raw) < 200 {
		e.Message = strings.TrimSpace(string(raw))
	}
	return e
}

func (c *Client) Get(ctx context.Context, path string, out any) error {
	return c.Do(ctx, http.MethodGet, path, nil, out)
}
func (c *Client) Post(ctx context.Context, path string, in, out any) error {
	return c.Do(ctx, http.MethodPost, path, in, out)
}
func (c *Client) Put(ctx context.Context, path string, in, out any) error {
	return c.Do(ctx, http.MethodPut, path, in, out)
}
func (c *Client) Patch(ctx context.Context, path string, in, out any) error {
	return c.Do(ctx, http.MethodPatch, path, in, out)
}
func (c *Client) Delete(ctx context.Context, path string) error {
	return c.Do(ctx, http.MethodDelete, path, nil, nil)
}

// ---- Auth ----

var (
	ErrDevicePending = errors.New("authorization_pending")
	ErrDeviceExpired = errors.New("device_code_expired")
)

func (c *Client) DeviceStart(ctx context.Context) (*DeviceStart, error) {
	var out DeviceStart
	if err := c.Post(ctx, "/v1/auth/device", struct{}{}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DevicePoll returns ErrDevicePending (428) or ErrDeviceExpired (410).
func (c *Client) DevicePoll(ctx context.Context, deviceCode string) (*DevicePoll, error) {
	var out DevicePoll
	err := c.Post(ctx, "/v1/auth/device/poll", map[string]string{"device_code": deviceCode}, &out)
	if err != nil {
		if IsStatus(err, http.StatusPreconditionRequired) {
			return nil, ErrDevicePending
		}
		if IsStatus(err, http.StatusGone) {
			return nil, ErrDeviceExpired
		}
		return nil, err
	}
	return &out, nil
}

func (c *Client) Me(ctx context.Context) (*Me, error) {
	var out Me
	if err := c.Get(ctx, "/v1/me", &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UserKey returns nil, nil when the user has no key yet (404).
func (c *Client) UserKey(ctx context.Context) (*UserKeyBlob, error) {
	var out UserKeyBlob
	if err := c.Get(ctx, "/v1/me/user-key", &out); err != nil {
		if IsStatus(err, http.StatusNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return &out, nil
}

func (c *Client) PutUserKey(ctx context.Context, blob *UserKeyBlob) error {
	return c.Put(ctx, "/v1/me/user-key", blob, nil)
}

func (c *Client) UserPubKey(ctx context.Context, userID string) (string, error) {
	var out struct {
		UserID string `json:"user_id"`
		Pub    string `json:"pub"`
	}
	if err := c.Get(ctx, "/v1/users/"+url.PathEscape(userID)+"/pubkey", &out); err != nil {
		return "", err
	}
	return out.Pub, nil
}

// ---- Org / Team / Members ----

func (c *Client) Orgs(ctx context.Context) ([]Org, error) {
	var out struct {
		Items []Org `json:"items"`
	}
	return out.Items, c.Get(ctx, "/v1/orgs", &out)
}

func (c *Client) Teams(ctx context.Context, org string) ([]Team, error) {
	var out struct {
		Items []Team `json:"items"`
	}
	return out.Items, c.Get(ctx, "/v1/orgs/"+url.PathEscape(org)+"/teams", &out)
}

func (c *Client) Members(ctx context.Context, org string) ([]Member, error) {
	var out struct {
		Items []Member `json:"items"`
	}
	return out.Items, c.Get(ctx, "/v1/orgs/"+url.PathEscape(org)+"/members", &out)
}

// ---- Projects / Keys / Grants ----

func (c *Client) Projects(ctx context.Context, org, team string) ([]Project, error) {
	var out struct {
		Items []Project `json:"items"`
	}
	return out.Items, c.Get(ctx, "/v1/orgs/"+url.PathEscape(org)+"/teams/"+url.PathEscape(team)+"/projects", &out)
}

func (c *Client) Project(ctx context.Context, pid string) (*Project, error) {
	var out Project
	if err := c.Get(ctx, "/v1/projects/"+url.PathEscape(pid), &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) PatchProject(ctx context.Context, pid string, patch map[string]any) (*Project, error) {
	var out Project
	if err := c.Patch(ctx, "/v1/projects/"+url.PathEscape(pid), patch, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) AddKey(ctx context.Context, pid string, in AddKeyRequest) (*Project, error) {
	var out Project
	if err := c.Post(ctx, "/v1/projects/"+url.PathEscape(pid)+"/keys", in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) Grants(ctx context.Context, pid string) ([]Grant, error) {
	var out struct {
		Items []Grant `json:"items"`
	}
	return out.Items, c.Get(ctx, "/v1/projects/"+url.PathEscape(pid)+"/grants", &out)
}

// GrantsByKid lists grants of one signing key (server filter ?kid=).
func (c *Client) GrantsByKid(ctx context.Context, pid, kid string) ([]Grant, error) {
	var out struct {
		Items []Grant `json:"items"`
	}
	err := c.Get(ctx, "/v1/projects/"+url.PathEscape(pid)+"/grants?kid="+url.QueryEscape(kid), &out)
	if err != nil {
		return nil, err
	}
	// Defensive client-side filter in case the server ignores ?kid=.
	items := out.Items[:0]
	for _, g := range out.Items {
		if g.Kid == kid {
			items = append(items, g)
		}
	}
	return items, nil
}

// RetireKey marks a signing key retired. The server refuses the active key (409 key_active).
func (c *Client) RetireKey(ctx context.Context, pid, kid string) (*Project, error) {
	var out Project
	if err := c.Patch(ctx, "/v1/projects/"+url.PathEscape(pid)+"/keys/"+url.PathEscape(kid), map[string]string{"status": "retired"}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) MyGrants(ctx context.Context, pid string) ([]MyGrant, error) {
	var out struct {
		Items []MyGrant `json:"items"`
	}
	return out.Items, c.Get(ctx, "/v1/projects/"+url.PathEscape(pid)+"/grants/me", &out)
}

func (c *Client) CreateGrant(ctx context.Context, pid string, in CreateGrantRequest) (*Grant, error) {
	var out Grant
	if err := c.Post(ctx, "/v1/projects/"+url.PathEscape(pid)+"/grants", in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) DeleteGrant(ctx context.Context, pid, grantID string) error {
	return c.Delete(ctx, "/v1/projects/"+url.PathEscape(pid)+"/grants/"+url.PathEscape(grantID))
}

// ---- Envs / Draft / Releases ----

func envPath(pid, env string) string {
	return "/v1/projects/" + url.PathEscape(pid) + "/envs/" + url.PathEscape(env)
}

func (c *Client) Envs(ctx context.Context, pid string) ([]Env, error) {
	var out struct {
		Items []Env `json:"items"`
	}
	return out.Items, c.Get(ctx, "/v1/projects/"+url.PathEscape(pid)+"/envs", &out)
}

// Env fetches one environment by slug (M2 single GET); on 404 it falls back
// to listing so older servers keep working.
func (c *Client) Env(ctx context.Context, pid, slug string) (*Env, error) {
	var out Env
	err := c.Get(ctx, envPath(pid, slug), &out)
	if err == nil {
		return &out, nil
	}
	if !IsStatus(err, http.StatusNotFound) {
		return nil, err
	}
	envs, err := c.Envs(ctx, pid)
	if err != nil {
		return nil, err
	}
	for i := range envs {
		if envs[i].Slug == slug {
			return &envs[i], nil
		}
	}
	return nil, &Error{Status: 404, Code: "env_not_found", Message: fmt.Sprintf("environment %q not found in project %s", slug, pid)}
}

func (c *Client) CreateEnv(ctx context.Context, pid string, in map[string]any) (*Env, error) {
	var out Env
	if err := c.Post(ctx, "/v1/projects/"+url.PathEscape(pid)+"/envs", in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) Draft(ctx context.Context, pid, env string) (*Draft, error) {
	var out Draft
	if err := c.Get(ctx, envPath(pid, env)+"/draft", &out); err != nil {
		return nil, err
	}
	if out.Values == nil {
		out.Values = map[string]string{}
	}
	return &out, nil
}

func (c *Client) PutDraft(ctx context.Context, pid, env string, values map[string]string, baseVersion int64) (*Draft, error) {
	var out Draft
	in := map[string]any{"values": values, "base_version": baseVersion}
	if err := c.Put(ctx, envPath(pid, env)+"/draft", in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) Releases(ctx context.Context, pid, env, cursor string, limit int) (*ReleasePage, error) {
	q := url.Values{}
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	if limit > 0 {
		q.Set("limit", fmt.Sprint(limit))
	}
	p := envPath(pid, env) + "/releases"
	if len(q) > 0 {
		p += "?" + q.Encode()
	}
	var out ReleasePage
	if err := c.Get(ctx, p, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) Release(ctx context.Context, pid, env string, version int64) (*Release, error) {
	var out Release
	if err := c.Get(ctx, fmt.Sprintf("%s/releases/%d", envPath(pid, env), version), &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) PostRelease(ctx context.Context, pid, env string, e bundle.Envelope) (*Release, error) {
	var out Release
	if err := c.Post(ctx, envPath(pid, env)+"/releases", e, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ---- Webhooks ----

func webhookPath(pid string) string { return "/v1/projects/" + url.PathEscape(pid) + "/webhooks" }

func (c *Client) Webhooks(ctx context.Context, pid string) ([]Webhook, error) {
	var out struct {
		Items []Webhook `json:"items"`
	}
	return out.Items, c.Get(ctx, webhookPath(pid), &out)
}

func (c *Client) CreateWebhook(ctx context.Context, pid string, in map[string]any) (*WebhookCreated, error) {
	var out WebhookCreated
	if err := c.Post(ctx, webhookPath(pid), in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) PatchWebhook(ctx context.Context, pid, id string, in map[string]any) (*Webhook, error) {
	var out Webhook
	if err := c.Patch(ctx, webhookPath(pid)+"/"+url.PathEscape(id), in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) DeleteWebhook(ctx context.Context, pid, id string) error {
	return c.Delete(ctx, webhookPath(pid)+"/"+url.PathEscape(id))
}

func (c *Client) TestWebhook(ctx context.Context, pid, id string) (*Delivery, error) {
	var out Delivery
	if err := c.Post(ctx, webhookPath(pid)+"/"+url.PathEscape(id)+"/test", struct{}{}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) WebhookDeliveries(ctx context.Context, pid, id string) ([]Delivery, error) {
	var out struct {
		Items []Delivery `json:"items"`
	}
	return out.Items, c.Get(ctx, webhookPath(pid)+"/"+url.PathEscape(id)+"/deliveries", &out)
}

// ---- User tokens ----

func (c *Client) MyTokens(ctx context.Context) ([]Token, error) {
	var out struct {
		Items []Token `json:"items"`
	}
	return out.Items, c.Get(ctx, "/v1/me/tokens", &out)
}

func (c *Client) RevokeMyToken(ctx context.Context, id string) error {
	return c.Delete(ctx, "/v1/me/tokens/"+url.PathEscape(id))
}

// ---- Delivery (public CDN) ----

// CDN reads public delivery endpoints. No auth.
type CDN struct {
	BaseURL string
	HTTP    *http.Client
}

func NewCDN(baseURL string, hc *http.Client) *CDN {
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	return &CDN{BaseURL: strings.TrimRight(baseURL, "/"), HTTP: hc}
}

func (c *CDN) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "feenv-cli")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("GET %s: %w", path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		return parseError(resp.StatusCode, raw)
	}
	return json.Unmarshal(raw, out)
}

func (c *CDN) Latest(ctx context.Context, pid, env string) (*bundle.Envelope, error) {
	var out bundle.Envelope
	if err := c.get(ctx, "/v1/p/"+url.PathEscape(pid)+"/"+url.PathEscape(env)+"/latest", &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *CDN) ReleaseVersion(ctx context.Context, pid, env string, version int64) (*bundle.Envelope, error) {
	var out bundle.Envelope
	if err := c.get(ctx, fmt.Sprintf("/v1/p/%s/%s/releases/%d", url.PathEscape(pid), url.PathEscape(env), version), &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ChainPage is one page of the chain endpoint.
type ChainPage struct {
	Items    []bundle.ChainItem `json:"items"`
	NextFrom *int64             `json:"next_from"`
}

func (c *CDN) Chain(ctx context.Context, pid, env string, from int64, limit int) (*ChainPage, error) {
	var out ChainPage
	p := fmt.Sprintf("/v1/p/%s/%s/chain?from=%d&limit=%d", url.PathEscape(pid), url.PathEscape(env), from, limit)
	if err := c.get(ctx, p, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// FullChain pages through the whole chain.
func (c *CDN) FullChain(ctx context.Context, pid, env string) ([]bundle.ChainItem, error) {
	var all []bundle.ChainItem
	from := int64(1)
	for {
		page, err := c.Chain(ctx, pid, env, from, 500)
		if err != nil {
			return nil, err
		}
		all = append(all, page.Items...)
		if page.NextFrom == nil || *page.NextFrom <= from || len(page.Items) == 0 {
			break
		}
		from = *page.NextFrom
	}
	return all, nil
}

// ---- M3: orgs, billing, usage, audit export, project create ----

func (c *Client) Org(ctx context.Context, org string) (*OrgDetail, error) {
	var out OrgDetail
	if err := c.Get(ctx, "/v1/orgs/"+url.PathEscape(org), &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) Billing(ctx context.Context, org string) (*Billing, error) {
	var out Billing
	if err := c.Get(ctx, "/v1/orgs/"+url.PathEscape(org)+"/billing", &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Usage returns daily counters between from and to (YYYY-MM-DD, inclusive).
func (c *Client) Usage(ctx context.Context, org, from, to string) (*UsagePage, error) {
	q := url.Values{}
	if from != "" {
		q.Set("from", from)
	}
	if to != "" {
		q.Set("to", to)
	}
	p := "/v1/orgs/" + url.PathEscape(org) + "/usage"
	if len(q) > 0 {
		p += "?" + q.Encode()
	}
	var out UsagePage
	if err := c.Get(ctx, p, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) CreateProject(ctx context.Context, org, team string, in CreateProjectRequest) (*Project, error) {
	var out Project
	p := "/v1/orgs/" + url.PathEscape(org) + "/teams/" + url.PathEscape(team) + "/projects"
	if err := c.Post(ctx, p, in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AuditExport streams GET /v1/orgs/{org}/audit/export into w and returns
// the number of bytes written. format is "csv" or "jsonl".
func (c *Client) AuditExport(ctx context.Context, org, from, to, format string, w io.Writer) (int64, error) {
	q := url.Values{"format": {format}}
	if from != "" {
		q.Set("from", from)
	}
	if to != "" {
		q.Set("to", to)
	}
	p := "/v1/orgs/" + url.PathEscape(org) + "/audit/export?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+p, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", c.UserAgent)
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, fmt.Errorf("GET %s: %w", p, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		return 0, parseError(resp.StatusCode, raw)
	}
	return io.Copy(w, resp.Body)
}

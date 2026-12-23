// Package cli wires cobra commands to the internal packages. Everything is
// injected through App so tests can run commands against httptest servers.
package cli

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/envfront/bundle"
	"github.com/envfront/bundle/keys"
	"github.com/envfront/cli/internal/api"
	"github.com/envfront/cli/internal/audit"
	"github.com/envfront/cli/internal/config"
	"github.com/envfront/cli/internal/keystore"
	"github.com/envfront/cli/internal/publish"
	"github.com/envfront/cli/internal/ui"
	"github.com/spf13/cobra"
)

// Version is set by goreleaser.
var Version = "dev"

// Exit codes.
const (
	ExitOK           = 0
	ExitError        = 1
	ExitVerification = 2
)

// App holds injected dependencies.
type App struct {
	warnedInsecure map[string]bool
	In             io.Reader
	Out            io.Writer
	Err            io.Writer
	Getenv         func(string) string
	Cwd            string
	HTTP           *http.Client
	Now            func() time.Time
	Sleep          func(time.Duration)

	UI *ui.UI

	// NoPrompt makes a command fail where it would ask on the terminal. Set for
	// commands the MCP server runs: nothing may be asked through the model.
	NoPrompt bool

	// global flags
	apiFlag    string
	cdnFlag    string
	configFlag string
	jsonOut    bool
	noColor    bool
	strict     bool
}

// DefaultApp uses real stdio and environment.
func DefaultApp() *App {
	cwd, _ := os.Getwd()
	return &App{
		In: os.Stdin, Out: os.Stdout, Err: os.Stderr,
		Getenv: os.Getenv, Cwd: cwd,
		HTTP: &http.Client{Timeout: 60 * time.Second},
		Now:  time.Now, Sleep: time.Sleep,
	}
}

type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }
func (e *exitError) Unwrap() error { return e.err }

func verificationErr(err error) error { return &exitError{code: ExitVerification, err: err} }

// Run executes args and returns the process exit code.
func Run(args []string, a *App) int { return RunContext(context.Background(), args, a) }

// RunContext is Run with a context for the command (cmd.Context()).
func RunContext(ctx context.Context, args []string, a *App) int {
	if a.UI == nil {
		a.UI = ui.New(a.In, a.Out, a.Err)
	}
	if a.Now == nil {
		a.Now = time.Now
	}
	if a.Sleep == nil {
		a.Sleep = time.Sleep
	}
	if a.HTTP == nil {
		a.HTTP = &http.Client{Timeout: 60 * time.Second}
	}
	root := a.Root()
	root.SetArgs(args)
	root.SetIn(a.In)
	root.SetOut(a.Out)
	root.SetErr(a.Err)
	err := root.ExecuteContext(ctx)
	if err == nil {
		return ExitOK
	}
	code := ExitError
	var ee *exitError
	if errors.As(err, &ee) {
		code = ee.code
	} else if audit.IsVerificationError(err) {
		code = ExitVerification
	}
	fmt.Fprintf(a.Err, "error: %v\n", err)
	if h := hint(err); h != "" {
		fmt.Fprintf(a.Err, "hint: %s\n", h)
	}
	return code
}

// hint maps well-known API error codes to a next step.
func hint(err error) string {
	switch {
	case api.IsCode(err, "cli_only"):
		return "project is in CLI-only mode: this needs a PAT (envfront login); browser sessions are refused"
	case api.IsCode(err, "session_required"):
		return "this change needs a browser session (dashboard); tokens are not allowed to make it"
	case api.IsCode(err, "org_2fa_required"):
		return "turn on two-factor authentication for your account in the dashboard (Account → Two-factor authentication); this token then works again"
	case api.IsCode(err, "key_active"):
		return "that is the active signing key; activate another key first (envfront key rotate --activate)"
	case api.IsCode(err, "draft_conflict"):
		return "someone updated the draft meanwhile; re-run the command"
	case api.IsCode(err, "plan_limit"):
		return "plan limit reached: upgrade the org in the dashboard (Billing) or remove unused resources"
	case api.IsCode(err, "insufficient_role"):
		return "your role or token scope is too low: admin actions need team admin (or org admin) and a token with scope admin (envfront login tokens have it; org tokens need scopes read,write,publish,admin)"
	case api.IsCode(err, "billing_read_only"):
		return "the org is read-only until its billing is fixed (dashboard → Billing)"
	}
	return ""
}

// Root builds the command tree.
func (a *App) Root() *cobra.Command {
	root := &cobra.Command{
		Use:           "envfront",
		Short:         "envfront: signed runtime env for frontends",
		Long:          "envfront signs your frontend env with a key only your team holds and delivers it at runtime.\nDocs: https://envfront.app/docs",
		Version:       Version,
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRun: func(cmd *cobra.Command, args []string) {
			a.UI.NoColor = a.noColor || a.Getenv("NO_COLOR") != ""
		},
	}
	pf := root.PersistentFlags()
	pf.StringVar(&a.apiFlag, "api", "", "management API URL (env ENVFRONT_API_URL)")
	pf.StringVar(&a.cdnFlag, "cdn", "", "delivery URL (env ENVFRONT_CDN_URL)")
	pf.StringVar(&a.configFlag, "config", "", "path to envfront.json (default: search upward)")
	pf.BoolVar(&a.jsonOut, "json", false, "machine-readable output")
	pf.BoolVar(&a.noColor, "no-color", false, "disable colors")
	strictDefault := a.Getenv != nil && a.Getenv("CI") == "true"
	pf.BoolVar(&a.strict, "strict", strictDefault, "exit 2 on trust warnings such as a changed publish_via (default: true when CI=true)")

	root.AddCommand(
		a.cmdLogin(), a.cmdWhoami(), a.cmdInit(),
		a.cmdKey(), a.cmdUnlock(), a.cmdLock(),
		a.cmdPull(), a.cmdPush(), a.cmdSet(), a.cmdDiff(), a.cmdPublish(),
		a.cmdVerify(), a.cmdAudit(), a.cmdRun(), a.cmdReleases(),
		a.cmdProject(), a.cmdEnvs(), a.cmdGrant(), a.cmdWebhook(), a.cmdToken(), a.cmdVerifyWebhook(),
		a.cmdOrg(), a.cmdTeam(), a.cmdMember(), a.cmdUsage(), a.cmdAuditLog(),
		a.cmdMCP(),
	)
	return root
}

// project fetches a project and checks it against envfront.json trust settings.
func (a *App) project(ctx context.Context, c *api.Client, cfg *config.Config, pid string) (*api.Project, error) {
	proj, err := c.Project(ctx, pid)
	if err != nil {
		return nil, err
	}
	if err := a.checkPublishVia(cfg, proj); err != nil {
		return nil, err
	}
	return proj, nil
}

// checkPublishVia warns (or fails under --strict) when the server's
// publish_via differs from what envfront.json recorded at init time.
func (a *App) checkPublishVia(cfg *config.Config, proj *api.Project) error {
	if cfg == nil || cfg.PublishVia == "" || cfg.ProjectID != proj.ID || proj.PublishVia == cfg.PublishVia {
		return nil
	}
	msg := fmt.Sprintf("publish_via changed on server (expected %s, got %s)", cfg.PublishVia, proj.PublishVia)
	if a.strict {
		return verificationErr(fmt.Errorf("%w: %s", bundle.ErrMismatch, msg))
	}
	fmt.Fprintf(a.Err, "%s %s\n", a.UI.Red("WARNING:"), a.UI.Red(msg))
	fmt.Fprintln(a.Err, a.UI.Red("         If you did not change this in the dashboard, treat it as an incident: rotate the key (`envfront key rotate`) and set publish_via back to cli."))
	return nil
}

// ---- helpers ----

func (a *App) loadConfig() (*config.Config, error) {
	if a.configFlag != "" {
		return config.Load(a.configFlag)
	}
	return config.Find(a.Cwd)
}

// loadConfigOpt returns nil, nil when not found.
func (a *App) loadConfigOpt() (*config.Config, error) {
	cfg, err := a.loadConfig()
	if errors.Is(err, config.ErrNotFound) {
		return nil, nil
	}
	return cfg, err
}

func (a *App) apiURL(cfg *config.Config) string {
	if a.apiFlag != "" {
		return a.apiFlag
	}
	if v := a.Getenv("ENVFRONT_API_URL"); v != "" {
		return v
	}
	if cfg != nil && cfg.BaseURL != "" {
		return cfg.BaseURL
	}
	return config.DefaultAPIURL
}

func (a *App) cdnURL(cfg *config.Config) string {
	if a.cdnFlag != "" {
		return a.cdnFlag
	}
	if v := a.Getenv("ENVFRONT_CDN_URL"); v != "" {
		return v
	}
	if cfg != nil && cfg.CDNURL != "" {
		return cfg.CDNURL
	}
	return config.DefaultCDNURL
}

func (a *App) store() (keystore.Store, error) {
	return keystore.Open(a.Getenv, a.Err)
}

func (a *App) home() (string, error) { return keystore.Home(a.Getenv) }

func (a *App) token(apiURL string) (string, error) {
	if t := a.Getenv("ENVFRONT_TOKEN"); t != "" {
		return t, nil
	}
	st, err := a.store()
	if err != nil {
		return "", err
	}
	t, err := keystore.LoadToken(st, apiURL)
	if err != nil {
		return "", errors.New("not logged in: run `envfront login` or set ENVFRONT_TOKEN")
	}
	return t, nil
}

// warnInsecure prints one warning per process when a management/delivery URL
// uses plain http to a non-loopback host: the PAT and env values would travel
// in clear text.
func (a *App) warnInsecure(kind, u string) {
	if !insecureURL(u) {
		return
	}
	if a.warnedInsecure == nil {
		a.warnedInsecure = map[string]bool{}
	}
	if a.warnedInsecure[u] {
		return
	}
	a.warnedInsecure[u] = true
	fmt.Fprintf(a.Err, "%s %s URL %s uses plain http to a non-local host; tokens and values are sent unencrypted. Use https.\n", a.UI.Yellow("warning:"), kind, u)
}

func (a *App) client(cfg *config.Config) (*api.Client, string, error) {
	u := a.apiURL(cfg)
	a.warnInsecure("API", u)
	t, err := a.token(u)
	if err != nil {
		return nil, u, err
	}
	return api.New(u, t, a.HTTP), u, nil
}

func (a *App) cdn(cfg *config.Config) *api.CDN {
	u := a.cdnURL(cfg)
	a.warnInsecure("delivery", u)
	return api.NewCDN(u, a.HTTP)
}

func (a *App) envSlug(cfg *config.Config, flag string) string {
	if flag != "" {
		return flag
	}
	return cfg.DefaultEnv()
}

func (a *App) printJSON(v any) error {
	enc := json.NewEncoder(a.Out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// userKey returns the decrypted X25519 private key, from the unlock cache or
// by prompting for the passphrase (ENVFRONT_PASSPHRASE for non-interactive use).
func (a *App) userKey(ctx context.Context, c *api.Client, apiURL string, forcePrompt bool) ([]byte, error) {
	st, err := a.store()
	if err != nil {
		return nil, err
	}
	if !forcePrompt {
		if priv, err := keystore.LoadUnlocked(st, apiURL); err == nil {
			return priv, nil
		}
	}
	blob, err := c.UserKey(ctx)
	if err != nil {
		return nil, err
	}
	if blob == nil {
		return nil, errors.New("no user key yet: run `envfront key setup`")
	}
	pass := a.Getenv("ENVFRONT_PASSPHRASE")
	if pass == "" {
		if a.NoPrompt {
			return nil, errors.New("your user key is locked and this session cannot ask for the passphrase: run `envfront unlock` in a terminal, then retry")
		}
		pass, err = a.UI.Password("Key passphrase: ")
		if err != nil {
			return nil, err
		}
	}
	priv, err := keys.DecryptUserKey(*blob, pass)
	if err != nil {
		if errors.Is(err, keys.ErrDecrypt) {
			return nil, errors.New("wrong passphrase")
		}
		return nil, err
	}
	return priv, nil
}

// signer resolves the project signing key for kid: ENVFRONT_SIGNING_KEY first,
// otherwise the caller's grant unwrapped with the user key.
func (a *App) signer(ctx context.Context, c *api.Client, apiURL string, project *api.Project, kid string) (ed25519.PrivateKey, error) {
	if kid == "" {
		kid = project.ActiveKid
	}
	if kid == "" {
		return nil, errors.New("project has no active signing key; run `envfront key gen --activate`")
	}
	key := project.Key(kid)
	if key == nil {
		return nil, fmt.Errorf("kid %s is not registered on project %s", kid, project.ID)
	}
	if key.Status != "active" {
		return nil, fmt.Errorf("kid %s is %s", kid, key.Status)
	}
	if s := a.Getenv("ENVFRONT_SIGNING_KEY"); s != "" {
		priv, err := publish.ParseSigningKey(s)
		if err != nil {
			return nil, fmt.Errorf("ENVFRONT_SIGNING_KEY: %w", err)
		}
		got := bundle.KID(priv.Public().(ed25519.PublicKey))
		if got != kid {
			return nil, fmt.Errorf("ENVFRONT_SIGNING_KEY is %s, but kid %s was requested", got, kid)
		}
		return priv, nil
	}
	userPriv, err := a.userKey(ctx, c, apiURL, false)
	if err != nil {
		return nil, err
	}
	grants, err := c.MyGrants(ctx, project.ID)
	if err != nil {
		return nil, err
	}
	for _, g := range grants {
		if g.Kid != kid {
			continue
		}
		seed, err := keys.Unwrap(g.Wrapped, userPriv)
		if err != nil {
			return nil, fmt.Errorf("unwrap grant for %s: %w", kid, err)
		}
		if len(seed) != ed25519.SeedSize {
			return nil, fmt.Errorf("grant for %s holds %d bytes, expected 32-byte seed", kid, len(seed))
		}
		priv := ed25519.NewKeyFromSeed(seed)
		if got := bundle.KID(priv.Public().(ed25519.PublicKey)); got != kid {
			return nil, fmt.Errorf("grant for %s unwrapped to key %s", kid, got)
		}
		return priv, nil
	}
	return nil, fmt.Errorf("you have no grant for %s on this project; ask a signer to run `envfront key grant <your-email>`", kid)
}

// verified is a fetched-and-verified release.
type verified struct {
	Envelope bundle.Envelope
	Payload  *bundle.Payload
	Raw      []byte
	Hash     string
	Stale    bool
}

// fetchVerified downloads latest from the CDN, verifies it against
// envfront.json public keys, enforces the locally observed head, and records it.
func (a *App) fetchVerified(ctx context.Context, cfg *config.Config, env string) (*verified, error) {
	ks, err := cfg.KeySet()
	if err != nil {
		return nil, err
	}
	envlp, err := a.cdn(cfg).Latest(ctx, cfg.ProjectID, env)
	if err != nil {
		return nil, err
	}
	raw, p, err := bundle.Verify(*envlp, ks)
	if err != nil {
		return nil, verificationErr(err)
	}
	res, err := bundle.Check(p, raw, bundle.CheckOptions{Project: cfg.ProjectID, Env: env, Now: a.Now()})
	if err != nil {
		return nil, verificationErr(err)
	}
	home, err := a.home()
	if err != nil {
		return nil, err
	}
	heads, err := audit.LoadHeads(home)
	if err != nil {
		return nil, err
	}
	h := bundle.Hash(raw)
	if err := heads.Observe(cfg.ProjectID, env, p.Version, h); err != nil {
		return nil, verificationErr(err)
	}
	if err := heads.Save(home); err != nil {
		return nil, err
	}
	if res.Stale {
		fmt.Fprintf(a.Err, "%s release v%d expired at %d\n", a.UI.Yellow("warning:"), p.Version, *p.ExpiresAt)
	}
	return &verified{Envelope: *envlp, Payload: p, Raw: raw, Hash: h, Stale: res.Stale}, nil
}

// staleErr turns a stale (expired) verified release into exit code 2.
func staleErr(v *verified) error {
	if !v.Stale {
		return nil
	}
	return verificationErr(fmt.Errorf("%w: release v%d expired at %d", bundle.ErrStale, v.Payload.Version, *v.Payload.ExpiresAt))
}

func fmtUnix(v *int64) string {
	if v == nil || *v == 0 {
		return "-"
	}
	return time.Unix(*v, 0).UTC().Format(time.RFC3339)
}

func shortHash(h string) string {
	h = strings.TrimPrefix(h, bundle.HashPrefix)
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func decodeB64url(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

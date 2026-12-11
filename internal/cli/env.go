package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"sort"
	"strings"
	"syscall"

	"github.com/envfront/bundle"
	"github.com/envfront/cli/internal/api"
	"github.com/envfront/cli/internal/audit"
	"github.com/envfront/cli/internal/config"
	"github.com/envfront/cli/internal/dotenv"
	"github.com/envfront/cli/internal/publish"
	"github.com/spf13/cobra"
)

// ---- pull ----

func (a *App) cmdPull() *cobra.Command {
	var env, format, out, envFile, prefix string
	var rejectStale bool
	cmd := &cobra.Command{
		Use:   "pull",
		Short: "Download and verify the latest release; print as .env or JSON",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := a.loadConfig()
			if err != nil {
				return err
			}
			env = a.envSlug(cfg, env)
			if envFile != "" {
				out = envFile
			}
			v, err := a.fetchVerified(cmd.Context(), cfg, env)
			if err != nil {
				return err
			}
			if rejectStale {
				if err := staleErr(v); err != nil {
					return err
				}
			}
			var body string
			switch format {
			case "env", "":
				body = dotenv.Serialize(v.Payload.Values, prefix)
			case "json":
				b, _ := json.MarshalIndent(map[string]any{
					"project": v.Payload.Project, "env": v.Payload.Env, "version": v.Payload.Version,
					"hash": v.Hash, "kid": v.Payload.Kid, "issued_at": v.Payload.IssuedAt, "expires_at": v.Payload.ExpiresAt,
					"stale": v.Stale, "values": v.Payload.Values,
				}, "", "  ")
				body = string(b) + "\n"
			default:
				return fmt.Errorf("unknown format %q (env|json)", format)
			}
			fmt.Fprintf(a.Err, "%s v%d %s kid=%s (%d values)\n", a.UI.Green("verified"), v.Payload.Version, shortHash(v.Hash), v.Payload.Kid, len(v.Payload.Values))
			if out != "" {
				if err := writeSecretFile(out, []byte(body)); err != nil {
					return err
				}
				fmt.Fprintf(a.Err, "wrote %s (0600)\n", out)
				return nil
			}
			_, err = fmt.Fprint(a.Out, body)
			return err
		},
	}
	f := cmd.Flags()
	f.StringVar(&env, "env", "", "environment slug (default: envfront.json environments.default)")
	f.StringVar(&format, "format", "env", "env|json")
	f.StringVarP(&out, "out", "o", "", "write to file (e.g. .env.envfront) instead of stdout")
	f.StringVar(&envFile, "env-file", "", "alias of --out")
	f.StringVar(&prefix, "prefix", "", "prefix keys in env output (e.g. VITE_)")
	f.BoolVar(&rejectStale, "reject-stale", false, "exit 2 when the release is past its expires_at")
	return cmd
}

// ---- push ----

func (a *App) cmdPush() *cobra.Command {
	var env, from string
	cmd := &cobra.Command{
		Use:   "push",
		Short: "Update the draft from a .env file (does not publish)",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			cfg, err := a.loadConfig()
			if err != nil {
				return err
			}
			env = a.envSlug(cfg, env)
			values, err := readDotenv(from)
			if err != nil {
				return err
			}
			if err := bundle.ValidateValues(values); err != nil {
				return err
			}
			c, _, err := a.client(cfg)
			if err != nil {
				return err
			}
			cur, err := c.Draft(ctx, cfg.ProjectID, env)
			if err != nil {
				return err
			}
			d, err := c.PutDraft(ctx, cfg.ProjectID, env, values, cur.BaseVersion)
			if err != nil {
				if api.IsCode(err, "draft_conflict") {
					return fmt.Errorf("draft changed on the server since read; re-run push: %w", err)
				}
				return err
			}
			fmt.Fprintf(a.Err, "draft updated: %d values (%s). Publish with `envfront publish --env %s`.\n", len(d.Values), env, env)
			return nil
		},
	}
	cmd.Flags().StringVar(&env, "env", "", "environment slug")
	cmd.Flags().StringVar(&from, "from", ".env", "dotenv file to read")
	return cmd
}

func readDotenv(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	v, err := dotenv.Parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return v, nil
}

// ---- diff ----

type change struct {
	Key  string `json:"key"`
	Kind string `json:"kind"` // added|removed|changed
	Old  string `json:"old"`
	New  string `json:"new"`
}

func diffValues(old, nw map[string]string) []change {
	var out []change
	for k, v := range nw {
		if o, ok := old[k]; !ok {
			out = append(out, change{Key: k, Kind: "added", New: v})
		} else if o != v {
			out = append(out, change{Key: k, Kind: "changed", Old: o, New: v})
		}
	}
	for k, o := range old {
		if _, ok := nw[k]; !ok {
			out = append(out, change{Key: k, Kind: "removed", Old: o})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// draftDigest names one exact set of draft values: sha256 over their JSON
// object (encoding/json writes map keys sorted). `diff` and `set` report it and
// `publish --expect-draft` signs only a draft that still has it, so what gets
// published is what was reviewed.
func draftDigest(values map[string]string) string {
	if values == nil {
		values = map[string]string{}
	}
	b, _ := json.Marshal(values)
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (a *App) printChanges(ch []change) {
	for _, c := range ch {
		switch c.Kind {
		case "added":
			fmt.Fprintln(a.Out, a.UI.Green("+ "+c.Key+"="+dotenv.Quote(c.New)))
		case "removed":
			fmt.Fprintln(a.Out, a.UI.Red("- "+c.Key+"="+dotenv.Quote(c.Old)))
		default:
			fmt.Fprintln(a.Out, a.UI.Yellow("~ "+c.Key+": "+dotenv.Quote(c.Old)+" -> "+dotenv.Quote(c.New)))
		}
	}
}

// latestValues returns the values of the latest release (verified when keys exist).
func (a *App) latestValues(ctx context.Context, c *api.Client, cfg *config.Config, e *api.Env) (map[string]string, error) {
	if e.LatestVersion == 0 {
		return map[string]string{}, nil
	}
	rel, err := c.Release(ctx, cfg.ProjectID, e.Slug, e.LatestVersion)
	if err != nil {
		return nil, err
	}
	if rel.Envelope == nil {
		return nil, errors.New("release response has no envelope")
	}
	if ks, err := cfg.KeySet(); err == nil {
		_, p, err := bundle.Verify(*rel.Envelope, ks)
		if err != nil {
			return nil, verificationErr(err)
		}
		return p.Values, nil
	}
	raw, err := decodeB64url(rel.Envelope.Payload)
	if err != nil {
		return nil, err
	}
	p, err := bundle.ParsePayload(raw)
	if err != nil {
		return nil, err
	}
	fmt.Fprintln(a.Err, a.UI.Yellow("warning: envfront.json has no publicKeys; latest release not verified"))
	return p.Values, nil
}

func (a *App) cmdDiff() *cobra.Command {
	var env string
	cmd := &cobra.Command{
		Use:   "diff",
		Short: "Show draft changes against the latest release",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			cfg, err := a.loadConfig()
			if err != nil {
				return err
			}
			env = a.envSlug(cfg, env)
			c, _, err := a.client(cfg)
			if err != nil {
				return err
			}
			e, err := c.Env(ctx, cfg.ProjectID, env)
			if err != nil {
				return err
			}
			draft, err := c.Draft(ctx, cfg.ProjectID, env)
			if err != nil {
				return err
			}
			old, err := a.latestValues(ctx, c, cfg, e)
			if err != nil {
				return err
			}
			ch := diffValues(old, draft.Values)
			if a.jsonOut {
				return a.printJSON(map[string]any{"env": env, "latest_version": e.LatestVersion, "draft_digest": draftDigest(draft.Values), "changes": ch})
			}
			if len(ch) == 0 {
				fmt.Fprintf(a.Err, "no changes (draft == v%d)\n", e.LatestVersion)
				return nil
			}
			fmt.Fprintf(a.Err, "draft vs v%d:\n", e.LatestVersion)
			a.printChanges(ch)
			return nil
		},
	}
	cmd.Flags().StringVar(&env, "env", "", "environment slug")
	return cmd
}

// ---- publish ----

func (a *App) cmdPublish() *cobra.Command {
	var env, from, kid, expectDraft string
	var yes bool
	var expiresDays int
	cmd := &cobra.Command{
		Use:   "publish",
		Short: "Sign the draft (or a .env file) locally and publish a new release",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if expectDraft != "" && from != "" {
				return errors.New("--expect-draft is about the draft; with --from the file is what gets published")
			}
			cfg, err := a.loadConfig()
			if err != nil {
				return err
			}
			env = a.envSlug(cfg, env)
			c, apiURL, err := a.client(cfg)
			if err != nil {
				return err
			}
			proj, err := a.project(ctx, c, cfg, cfg.ProjectID)
			if err != nil {
				return err
			}
			e, err := c.Env(ctx, cfg.ProjectID, env)
			if err != nil {
				return err
			}
			var values map[string]string
			if from != "" {
				if values, err = readDotenv(from); err != nil {
					return err
				}
			} else {
				d, err := c.Draft(ctx, cfg.ProjectID, env)
				if err != nil {
					return err
				}
				values = d.Values
				if got := draftDigest(values); expectDraft != "" && got != expectDraft {
					return fmt.Errorf("the draft of %s changed since it was reviewed (it is %s now, expected %s): look at `envfront diff --env %s` again", env, got, expectDraft, env)
				}
			}
			if err := bundle.ValidateValues(values); err != nil {
				return err
			}
			if kid == "" {
				kid = proj.ActiveKid
			}
			priv, err := a.signer(ctx, c, apiURL, proj, kid)
			if err != nil {
				return err
			}
			if expiresDays == 0 && proj.Settings.DefaultExpiresDays > 0 {
				expiresDays = proj.Settings.DefaultExpiresDays
			}
			if !yes {
				old, err := a.latestValues(ctx, c, cfg, e)
				if err != nil {
					return err
				}
				ch := diffValues(old, values)
				fmt.Fprintf(a.Err, "publish %s v%d -> v%d (%d values, %d changes) kid=%s\n", env, e.LatestVersion, e.LatestVersion+1, len(values), len(ch), kid)
				a.printChanges(ch)
				if len(ch) == 0 && e.LatestVersion > 0 {
					fmt.Fprintln(a.Err, "no changes vs latest release")
				}
				label := "Publish?"
				if e.Protected {
					label = a.UI.Yellow("Environment is protected.") + " Publish?"
				}
				ok, err := a.UI.Confirm(label)
				if err != nil {
					return err
				}
				if !ok {
					return errors.New("aborted")
				}
			}
			p := publish.BuildPayload(cfg.ProjectID, env, e.LatestVersion, e.LatestHash, kid, values, a.Now(), expiresDays)
			res, err := publish.Publish(ctx, c, cfg.ProjectID, env, priv, p)
			if err != nil {
				return err
			}
			if home, err := a.home(); err == nil {
				if heads, err := audit.LoadHeads(home); err == nil {
					if heads.Observe(cfg.ProjectID, env, res.Release.Version, res.Hash) == nil {
						_ = heads.Save(home)
					}
				}
			}
			if a.jsonOut {
				return a.printJSON(map[string]any{"version": res.Release.Version, "hash": res.Hash, "kid": kid, "env": env, "values": len(values)})
			}
			fmt.Fprintf(a.Out, "%s %s v%d %s kid=%s\n", a.UI.Green("published"), env, res.Release.Version, res.Hash, kid)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&env, "env", "", "environment slug")
	f.StringVar(&from, "from", "", "publish values from this dotenv file instead of the draft")
	f.StringVar(&kid, "kid", "", "signing key id (default: project active key)")
	f.BoolVarP(&yes, "yes", "y", false, "skip confirmation (CI)")
	f.StringVar(&expectDraft, "expect-draft", "", "publish only if the draft still has this digest (draft_digest of `envfront diff --json`)")
	f.IntVar(&expiresDays, "expires-days", 0, "set expires_at N days from now (0 = project default / none)")
	return cmd
}

// ---- verify ----

func (a *App) cmdVerify() *cobra.Command {
	var project, env string
	var noCheck bool
	var pubKeys []string
	cmd := &cobra.Command{
		Use:   "verify <envelope.json>",
		Short: "Verify an envelope file offline against envfront.json public keys",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			b, err := os.ReadFile(args[0])
			if err != nil {
				return err
			}
			var envlp bundle.Envelope
			if err := json.Unmarshal(b, &envlp); err != nil {
				return fmt.Errorf("%s: %w", args[0], err)
			}
			cfg, err := a.loadConfigOpt()
			if err != nil {
				return err
			}
			var ks bundle.KeySet
			if len(pubKeys) > 0 {
				if ks, err = bundle.NewKeySet(pubKeys...); err != nil {
					return err
				}
			} else {
				if cfg == nil {
					return errors.New("no envfront.json found; pass --public-key")
				}
				if ks, err = cfg.KeySet(); err != nil {
					return err
				}
			}
			raw, p, err := bundle.Verify(envlp, ks)
			if err != nil {
				return verificationErr(err)
			}
			h := bundle.Hash(raw)
			if !noCheck {
				if project == "" && cfg != nil {
					project = cfg.ProjectID
				}
				if env == "" && cfg != nil {
					env = cfg.DefaultEnv()
				}
				if project != "" && env != "" {
					if _, err := bundle.Check(p, raw, bundle.CheckOptions{Project: project, Env: env, Now: a.Now()}); err != nil {
						return verificationErr(err)
					}
				}
			}
			if a.jsonOut {
				return a.printJSON(map[string]any{"ok": true, "project": p.Project, "env": p.Env, "version": p.Version, "hash": h, "kid": p.Kid, "values": len(p.Values)})
			}
			fmt.Fprintf(a.Out, "%s %s/%s v%d %s kid=%s (%d values)\n", a.UI.Green("OK"), p.Project, p.Env, p.Version, h, p.Kid, len(p.Values))
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&project, "project", "", "expected project id (default: envfront.json)")
	f.StringVar(&env, "env", "", "expected environment (default: envfront.json)")
	f.BoolVar(&noCheck, "no-check", false, "only check the signature, not project/env/time")
	f.StringArrayVar(&pubKeys, "public-key", nil, "trusted public key (repeatable) instead of envfront.json")
	return cmd
}

// ---- audit ----

func (a *App) cmdAudit() *cobra.Command {
	var env string
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Download the release chain, verify every link and signature, compare with the locally stored head",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := a.loadConfig()
			if err != nil {
				return err
			}
			env = a.envSlug(cfg, env)
			ks, err := cfg.AuditKeySet()
			if err != nil {
				return err
			}
			if n := len(cfg.RetiredPublicKeys); n > 0 {
				fmt.Fprintf(a.Err, "note: %d retired key(s) from envfront.json accepted for historical releases only\n", n)
			}
			home, err := a.home()
			if err != nil {
				return err
			}
			heads, err := audit.LoadHeads(home)
			if err != nil {
				return err
			}
			res, err := audit.Run(cmd.Context(), a.cdn(cfg), cfg.ProjectID, env, ks, heads)
			if err != nil {
				if audit.IsVerificationError(err) {
					return verificationErr(err)
				}
				return err
			}
			if err := heads.Save(home); err != nil {
				return err
			}
			if a.jsonOut {
				return a.printJSON(map[string]any{"ok": true, "env": env, "releases": res.Count, "verified": res.Verified, "pruned": res.Pruned, "head": res.Head, "previous_head": res.Previous})
			}
			fmt.Fprintf(a.Out, "%s %s/%s: %d releases, %d signatures verified, %d pruned; head v%d %s\n", a.UI.Green("OK"), cfg.ProjectID, env, res.Count, res.Verified, res.Pruned, res.Head.Version, shortHash(res.Head.Hash))
			if res.Previous != nil {
				fmt.Fprintf(a.Err, "previous head v%d still present with the same hash\n", res.Previous.Version)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&env, "env", "", "environment slug")
	return cmd
}

// ---- run ----

func (a *App) cmdRun() *cobra.Command {
	var env, prefix string
	var rejectStale bool
	cmd := &cobra.Command{
		Use:   "run [--env ENV] [--prefix VITE_] -- <command> [args...]",
		Short: "Pull + verify, then run a command with the values injected into its environment",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := a.loadConfig()
			if err != nil {
				return err
			}
			env = a.envSlug(cfg, env)
			v, err := a.fetchVerified(cmd.Context(), cfg, env)
			if err != nil {
				return err
			}
			if rejectStale {
				if err := staleErr(v); err != nil {
					return err
				}
			}
			fmt.Fprintf(a.Err, "%s v%d (%d values%s)\n", a.UI.Green("verified"), v.Payload.Version, len(v.Payload.Values), prefixNote(prefix))
			child := exec.Command(args[0], args[1:]...)
			child.Stdin, child.Stdout, child.Stderr = os.Stdin, a.Out, a.Err
			child.Env = append(os.Environ(), "ENVFRONT_VERSION="+fmt.Sprint(v.Payload.Version), "ENVFRONT_HASH="+v.Hash)
			for k, val := range v.Payload.Values {
				child.Env = append(child.Env, prefix+k+"="+val)
			}
			if err := child.Start(); err != nil {
				return err
			}
			sigs := make(chan os.Signal, 4)
			signal.Notify(sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
			defer signal.Stop(sigs)
			done := make(chan error, 1)
			go func() { done <- child.Wait() }()
			for {
				select {
				case s := <-sigs:
					_ = child.Process.Signal(s)
				case err := <-done:
					var ee *exec.ExitError
					if errors.As(err, &ee) {
						return &exitError{code: ee.ExitCode(), err: fmt.Errorf("%s exited with %d", args[0], ee.ExitCode())}
					}
					return err
				}
			}
		},
	}
	cmd.Flags().StringVar(&env, "env", "", "environment slug")
	cmd.Flags().StringVar(&prefix, "prefix", "", "prefix injected keys (e.g. VITE_)")
	cmd.Flags().BoolVar(&rejectStale, "reject-stale", false, "exit 2 when the release is past its expires_at")
	return cmd
}

func prefixNote(p string) string {
	if p == "" {
		return ""
	}
	return ", prefix " + p
}

// ---- releases ----

func (a *App) cmdReleases() *cobra.Command {
	var env string
	var limit int
	cmd := &cobra.Command{
		Use:   "releases",
		Short: "List releases of an environment",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := a.loadConfig()
			if err != nil {
				return err
			}
			env = a.envSlug(cfg, env)
			c, _, err := a.client(cfg)
			if err != nil {
				return err
			}
			page, err := c.Releases(cmd.Context(), cfg.ProjectID, env, "", limit)
			if err != nil {
				return err
			}
			if a.jsonOut {
				return a.printJSON(page)
			}
			if len(page.Items) == 0 {
				fmt.Fprintf(a.Err, "no releases in %s yet\n", env)
				return nil
			}
			fmt.Fprintf(a.Out, "%-8s %-14s %-12s %-24s %-21s %s\n", "VERSION", "HASH", "KID", "PUBLISHED BY", "EXPIRES", "CREATED")
			for _, r := range page.Items {
				fmt.Fprintf(a.Out, "%-8d %-14s %-12s %-24s %-21s %s\n", r.Version, shortHash(r.Hash), r.Kid, r.PublishedBy, fmtUnix(r.ExpiresAt), r.CreatedAt)
			}
			if page.NextCursor != nil && strings.TrimSpace(*page.NextCursor) != "" {
				fmt.Fprintln(a.Err, "(more; raise --limit)")
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&env, "env", "", "environment slug")
	cmd.Flags().IntVar(&limit, "limit", 20, "max rows")
	return cmd
}

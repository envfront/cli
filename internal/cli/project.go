package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/envfront/cli/internal/api"
	"github.com/envfront/cli/internal/webhook"
	"github.com/spf13/cobra"
)

// ---- project ----

func (a *App) cmdProject() *cobra.Command {
	cmd := &cobra.Command{Use: "project", Short: "Create or inspect projects"}
	cmd.AddCommand(a.cmdProjectShow(), a.cmdProjectCreate())
	return cmd
}

func (a *App) cmdProjectShow() *cobra.Command {
	var project string
	cmd := &cobra.Command{
		Use:   "show",
		Short: "Print the project, its signing keys and how many signers hold each",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			cfg, pid, err := a.projectFromFlag(project)
			if err != nil {
				return err
			}
			c, _, err := a.client(cfg)
			if err != nil {
				return err
			}
			proj, err := a.project(ctx, c, cfg, pid)
			if err != nil {
				return err
			}
			// Grant counts: prefer the live grants list; fall back to the
			// server-provided counter when the list is not readable.
			if grants, err := c.Grants(ctx, pid); err == nil {
				counts := map[string]int{}
				for _, g := range grants {
					counts[g.Kid]++
				}
				for i := range proj.SigningKeys {
					proj.SigningKeys[i].Grants = counts[proj.SigningKeys[i].Kid]
				}
			}
			if a.jsonOut {
				return a.printJSON(proj)
			}
			fmt.Fprintf(a.Out, "%s  %s (%s)\norg: %s  team: %s\npublish via: %s\nactive key: %s\nexpires: %s\nsse: %v  origins: %s\n\n",
				proj.ID, proj.Name, proj.Slug, proj.OrgID, proj.TeamID, proj.PublishVia, proj.ActiveKid, expiresNote(proj.Settings.DefaultExpiresDays), proj.Settings.SSEEnabled, strings.Join(proj.Settings.Origins, ","))
			fmt.Fprintf(a.Out, "%-12s %-8s %-7s %-21s %s\n", "KID", "STATUS", "GRANTS", "CREATED", "PUBLIC KEY")
			for _, k := range proj.SigningKeys {
				status := k.Status
				if k.Kid == proj.ActiveKid {
					status = "active*"
				}
				fmt.Fprintf(a.Out, "%-12s %-8s %-7d %-21s %s\n", k.Kid, status, k.Grants, k.CreatedAt, k.Pub)
			}
			if cfg != nil && cfg.ProjectID == proj.ID {
				fmt.Fprintf(a.Out, "\nenvfront.json: %d public key(s), publishVia=%q\n", len(cfg.PublicKeys), cfg.PublishVia)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&project, "project", "", "project id (default: envfront.json)")
	return cmd
}

func expiresNote(days int) string {
	if days <= 0 {
		return "never"
	}
	return fmt.Sprintf("%d days", days)
}

// ---- env ----

func (a *App) cmdEnvs() *cobra.Command {
	cmd := &cobra.Command{Use: "env", Short: "List, create and inspect environments"}
	cmd.AddCommand(a.cmdEnvList(), a.cmdEnvCreate(), a.cmdEnvShow())
	return cmd
}

func (a *App) cmdEnvList() *cobra.Command {
	var project string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List environments",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, pid, err := a.projectFromFlag(project)
			if err != nil {
				return err
			}
			c, _, err := a.client(cfg)
			if err != nil {
				return err
			}
			envs, err := c.Envs(cmd.Context(), pid)
			if err != nil {
				return err
			}
			if a.jsonOut {
				return a.printJSON(map[string]any{"items": envs})
			}
			fmt.Fprintf(a.Out, "%-14s %-18s %-7s %-14s %-21s %s\n", "SLUG", "NAME", "LATEST", "HASH", "EXPIRES", "PROTECTED")
			for _, e := range envs {
				fmt.Fprintf(a.Out, "%-14s %-18s %-7d %-14s %-21s %v\n", e.Slug, e.Name, e.LatestVersion, shortHash(e.LatestHash), fmtUnix(e.LatestExpires), e.Protected)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&project, "project", "", "project id (default: envfront.json)")
	return cmd
}

func (a *App) cmdEnvCreate() *cobra.Command {
	var project, name string
	var protected bool
	cmd := &cobra.Command{
		Use:   "create <slug>",
		Short: "Create an environment",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, pid, err := a.projectFromFlag(project)
			if err != nil {
				return err
			}
			c, _, err := a.client(cfg)
			if err != nil {
				return err
			}
			slug := strings.ToLower(strings.TrimSpace(args[0]))
			if name == "" {
				name = slug
			}
			e, err := c.CreateEnv(cmd.Context(), pid, map[string]any{"slug": slug, "name": name, "protected": protected})
			if err != nil {
				return err
			}
			if a.jsonOut {
				return a.printJSON(e)
			}
			fmt.Fprintf(a.Out, "created %s (%s) protected=%v\n", e.Slug, e.ID, e.Protected)
			return nil
		},
	}
	cmd.Flags().StringVar(&project, "project", "", "project id (default: envfront.json)")
	cmd.Flags().StringVar(&name, "name", "", "display name (default: slug)")
	cmd.Flags().BoolVar(&protected, "protected", false, "require confirmation before publishing")
	return cmd
}

func (a *App) cmdEnvShow() *cobra.Command {
	var project string
	cmd := &cobra.Command{
		Use:   "show [slug]",
		Short: "Show one environment (default: envfront.json default env)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, pid, err := a.projectFromFlag(project)
			if err != nil {
				return err
			}
			slug := ""
			if len(args) == 1 {
				slug = args[0]
			} else if cfg != nil {
				slug = cfg.DefaultEnv()
			} else {
				return errors.New("environment slug required")
			}
			c, _, err := a.client(cfg)
			if err != nil {
				return err
			}
			e, err := c.Env(cmd.Context(), pid, slug)
			if err != nil {
				return err
			}
			if a.jsonOut {
				return a.printJSON(e)
			}
			fmt.Fprintf(a.Out, "%s  %s (%s)\nlatest: v%d %s\nexpires: %s\nprotected: %v\n", e.ID, e.Name, e.Slug, e.LatestVersion, e.LatestHash, fmtUnix(e.LatestExpires), e.Protected)
			return nil
		},
	}
	cmd.Flags().StringVar(&project, "project", "", "project id (default: envfront.json)")
	return cmd
}

// ---- grant ----

func (a *App) cmdGrant() *cobra.Command {
	cmd := &cobra.Command{Use: "grant", Short: "Inspect who can sign (grants)"}
	var project, kid string
	list := &cobra.Command{
		Use:   "list",
		Short: "List signers and the keys they hold",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			cfg, pid, err := a.projectFromFlag(project)
			if err != nil {
				return err
			}
			c, _, err := a.client(cfg)
			if err != nil {
				return err
			}
			var grants []api.Grant
			if kid != "" {
				grants, err = c.GrantsByKid(ctx, pid, kid)
			} else {
				grants, err = c.Grants(ctx, pid)
			}
			if err != nil {
				return err
			}
			if a.jsonOut {
				return a.printJSON(map[string]any{"items": grants})
			}
			if len(grants) == 0 {
				fmt.Fprintln(a.Err, "no grants")
				return nil
			}
			fmt.Fprintf(a.Out, "%-12s %-28s %-30s %-30s %s\n", "KID", "EMAIL", "USER", "GRANTED BY", "CREATED")
			for _, g := range grants {
				fmt.Fprintf(a.Out, "%-12s %-28s %-30s %-30s %s\n", g.Kid, g.Email, g.UserID, g.GrantedBy, g.CreatedAt)
			}
			return nil
		},
	}
	list.Flags().StringVar(&project, "project", "", "project id (default: envfront.json)")
	list.Flags().StringVar(&kid, "kid", "", "only grants of this key")
	cmd.AddCommand(list)
	return cmd
}

// ---- webhook ----

func (a *App) cmdWebhook() *cobra.Command {
	cmd := &cobra.Command{Use: "webhook", Short: "Manage publish webhooks (generic HMAC-signed or Slack)"}
	var project string
	cmd.PersistentFlags().StringVar(&project, "project", "", "project id (default: envfront.json)")

	list := &cobra.Command{
		Use:   "list",
		Short: "List webhooks",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, pid, err := a.projectFromFlag(project)
			if err != nil {
				return err
			}
			c, _, err := a.client(cfg)
			if err != nil {
				return err
			}
			hooks, err := c.Webhooks(cmd.Context(), pid)
			if err != nil {
				return err
			}
			if a.jsonOut {
				return a.printJSON(map[string]any{"items": hooks})
			}
			if len(hooks) == 0 {
				fmt.Fprintln(a.Err, "no webhooks")
				return nil
			}
			fmt.Fprintf(a.Out, "%-18s %-8s %-7s %-6s %-22s %s\n", "ID", "KIND", "ACTIVE", "LAST", "EVENTS", "URL")
			for _, h := range hooks {
				last := "-"
				if h.LastStatus != nil {
					last = fmt.Sprint(*h.LastStatus)
				}
				fmt.Fprintf(a.Out, "%-18s %-8s %-7v %-6s %-22s %s\n", h.ID, h.Kind, h.Active, last, strings.Join(h.Events, ","), h.URL)
			}
			return nil
		},
	}

	var secret, events, kind string
	add := &cobra.Command{
		Use:   "add <url>",
		Short: "Add a webhook; prints the signing secret once",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, pid, err := a.projectFromFlag(project)
			if err != nil {
				return err
			}
			c, _, err := a.client(cfg)
			if err != nil {
				return err
			}
			in := map[string]any{"url": args[0]}
			if secret != "" {
				in["secret"] = secret
			}
			if events != "" {
				in["events"] = strings.Split(events, ",")
			}
			if kind != "" {
				in["kind"] = kind
			}
			res, err := c.CreateWebhook(cmd.Context(), pid, in)
			if err != nil {
				return err
			}
			if a.jsonOut {
				return a.printJSON(res)
			}
			fmt.Fprintf(a.Out, "created %s (%s) %s\n", res.ID, res.Kind, res.URL)
			if res.Secret != "" {
				fmt.Fprintf(a.Out, "secret (shown once, verify %s with it): %s\n", webhook.Header, res.Secret)
			} else if secret != "" {
				fmt.Fprintln(a.Out, "secret: the one you passed")
			}
			return nil
		},
	}
	add.Flags().StringVar(&secret, "secret", "", "HMAC secret (default: server generates one)")
	add.Flags().StringVar(&events, "events", "", "comma-separated events (default: release.published)")
	add.Flags().StringVar(&kind, "kind", "", "generic|slack (default: inferred from URL)")

	rm := &cobra.Command{
		Use:   "rm <id>",
		Short: "Delete a webhook",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, pid, err := a.projectFromFlag(project)
			if err != nil {
				return err
			}
			c, _, err := a.client(cfg)
			if err != nil {
				return err
			}
			if err := c.DeleteWebhook(cmd.Context(), pid, args[0]); err != nil {
				return err
			}
			fmt.Fprintf(a.Out, "deleted %s\n", args[0])
			return nil
		},
	}

	setActive := func(use, short string, active bool) *cobra.Command {
		return &cobra.Command{
			Use:   use + " <id>",
			Short: short,
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				cfg, pid, err := a.projectFromFlag(project)
				if err != nil {
					return err
				}
				c, _, err := a.client(cfg)
				if err != nil {
					return err
				}
				h, err := c.PatchWebhook(cmd.Context(), pid, args[0], map[string]any{"active": active})
				if err != nil {
					return err
				}
				fmt.Fprintf(a.Out, "%s active=%v\n", h.ID, h.Active)
				return nil
			},
		}
	}

	test := &cobra.Command{
		Use:   "test <id>",
		Short: "Enqueue a webhook.test delivery",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, pid, err := a.projectFromFlag(project)
			if err != nil {
				return err
			}
			c, _, err := a.client(cfg)
			if err != nil {
				return err
			}
			d, err := c.TestWebhook(cmd.Context(), pid, args[0])
			if err != nil {
				return err
			}
			if a.jsonOut {
				return a.printJSON(d)
			}
			fmt.Fprintf(a.Out, "queued %s (%s); check with `envfront webhook deliveries %s`\n", d.ID, d.Event, args[0])
			return nil
		},
	}

	deliveries := &cobra.Command{
		Use:   "deliveries <id>",
		Short: "Show recent deliveries of a webhook",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, pid, err := a.projectFromFlag(project)
			if err != nil {
				return err
			}
			c, _, err := a.client(cfg)
			if err != nil {
				return err
			}
			items, err := c.WebhookDeliveries(cmd.Context(), pid, args[0])
			if err != nil {
				return err
			}
			if a.jsonOut {
				return a.printJSON(map[string]any{"items": items})
			}
			if len(items) == 0 {
				fmt.Fprintln(a.Err, "no deliveries yet")
				return nil
			}
			fmt.Fprintf(a.Out, "%-20s %-18s %-6s %-7s %-6s %-21s %s\n", "ID", "EVENT", "STATUS", "ATTEMPT", "MS", "CREATED", "ERROR")
			for _, d := range items {
				fmt.Fprintf(a.Out, "%-20s %-18s %-6d %-7d %-6d %-21s %s\n", d.ID, d.Event, d.Status, d.Attempt, d.DurationMS, d.CreatedAt, d.Error)
			}
			return nil
		},
	}

	cmd.AddCommand(list, add, rm, setActive("enable", "Re-enable a webhook", true), setActive("disable", "Pause a webhook", false), test, deliveries)
	return cmd
}

// ---- token ----

func (a *App) cmdToken() *cobra.Command {
	cmd := &cobra.Command{Use: "token", Short: "List and revoke your personal access tokens (incl. device-flow logins)"}
	list := &cobra.Command{
		Use:   "list",
		Short: "List your tokens",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := a.loadConfigOpt()
			if err != nil {
				return err
			}
			c, _, err := a.client(cfg)
			if err != nil {
				return err
			}
			items, err := c.MyTokens(cmd.Context())
			if err != nil {
				return err
			}
			if a.jsonOut {
				return a.printJSON(map[string]any{"items": items})
			}
			if len(items) == 0 {
				fmt.Fprintln(a.Err, "no tokens")
				return nil
			}
			fmt.Fprintf(a.Out, "%-30s %-20s %-22s %-21s %s\n", "ID", "NAME", "SCOPES", "LAST USED", "EXPIRES")
			for _, t := range items {
				fmt.Fprintf(a.Out, "%-30s %-20s %-22s %-21s %s\n", t.ID, t.Name, strings.Join(t.Scopes, ","), orDash(t.LastUsedAt), orDash(t.ExpiresAt))
			}
			return nil
		},
	}
	revoke := &cobra.Command{
		Use:   "revoke <id>",
		Short: "Revoke a token",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := a.loadConfigOpt()
			if err != nil {
				return err
			}
			c, _, err := a.client(cfg)
			if err != nil {
				return err
			}
			if err := c.RevokeMyToken(cmd.Context(), args[0]); err != nil {
				return err
			}
			fmt.Fprintf(a.Out, "revoked %s\n", args[0])
			return nil
		},
	}
	cmd.AddCommand(list, revoke)
	return cmd
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// ---- verify-webhook ----

func (a *App) cmdVerifyWebhook() *cobra.Command {
	var secret, signature, body, bodyFile string
	var tolerance time.Duration
	cmd := &cobra.Command{
		Use:   "verify-webhook",
		Short: "Check an X-Envfront-Signature header against a body and secret (exit 2 on failure)",
		Long: `Verifies a envfront webhook delivery the way a receiver should:
  X-Envfront-Signature: t=<unix>,v1=<hex hmac-sha256(secret, "<t>.<body>")>
The body is read from --body, --body-file, or stdin. --tolerance 0 skips the
timestamp check (for replaying old deliveries while debugging).`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if secret == "" {
				secret = a.Getenv("ENVFRONT_WEBHOOK_SECRET")
			}
			if secret == "" {
				return errors.New("--secret or ENVFRONT_WEBHOOK_SECRET required")
			}
			if signature == "" {
				return errors.New("--signature required (the X-Envfront-Signature header value)")
			}
			var raw []byte
			switch {
			case body != "":
				raw = []byte(body)
			case bodyFile != "":
				b, err := os.ReadFile(bodyFile)
				if err != nil {
					return err
				}
				raw = b
			default:
				b, err := io.ReadAll(a.In)
				if err != nil {
					return err
				}
				raw = b
			}
			if err := webhook.Verify(secret, signature, raw, a.Now(), tolerance); err != nil {
				return verificationErr(err)
			}
			t, _, _ := webhook.Parse(signature)
			if a.jsonOut {
				return a.printJSON(map[string]any{"ok": true, "t": t, "age_seconds": a.Now().Unix() - t})
			}
			fmt.Fprintf(a.Out, "%s signature valid (t=%d, age %ds)\n", a.UI.Green("OK"), t, a.Now().Unix()-t)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&secret, "secret", "", "webhook secret (env ENVFRONT_WEBHOOK_SECRET)")
	f.StringVar(&signature, "signature", "", "X-Envfront-Signature header value")
	f.StringVar(&body, "body", "", "raw request body")
	f.StringVar(&bodyFile, "body-file", "", "read the raw body from a file")
	f.DurationVar(&tolerance, "tolerance", webhook.DefaultTolerance, "max clock drift; 0 disables the time check")
	return cmd
}

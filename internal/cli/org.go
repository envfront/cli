package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/feenv/frontend-env-cli/internal/api"
	"github.com/feenv/frontend-env-cli/internal/config"
	"github.com/spf13/cobra"
)

// orgFromFlag resolves --org: the flag (id or slug), else the linked
// project's org, else the only org the caller belongs to.
func (a *App) orgFromFlag(ctx context.Context, c *api.Client, cfg *config.Config, flag string) (string, error) {
	if flag != "" {
		return flag, nil
	}
	if cfg != nil && cfg.ProjectID != "" {
		if p, err := c.Project(ctx, cfg.ProjectID); err == nil && p.OrgID != "" {
			return p.OrgID, nil
		}
	}
	orgs, err := c.Orgs(ctx)
	if err != nil {
		return "", err
	}
	if len(orgs) == 1 {
		return orgs[0].ID, nil
	}
	slugs := make([]string, 0, len(orgs))
	for _, o := range orgs {
		slugs = append(slugs, o.Slug)
	}
	return "", fmt.Errorf("--org required; options: %s", strings.Join(slugs, ", "))
}

// orgClient is the common prologue of org-scoped read commands.
func (a *App) orgClient(ctx context.Context, orgFlag string) (*api.Client, string, error) {
	cfg, err := a.loadConfigOpt()
	if err != nil {
		return nil, "", err
	}
	c, _, err := a.client(cfg)
	if err != nil {
		return nil, "", err
	}
	org, err := a.orgFromFlag(ctx, c, cfg, orgFlag)
	if err != nil {
		return nil, "", err
	}
	return c, org, nil
}

const sessionOnlyNote = `Membership, invites, roles, billing and org settings are session-only on the
server: tokens (this CLI) cannot change them. Use the dashboard for those.`

// ---- org ----

func (a *App) cmdOrg() *cobra.Command {
	cmd := &cobra.Command{Use: "org", Short: "Inspect organizations: plan, limits, billing status (read-only)", Long: "Read-only view of your organizations.\n\n" + sessionOnlyNote}
	list := &cobra.Command{
		Use:   "list",
		Short: "List the orgs you belong to",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := a.loadConfigOpt()
			if err != nil {
				return err
			}
			c, _, err := a.client(cfg)
			if err != nil {
				return err
			}
			orgs, err := c.Orgs(cmd.Context())
			if err != nil {
				return err
			}
			if a.jsonOut {
				return a.printJSON(map[string]any{"items": orgs})
			}
			fmt.Fprintf(a.Out, "%-30s %-20s %-9s %-6s %-7s %s\n", "ID", "SLUG", "KIND", "PLAN", "ROLE", "NAME")
			for _, o := range orgs {
				fmt.Fprintf(a.Out, "%-30s %-20s %-9s %-6s %-7s %s\n", o.ID, o.Slug, o.Kind, o.Plan, o.Role, o.Name)
			}
			return nil
		},
	}
	show := &cobra.Command{
		Use:   "show [org]",
		Short: "Show one org: plan, limits, billing status, this month's usage",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			flag := ""
			if len(args) == 1 {
				flag = args[0]
			}
			c, org, err := a.orgClient(ctx, flag)
			if err != nil {
				return err
			}
			o, err := c.Org(ctx, org)
			if err != nil {
				return err
			}
			bill, berr := c.Billing(ctx, org) // best effort: older servers / non-owners may refuse
			if a.jsonOut {
				return a.printJSON(map[string]any{"org": o, "billing": bill})
			}
			fmt.Fprintf(a.Out, "%s  %s (%s)\nkind: %s  plan: %s  role: %s\n", o.ID, o.Name, o.Slug, o.Kind, o.Plan, o.Role)
			switch {
			case bill != nil && bill.Enabled != nil && !*bill.Enabled:
				fmt.Fprintln(a.Out, "billing: not configured on this server")
			case o.Billing != nil:
				line := "billing: " + orDash(o.Billing.Status)
				if o.Billing.CurrentPeriodEnd != "" {
					line += "  period ends " + o.Billing.CurrentPeriodEnd
				}
				if o.Billing.CancelAtPeriodEnd {
					line += "  (cancels at period end)"
				}
				if o.Billing.GraceUntil != "" {
					line += "  grace until " + o.Billing.GraceUntil
				}
				fmt.Fprintln(a.Out, line)
			case berr != nil:
				fmt.Fprintf(a.Err, "note: billing not readable with this token (%v)\n", berr)
			}
			if o.Limits != nil {
				l := o.Limits
				fmt.Fprintf(a.Out, "\n%-24s %s\n", "LIMIT", "VALUE")
				for _, row := range [][2]string{
					{"members", fmtLimit(l.Members)}, {"teams", fmtLimit(l.Teams)}, {"projects", fmtLimit(l.Projects)},
					{"envs per project", fmtLimit(l.EnvsPerProject)}, {"payload bytes", fmtLimit(l.PayloadBytes)},
					{"sse concurrent", fmtLimit(l.SSE)}, {"webhooks", fmtLimit(l.Webhooks)}, {"poll min (s)", fmtLimit(l.PollMinS)},
					{"release retention days", fmtLimit(l.ReleaseRetentionDays)}, {"audit retention days", fmtLimit(l.AuditRetentionDays)},
				} {
					fmt.Fprintf(a.Out, "%-24s %s\n", row[0], row[1])
				}
			}
			if bill != nil && bill.UsageMonth != nil {
				u := bill.UsageMonth
				fmt.Fprintf(a.Out, "\nthis month: %d requests, sse peak %d, %d bytes\n", u.Requests, u.SSEPeak, u.Bytes)
			}
			return nil
		},
	}
	cmd.AddCommand(list, show)
	return cmd
}

func fmtLimit(n int) string {
	if n <= 0 {
		return "unlimited"
	}
	return fmt.Sprint(n)
}

// ---- team ----

func (a *App) cmdTeam() *cobra.Command {
	cmd := &cobra.Command{Use: "team", Short: "List teams (read-only)", Long: "Read-only view of teams.\n\n" + sessionOnlyNote}
	var org string
	list := &cobra.Command{
		Use:   "list",
		Short: "List teams of an org",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			c, o, err := a.orgClient(ctx, org)
			if err != nil {
				return err
			}
			teams, err := c.Teams(ctx, o)
			if err != nil {
				return err
			}
			if a.jsonOut {
				return a.printJSON(map[string]any{"items": teams})
			}
			fmt.Fprintf(a.Out, "%-30s %-20s %-8s %s\n", "ID", "SLUG", "ROLE", "NAME")
			for _, t := range teams {
				fmt.Fprintf(a.Out, "%-30s %-20s %-8s %s\n", t.ID, t.Slug, orDash(t.Role), t.Name)
			}
			return nil
		},
	}
	list.Flags().StringVar(&org, "org", "", "org id or slug (default: the linked project's org)")
	cmd.AddCommand(list)
	return cmd
}

// ---- member ----

func (a *App) cmdMember() *cobra.Command {
	cmd := &cobra.Command{Use: "member", Short: "List org members (read-only)", Long: "Read-only view of members and their team roles.\n\n" + sessionOnlyNote}
	var org string
	list := &cobra.Command{
		Use:   "list",
		Short: "List members of an org with roles and whether they have a user key",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			c, o, err := a.orgClient(ctx, org)
			if err != nil {
				return err
			}
			members, err := c.Members(ctx, o)
			if err != nil {
				return err
			}
			if a.jsonOut {
				return a.printJSON(map[string]any{"items": members})
			}
			fmt.Fprintf(a.Out, "%-30s %-20s %-8s %-8s %s\n", "EMAIL", "NAME", "ROLE", "KEY", "TEAM ROLES")
			for _, m := range members {
				key := "no"
				if m.HasUserKey {
					key = "yes"
				}
				fmt.Fprintf(a.Out, "%-30s %-20s %-8s %-8s %s\n", m.Email, m.Name, m.Role, key, fmtTeamRoles(m.TeamRoles))
			}
			return nil
		},
	}
	list.Flags().StringVar(&org, "org", "", "org id or slug (default: the linked project's org)")
	cmd.AddCommand(list)
	return cmd
}

func fmtTeamRoles(tr map[string]string) string {
	if len(tr) == 0 {
		return "-"
	}
	parts := make([]string, 0, len(tr))
	for k, v := range tr {
		parts = append(parts, k+"="+v)
	}
	sortStrings(parts)
	return strings.Join(parts, ",")
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// ---- usage ----

func (a *App) cmdUsage() *cobra.Command {
	var org, from, to string
	cmd := &cobra.Command{
		Use:   "usage",
		Short: "Delivery usage per day and project (default: last 30 days)",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			c, o, err := a.orgClient(ctx, org)
			if err != nil {
				return err
			}
			now := a.Now().UTC()
			if to == "" {
				to = now.Format("2006-01-02")
			}
			if from == "" {
				from = now.AddDate(0, 0, -29).Format("2006-01-02")
			}
			page, err := c.Usage(ctx, o, from, to)
			if err != nil {
				return err
			}
			if a.jsonOut {
				return a.printJSON(page)
			}
			fmt.Fprintf(a.Out, "%-12s %-30s %10s %9s %12s\n", "DAY", "PROJECT", "REQUESTS", "SSE PEAK", "BYTES")
			for _, it := range page.Items {
				fmt.Fprintf(a.Out, "%-12s %-30s %10d %9d %12d\n", it.Day, it.ProjectID, it.Requests, it.SSEPeak, it.Bytes)
			}
			fmt.Fprintf(a.Out, "%-12s %-30s %10d %9d %12d\n", "total", from+".."+to, page.Totals.Requests, page.Totals.SSEPeak, page.Totals.Bytes)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&org, "org", "", "org id or slug (default: the linked project's org)")
	f.StringVar(&from, "from", "", "start day YYYY-MM-DD (default: 29 days ago)")
	f.StringVar(&to, "to", "", "end day YYYY-MM-DD inclusive (default: today)")
	return cmd
}

// ---- audit-log ----

func (a *App) cmdAuditLog() *cobra.Command {
	var org, from, to, format, out string
	cmd := &cobra.Command{
		Use:   "audit-log",
		Short: "Export the org audit log (csv or jsonl) to stdout or a file",
		Long: `Downloads GET /v1/orgs/{org}/audit/export. The server may restrict the
export to browser sessions (403 session_required); in that case download it
from the dashboard (Org → Audit → Export).`,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if format != "csv" && format != "jsonl" {
				return errors.New("--format must be csv or jsonl")
			}
			c, o, err := a.orgClient(ctx, org)
			if err != nil {
				return err
			}
			var w io.Writer = a.Out
			if out != "" {
				f, err := os.OpenFile(out, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
				if err == nil {
					err = f.Chmod(0o600) // os.OpenFile keeps the mode of a pre-existing file
				}
				if err != nil {
					return err
				}
				defer f.Close()
				w = f
			}
			n, err := c.AuditExport(ctx, o, from, to, format, w)
			if err != nil {
				if api.IsCode(err, "session_required") {
					return fmt.Errorf("audit export is session-only on this server; download it from the dashboard (Org → Audit → Export): %w", err)
				}
				return err
			}
			if out != "" {
				fmt.Fprintf(a.Err, "wrote %s (%d bytes, %s)\n", out, n, format)
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&org, "org", "", "org id or slug (default: the linked project's org)")
	f.StringVar(&from, "from", "", "start (YYYY-MM-DD or RFC3339)")
	f.StringVar(&to, "to", "", "end (YYYY-MM-DD or RFC3339)")
	f.StringVar(&format, "format", "csv", "csv|jsonl")
	f.StringVarP(&out, "out", "o", "", "write to file (0600) instead of stdout")
	return cmd
}

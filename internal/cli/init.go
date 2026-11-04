package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/feenv/frontend-env-cli/internal/api"
	"github.com/feenv/frontend-env-cli/internal/config"
	"github.com/spf13/cobra"
)

func (a *App) cmdInit() *cobra.Command {
	var org, team, project, env string
	var force bool
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Link this directory to a project: writes feenv.json",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			path := filepath.Join(a.Cwd, config.FileName)
			if _, err := os.Stat(path); err == nil && !force {
				return fmt.Errorf("%s already exists (use --force to overwrite)", path)
			}
			existing, err := a.loadConfigOpt()
			if err != nil {
				return err
			}
			apiURL := a.apiURL(existing)
			c, _, err := a.client(existing)
			if err != nil {
				return err
			}
			var proj *api.Project
			if strings.HasPrefix(project, "prj_") {
				proj, err = c.Project(ctx, project)
				if err != nil {
					return err
				}
			} else {
				orgs, err := c.Orgs(ctx)
				if err != nil {
					return err
				}
				o, err := pick(a, "Organization", orgs, org, func(x api.Org) (string, string, string) { return x.ID, x.Slug, x.Name })
				if err != nil {
					return err
				}
				teams, err := c.Teams(ctx, o.ID)
				if err != nil {
					return err
				}
				t, err := pick(a, "Team", teams, team, func(x api.Team) (string, string, string) { return x.ID, x.Slug, x.Name })
				if err != nil {
					return err
				}
				projects, err := c.Projects(ctx, o.ID, t.ID)
				if err != nil {
					return err
				}
				p, err := pick(a, "Project", projects, project, func(x api.Project) (string, string, string) { return x.ID, x.Slug, x.Name })
				if err != nil {
					return err
				}
				proj = &p
			}
			envs, err := c.Envs(ctx, proj.ID)
			if err != nil {
				return err
			}
			if env == "" && !a.UI.IsTerminal() {
				for _, e := range envs {
					if e.Slug == "production" {
						env = "production"
					}
				}
			}
			e, err := pick(a, "Default environment", envs, env, func(x api.Env) (string, string, string) { return x.ID, x.Slug, x.Name })
			if err != nil {
				return err
			}
			cfg := &config.Config{
				ProjectID:    proj.ID,
				Environments: map[string]string{"default": e.Slug},
				PublicKeys:   proj.ActivePublicKeys(),
				BaseURL:      apiURL,
				CDNURL:       a.cdnURL(existing),
				PublishVia:   proj.PublishVia,
				Path:         path,
			}
			if err := cfg.Save(); err != nil {
				return err
			}
			fmt.Fprintf(a.Err, "Wrote %s (project %s, env %s, %d public key(s), publish via %s). Commit it: publicKeys is your trust anchor.\n", path, proj.ID, e.Slug, len(cfg.PublicKeys), proj.PublishVia)
			if len(cfg.PublicKeys) == 0 {
				fmt.Fprintln(a.Err, "warning: project has no active signing key yet; run `feenv key gen --activate`")
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&org, "org", "", "org id or slug")
	f.StringVar(&team, "team", "", "team id or slug")
	f.StringVar(&project, "project", "", "project id (prj_...) or slug")
	f.StringVar(&env, "env", "", "default environment slug")
	f.BoolVar(&force, "force", false, "overwrite existing feenv.json")
	return cmd
}

// pick resolves want against id/slug, or prompts interactively.
func pick[T any](a *App, label string, items []T, want string, fields func(T) (id, slug, name string)) (T, error) {
	var zero T
	if len(items) == 0 {
		return zero, fmt.Errorf("no %s available", strings.ToLower(label))
	}
	if want != "" {
		for _, it := range items {
			id, slug, _ := fields(it)
			if id == want || slug == want {
				return it, nil
			}
		}
		return zero, fmt.Errorf("%s %q not found", strings.ToLower(label), want)
	}
	if !a.UI.IsTerminal() && len(items) > 1 {
		var opts []string
		for _, it := range items {
			_, slug, _ := fields(it)
			opts = append(opts, slug)
		}
		return zero, fmt.Errorf("%s not specified; options: %s", strings.ToLower(label), strings.Join(opts, ", "))
	}
	labels := make([]string, len(items))
	for i, it := range items {
		_, slug, name := fields(it)
		labels[i] = fmt.Sprintf("%s (%s)", slug, name)
	}
	i, err := a.UI.Select(label, labels)
	if err != nil {
		return zero, err
	}
	if i < 0 {
		return zero, errors.New("no selection")
	}
	return items[i], nil
}

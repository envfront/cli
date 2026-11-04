package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/feenv/frontend-env-cli/internal/api"
	"github.com/feenv/frontend-env-cli/internal/config"
	"github.com/feenv/frontend-env/backend/pkg/bundle"
	"github.com/feenv/frontend-env/backend/pkg/keys"
	"github.com/spf13/cobra"
)

var slugRe = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// slugify lowercases and collapses everything but [a-z0-9] into dashes.
func slugify(s string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			dash = false
		default:
			if !dash && b.Len() > 0 {
				b.WriteByte('-')
				dash = true
			}
		}
	}
	return strings.TrimRight(b.String(), "-")
}

func (a *App) cmdProjectCreate() *cobra.Command {
	var org, team, name, slug string
	var doInit, force bool
	cmd := &cobra.Command{
		Use:   "create",
		Short: "Create a project with a signing key generated on this machine (no dashboard needed)",
		Long: `Generates the project's Ed25519 signing key here, wraps its seed for your
user key (self-grant) and registers only the public half. The server never
sees the private key.

Needs your user key (feenv key setup; passphrase or feenv unlock) and a token
with the admin scope: feenv login tokens have it, org tokens must be created
with scopes read,write,publish,admin by an org admin.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if strings.TrimSpace(name) == "" {
				return errors.New("--name required")
			}
			if slug == "" {
				slug = slugify(name)
			}
			if !slugRe.MatchString(slug) {
				return fmt.Errorf("invalid slug %q (a-z, 0-9 and single dashes)", slug)
			}
			cfg, err := a.loadConfigOpt()
			if err != nil {
				return err
			}
			initPath := filepath.Join(a.Cwd, config.FileName)
			if doInit {
				if _, err := os.Stat(initPath); err == nil && !force {
					return fmt.Errorf("%s already exists (use --force to overwrite)", initPath)
				}
			}
			c, apiURL, err := a.client(cfg)
			if err != nil {
				return err
			}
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
			var t api.Team
			if team == "" && len(teams) == 1 {
				t = teams[0]
			} else if t, err = pick(a, "Team", teams, team, func(x api.Team) (string, string, string) { return x.ID, x.Slug, x.Name }); err != nil {
				return err
			}
			userPriv, err := a.userKey(ctx, c, apiURL, false)
			if err != nil {
				return err
			}
			userPub, err := keys.PublicFromPrivate(userPriv)
			if err != nil {
				return err
			}
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return err
			}
			kid := bundle.KID(pub)
			encPub := bundle.EncodePublicKey(pub)
			grant, err := keys.Wrap(priv.Seed(), userPub, rand.Reader)
			if err != nil {
				return err
			}
			proj, err := c.CreateProject(ctx, o.ID, t.ID, api.CreateProjectRequest{
				Name: strings.TrimSpace(name), Slug: slug,
				SigningKey: api.SigningKeyRef{Kid: kid, Pub: encPub}, SelfGrant: grant,
			})
			if err != nil {
				return err
			}
			var written string
			if doInit {
				def := "production"
				if envs, err := c.Envs(ctx, proj.ID); err == nil && len(envs) > 0 {
					def = envs[0].Slug
					for _, e := range envs {
						if e.Slug == "production" {
							def = e.Slug
						}
					}
				}
				nc := &config.Config{
					ProjectID:    proj.ID,
					Environments: map[string]string{"default": def},
					PublicKeys:   []string{encPub},
					BaseURL:      apiURL,
					CDNURL:       a.cdnURL(cfg),
					PublishVia:   proj.PublishVia,
					Path:         initPath,
				}
				if err := nc.Save(); err != nil {
					return err
				}
				written = initPath
			}
			if a.jsonOut {
				return a.printJSON(map[string]any{"project": proj, "kid": kid, "public_key": encPub, "config": written})
			}
			fmt.Fprintf(a.Out, "created project %s  %s (%s) in %s/%s\nkid:         %s\npublic key:  %s\nactive:      %v\npublish via: %s\n",
				proj.ID, proj.Name, proj.Slug, o.Slug, t.Slug, kid, encPub, proj.ActiveKid == kid, proj.PublishVia)
			if written != "" {
				fmt.Fprintf(a.Err, "Wrote %s. Commit it: publicKeys is your trust anchor.\n", written)
			} else {
				fmt.Fprintf(a.Err, "Next: in your app directory run `feenv init --project %s`\n", proj.ID)
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&org, "org", "", "org id or slug (prompted when omitted)")
	f.StringVar(&team, "team", "", "team id or slug (default: the org's only team)")
	f.StringVar(&name, "name", "", "project name (required)")
	f.StringVar(&slug, "slug", "", "project slug (default: derived from the name)")
	f.BoolVar(&doInit, "init", false, "also write feenv.json in the current directory")
	f.BoolVar(&force, "force", false, "with --init: overwrite an existing feenv.json")
	return cmd
}

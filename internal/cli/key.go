package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/envfront/bundle"
	"github.com/envfront/bundle/keys"
	"github.com/envfront/cli/internal/api"
	"github.com/envfront/cli/internal/config"
	"github.com/envfront/cli/internal/keystore"
	"github.com/envfront/cli/internal/publish"
	"github.com/spf13/cobra"
)

func (a *App) cmdKey() *cobra.Command {
	cmd := &cobra.Command{Use: "key", Short: "Manage user key, project signing keys and grants"}
	cmd.AddCommand(a.cmdKeySetup(), a.cmdKeyGen(), a.cmdKeyGrant(), a.cmdKeyRevoke(), a.cmdKeyExport(), a.cmdKeyRotate())
	return cmd
}

// projectFromFlag resolves --project or envfront.json.
func (a *App) projectFromFlag(flag string) (*config.Config, string, error) {
	cfg, err := a.loadConfigOpt()
	if err != nil {
		return nil, "", err
	}
	if flag != "" {
		return cfg, flag, nil
	}
	if cfg == nil {
		return nil, "", errors.New("no envfront.json found; pass --project prj_...")
	}
	return cfg, cfg.ProjectID, nil
}

func (a *App) cmdKeySetup() *cobra.Command {
	return &cobra.Command{
		Use:   "setup",
		Short: "Create your user key (X25519) protected by a passphrase + recovery key",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			cfg, err := a.loadConfigOpt()
			if err != nil {
				return err
			}
			c, _, err := a.client(cfg)
			if err != nil {
				return err
			}
			if blob, err := c.UserKey(ctx); err != nil {
				return err
			} else if blob != nil {
				return errors.New("user key already set up for this account")
			}
			pass := a.Getenv("ENVFRONT_PASSPHRASE")
			if pass == "" {
				p1, err := a.UI.Password("Choose a key passphrase (never sent to the server): ")
				if err != nil {
					return err
				}
				p2, err := a.UI.Password("Repeat passphrase: ")
				if err != nil {
					return err
				}
				if p1 != p2 {
					return errors.New("passphrases do not match")
				}
				pass = p1
			}
			if len(pass) < 8 {
				return errors.New("passphrase must be at least 8 characters")
			}
			priv, pub, err := keys.GenerateX25519(rand.Reader)
			if err != nil {
				return err
			}
			rec, err := keys.NewRecoveryKey(rand.Reader)
			if err != nil {
				return err
			}
			blob, err := keys.EncryptUserKey(priv, pub, pass, rec, keys.DefaultKDF, rand.Reader)
			if err != nil {
				return err
			}
			if err := c.PutUserKey(ctx, &blob); err != nil {
				return err
			}
			fmt.Fprintf(a.Out, "\nUser key created. Public key: %s\n\n", b64url(pub))
			fmt.Fprintln(a.Out, "RECOVERY KEY (shown once, store it somewhere safe):")
			fmt.Fprintf(a.Out, "\n    %s\n\n", a.UI.Bold(keys.FormatRecoveryKey(rec)))
			fmt.Fprintln(a.Out, "Lose both passphrase and recovery key and a teammate must re-grant your access.")
			return nil
		},
	}
}

func (a *App) cmdKeyGen() *cobra.Command {
	var project string
	var activate, noConfig bool
	cmd := &cobra.Command{
		Use:   "gen",
		Short: "Generate a new project signing key (Ed25519), register its public half, self-grant",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			cfg, pid, err := a.projectFromFlag(project)
			if err != nil {
				return err
			}
			c, apiURL, err := a.client(cfg)
			if err != nil {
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
			grant, err := keys.Wrap(priv.Seed(), userPub, rand.Reader)
			if err != nil {
				return err
			}
			proj, err := c.AddKey(ctx, pid, api.AddKeyRequest{Kid: kid, Pub: bundle.EncodePublicKey(pub), SelfGrant: grant})
			if err != nil {
				return err
			}
			if activate {
				if proj, err = c.PatchProject(ctx, pid, map[string]any{"active_kid": kid}); err != nil {
					return err
				}
			}
			encPub := bundle.EncodePublicKey(pub)
			if cfg != nil && cfg.ProjectID == pid && !noConfig {
				if cfg.AddPublicKey(encPub) {
					if err := cfg.Save(); err != nil {
						return err
					}
					fmt.Fprintf(a.Err, "Added public key to %s. Rebuild + deploy your app so the SDK trusts it before activating.\n", cfg.Path)
				}
			} else {
				fmt.Fprintln(a.Err, "Add the public key to your SDK config / envfront.json publicKeys, deploy, then activate.")
			}
			if a.jsonOut {
				return a.printJSON(map[string]any{"kid": kid, "public_key": encPub, "active": proj.ActiveKid == kid})
			}
			fmt.Fprintf(a.Out, "kid:        %s\npublic key: %s\nactive:     %v\n", kid, encPub, proj.ActiveKid == kid)
			return nil
		},
	}
	cmd.Flags().StringVar(&project, "project", "", "project id (default: envfront.json)")
	cmd.Flags().BoolVar(&activate, "activate", false, "make this the active signing key right away")
	cmd.Flags().BoolVar(&noConfig, "no-config-update", false, "do not append the public key to envfront.json")
	return cmd
}

func (a *App) cmdKeyGrant() *cobra.Command {
	var project, kid string
	cmd := &cobra.Command{
		Use:   "grant <email>",
		Short: "Wrap the project signing key for a teammate (requires your own grant)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			email := strings.ToLower(strings.TrimSpace(args[0]))
			cfg, pid, err := a.projectFromFlag(project)
			if err != nil {
				return err
			}
			c, apiURL, err := a.client(cfg)
			if err != nil {
				return err
			}
			proj, err := a.project(ctx, c, cfg, pid)
			if err != nil {
				return err
			}
			if kid == "" {
				kid = proj.ActiveKid
			}
			member, err := findMember(ctx, c, proj.OrgID, email)
			if err != nil {
				return err
			}
			if !member.HasUserKey {
				return fmt.Errorf("%s has no user key yet; they must run `envfront key setup` (or set it up in the dashboard) first", email)
			}
			pubStr, err := c.UserPubKey(ctx, member.UserID)
			if err != nil {
				return err
			}
			theirPub, err := decodeB64url(pubStr)
			if err != nil || len(theirPub) != 32 {
				return fmt.Errorf("invalid public key for %s", email)
			}
			priv, err := a.signer(ctx, c, apiURL, proj, kid)
			if err != nil {
				return err
			}
			wrapped, err := keys.Wrap(priv.Seed(), theirPub, rand.Reader)
			if err != nil {
				return err
			}
			g, err := c.CreateGrant(ctx, pid, api.CreateGrantRequest{Kid: kid, UserID: member.UserID, Wrapped: wrapped})
			if err != nil {
				return err
			}
			fmt.Fprintf(a.Out, "Granted %s on %s (grant %s)\n", kid, email, g.ID)
			return nil
		},
	}
	cmd.Flags().StringVar(&project, "project", "", "project id (default: envfront.json)")
	cmd.Flags().StringVar(&kid, "kid", "", "signing key id (default: active)")
	return cmd
}

func (a *App) cmdKeyRevoke() *cobra.Command {
	var project, kid string
	cmd := &cobra.Command{
		Use:   "revoke <email>",
		Short: "Remove a teammate's grant (rotate the key if they may have kept a copy)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			email := strings.ToLower(strings.TrimSpace(args[0]))
			cfg, pid, err := a.projectFromFlag(project)
			if err != nil {
				return err
			}
			c, _, err := a.client(cfg)
			if err != nil {
				return err
			}
			grants, err := c.Grants(ctx, pid)
			if err != nil {
				return err
			}
			n := 0
			for _, g := range grants {
				if strings.ToLower(g.Email) != email || (kid != "" && g.Kid != kid) {
					continue
				}
				if err := c.DeleteGrant(ctx, pid, g.ID); err != nil {
					return err
				}
				n++
				fmt.Fprintf(a.Out, "Revoked %s for %s\n", g.Kid, email)
			}
			if n == 0 {
				return fmt.Errorf("no grant found for %s", email)
			}
			fmt.Fprintln(a.Err, "note: if they may have exported the key, rotate it: `envfront key rotate`")
			return nil
		},
	}
	cmd.Flags().StringVar(&project, "project", "", "project id (default: envfront.json)")
	cmd.Flags().StringVar(&kid, "kid", "", "only this key id")
	return cmd
}

func (a *App) cmdKeyExport() *cobra.Command {
	var project, kid, out string
	cmd := &cobra.Command{
		Use:   "export",
		Short: "Export the raw signing key seed for CI (ENVFRONT_SIGNING_KEY)",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			cfg, pid, err := a.projectFromFlag(project)
			if err != nil {
				return err
			}
			c, apiURL, err := a.client(cfg)
			if err != nil {
				return err
			}
			proj, err := a.project(ctx, c, cfg, pid)
			if err != nil {
				return err
			}
			priv, err := a.signer(ctx, c, apiURL, proj, kid)
			if err != nil {
				return err
			}
			seed := publish.EncodeSeed(priv)
			fmt.Fprintln(a.Err, a.UI.Yellow("WARNING: anyone with this seed can publish to your app. Store it only in a CI secret. This export is audit-logged."))
			if out != "" {
				if err := writeSecretFile(out, []byte(seed+"\n")); err != nil {
					return err
				}
				fmt.Fprintf(a.Err, "Wrote %s (0600)\n", out)
				return nil
			}
			fmt.Fprintln(a.Out, seed)
			return nil
		},
	}
	cmd.Flags().StringVar(&project, "project", "", "project id (default: envfront.json)")
	cmd.Flags().StringVar(&kid, "kid", "", "signing key id (default: active)")
	cmd.Flags().StringVarP(&out, "out", "o", "", "write to file instead of stdout")
	return cmd
}

func (a *App) cmdKeyRotate() *cobra.Command {
	var project, kid, retire string
	var activate, yes bool
	cmd := &cobra.Command{
		Use:   "rotate",
		Short: "Guided rotation: new key + grants, then --activate, then --retire <old-kid>",
		Long: `Rotation (03-security-model.md §5.5), three runs:

  1. envfront key rotate                      generate a new key, self-grant it, re-grant every
                                           current signer, add its public key to envfront.json
  2. rebuild + deploy your app with publicKeys = [old, new]
     envfront key rotate --activate           new releases are signed with the new key
  3. when every client runs the new build:
     envfront key rotate --retire <old-kid>   retire it server-side, drop it from envfront.json

Each step is idempotent and can be run separately. Step 1 needs your user key
(passphrase); ENVFRONT_SIGNING_KEY alone cannot create grants.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			cfg, pid, err := a.projectFromFlag(project)
			if err != nil {
				return err
			}
			c, apiURL, err := a.client(cfg)
			if err != nil {
				return err
			}
			proj, err := a.project(ctx, c, cfg, pid)
			if err != nil {
				return err
			}
			switch {
			case retire != "":
				return a.rotateRetire(ctx, c, cfg, proj, retire)
			case activate:
				return a.rotateActivate(ctx, c, proj, kid, yes)
			default:
				return a.rotatePrepare(ctx, c, apiURL, cfg, proj)
			}
		},
	}
	f := cmd.Flags()
	f.StringVar(&project, "project", "", "project id (default: envfront.json)")
	f.BoolVar(&activate, "activate", false, "step 2: make the pending key active")
	f.StringVar(&kid, "kid", "", "with --activate: which key to activate (default: newest pending)")
	f.StringVar(&retire, "retire", "", "step 3: retire this kid and drop it from envfront.json")
	f.BoolVarP(&yes, "yes", "y", false, "skip confirmation")
	return cmd
}

// rotatePrepare: new key, self-grant, re-grant current signers, update envfront.json.
func (a *App) rotatePrepare(ctx context.Context, c *api.Client, apiURL string, cfg *config.Config, proj *api.Project) error {
	if proj.ActiveKid == "" {
		return errors.New("project has no active key; use `envfront key gen --activate`")
	}
	userPriv, err := a.userKey(ctx, c, apiURL, false)
	if err != nil {
		return err
	}
	userPub, err := keys.PublicFromPrivate(userPriv)
	if err != nil {
		return err
	}
	me, err := c.Me(ctx)
	if err != nil {
		return err
	}
	oldKid := proj.ActiveKid
	signers, err := c.GrantsByKid(ctx, proj.ID, oldKid)
	if err != nil {
		return err
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	newKid := bundle.KID(pub)
	selfGrant, err := keys.Wrap(priv.Seed(), userPub, rand.Reader)
	if err != nil {
		return err
	}
	if _, err := c.AddKey(ctx, proj.ID, api.AddKeyRequest{Kid: newKid, Pub: bundle.EncodePublicKey(pub), SelfGrant: selfGrant}); err != nil {
		return err
	}
	fmt.Fprintf(a.Out, "new key %s registered (self-granted)\n", newKid)

	granted, failed := 0, 0
	seen := map[string]bool{me.User.ID: true}
	for _, g := range signers {
		if seen[g.UserID] {
			continue
		}
		seen[g.UserID] = true
		pubStr, err := c.UserPubKey(ctx, g.UserID)
		if err != nil {
			fmt.Fprintf(a.Err, "%s %s: %v (re-grant later with `envfront key grant %s --kid %s`)\n", a.UI.Yellow("skip"), g.Email, err, g.Email, newKid)
			failed++
			continue
		}
		theirPub, err := decodeB64url(pubStr)
		if err != nil || len(theirPub) != 32 {
			fmt.Fprintf(a.Err, "%s %s: invalid public key\n", a.UI.Yellow("skip"), g.Email)
			failed++
			continue
		}
		wrapped, err := keys.Wrap(priv.Seed(), theirPub, rand.Reader)
		if err != nil {
			return err
		}
		if _, err := c.CreateGrant(ctx, proj.ID, api.CreateGrantRequest{Kid: newKid, UserID: g.UserID, Wrapped: wrapped}); err != nil {
			fmt.Fprintf(a.Err, "%s %s: %v\n", a.UI.Yellow("skip"), g.Email, err)
			failed++
			continue
		}
		granted++
		fmt.Fprintf(a.Out, "granted %s to %s\n", newKid, g.Email)
	}

	encNew := bundle.EncodePublicKey(pub)
	oldPub := ""
	if k := proj.Key(oldKid); k != nil {
		oldPub = k.Pub
	}
	if cfg != nil && cfg.ProjectID == proj.ID {
		changed := cfg.AddPublicKey(encNew)
		if oldPub != "" && cfg.AddPublicKey(oldPub) {
			changed = true
		}
		if changed {
			if err := cfg.Save(); err != nil {
				return err
			}
			fmt.Fprintf(a.Out, "updated %s publicKeys\n", cfg.Path)
		}
	}
	fmt.Fprintf(a.Out, "\nSDK config must trust both keys until the old one is retired:\n\n  publicKeys: [\n    %q, // %s (current)\n    %q, // %s (next)\n  ]\n\n", oldPub, oldKid, encNew, newKid)
	fmt.Fprintf(a.Out, "signers re-granted: %d, skipped: %d\n", granted, failed)
	fmt.Fprintf(a.Out, "\nNext:\n  1. rebuild + deploy your app with the publicKeys above\n  2. envfront key rotate --activate --kid %s\n  3. once every client runs the new build: envfront key rotate --retire %s\n", newKid, oldKid)
	if a.jsonOut {
		return a.printJSON(map[string]any{"old_kid": oldKid, "new_kid": newKid, "new_public_key": encNew, "granted": granted, "skipped": failed})
	}
	return nil
}

// rotateActivate: PATCH active_kid to the pending key.
func (a *App) rotateActivate(ctx context.Context, c *api.Client, proj *api.Project, kid string, yes bool) error {
	if kid == "" {
		// Newest registered key that is not retired (keys are appended in
		// creation order). If it is already active there is nothing to do.
		for i := len(proj.SigningKeys) - 1; i >= 0; i-- {
			if proj.SigningKeys[i].Status == "active" {
				kid = proj.SigningKeys[i].Kid
				break
			}
		}
		if kid == "" {
			return errors.New("no usable key; run `envfront key rotate` first")
		}
	}
	k := proj.Key(kid)
	if k == nil {
		return fmt.Errorf("kid %s is not registered on this project", kid)
	}
	if k.Status != "active" {
		return fmt.Errorf("kid %s is %s", kid, k.Status)
	}
	if kid == proj.ActiveKid {
		fmt.Fprintf(a.Out, "%s is already the active key\n", kid)
		return nil
	}
	if !yes {
		ok, err := a.UI.Confirm("Has every client been deployed with " + kid + " in publicKeys? Activate it?")
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("aborted")
		}
	}
	if _, err := c.PatchProject(ctx, proj.ID, map[string]any{"active_kid": kid}); err != nil {
		return err
	}
	fmt.Fprintf(a.Out, "active key is now %s (was %s). Retire the old key once all clients run the new build: envfront key rotate --retire %s\n", kid, proj.ActiveKid, proj.ActiveKid)
	return nil
}

// rotateRetire: retire server-side, then drop the public key from envfront.json.
func (a *App) rotateRetire(ctx context.Context, c *api.Client, cfg *config.Config, proj *api.Project, kid string) error {
	k := proj.Key(kid)
	if k == nil {
		return fmt.Errorf("kid %s is not registered on this project", kid)
	}
	if kid == proj.ActiveKid {
		return &exitError{code: ExitError, err: fmt.Errorf("key_active: %s is the active signing key; run `envfront key rotate --activate` for the new key first", kid)}
	}
	if k.Status != "retired" {
		if _, err := c.RetireKey(ctx, proj.ID, kid); err != nil {
			return err
		}
		fmt.Fprintf(a.Out, "retired %s\n", kid)
	} else {
		fmt.Fprintf(a.Out, "%s already retired\n", kid)
	}
	if cfg != nil && cfg.ProjectID == proj.ID && cfg.RetirePublicKey(k.Pub) {
		if err := cfg.Save(); err != nil {
			return err
		}
		fmt.Fprintf(a.Out, "moved its public key to retiredPublicKeys in %s (audit-only; the SDK never trusts it); rebuild + deploy so the SDK stops trusting it\n", cfg.Path)
	}
	return nil
}

func findMember(ctx context.Context, c *api.Client, orgID, email string) (*api.Member, error) {
	members, err := c.Members(ctx, orgID)
	if err != nil {
		return nil, err
	}
	for i := range members {
		if strings.ToLower(members[i].Email) == email {
			return &members[i], nil
		}
	}
	return nil, fmt.Errorf("%s is not a member of this org", email)
}

// ---- unlock / lock ----

func (a *App) cmdUnlock() *cobra.Command {
	var ttl time.Duration
	cmd := &cobra.Command{
		Use:   "unlock",
		Short: "Decrypt your user key once and cache it in the keystore for a while",
		Long: `Decrypts your user key with the passphrase and stores the decrypted X25519
private key in the OS keychain (or the 0600 fallback file) with an expiry.
Commands that need to sign reuse it until it expires or you run "envfront lock".
Trade-off: while unlocked, anything running as your OS user can read it.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			cfg, err := a.loadConfigOpt()
			if err != nil {
				return err
			}
			c, apiURL, err := a.client(cfg)
			if err != nil {
				return err
			}
			priv, err := a.userKey(ctx, c, apiURL, true)
			if err != nil {
				return err
			}
			st, err := a.store()
			if err != nil {
				return err
			}
			if err := keystore.SaveUnlocked(st, apiURL, priv, ttl); err != nil {
				return err
			}
			fmt.Fprintf(a.Err, "Unlocked for %s. Run `envfront lock` to clear early.\n", ttl)
			return nil
		},
	}
	cmd.Flags().DurationVar(&ttl, "ttl", 15*time.Minute, "how long to stay unlocked")
	return cmd
}

func (a *App) cmdLock() *cobra.Command {
	return &cobra.Command{
		Use:   "lock",
		Short: "Forget the cached user key",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := a.loadConfigOpt()
			if err != nil {
				return err
			}
			st, err := a.store()
			if err != nil {
				return err
			}
			if err := keystore.ClearUnlocked(st, a.apiURL(cfg)); err != nil {
				return err
			}
			fmt.Fprintln(a.Err, "Locked.")
			return nil
		},
	}
}

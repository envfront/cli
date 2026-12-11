package cli

import (
	"errors"
	"fmt"
	"maps"
	"strings"

	"github.com/envfront/bundle"
	"github.com/envfront/cli/internal/api"
	"github.com/spf13/cobra"
)

// ---- set ----

// cmdSet edits single keys of the draft. `push` replaces the whole draft from
// a file; this merges, which is what a person (or an agent) changing one value
// wants.
func (a *App) cmdSet() *cobra.Command {
	var env string
	var unset []string
	cmd := &cobra.Command{
		Use:   "set [KEY=VALUE]...",
		Short: "Change single keys of the draft, keeping the rest (does not publish)",
		Example: `  envfront set API_URL=https://api.example.com FEATURE_X=true
  envfront set --env staging --unset OLD_FLAG`,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			set := map[string]string{}
			for _, kv := range args {
				k, v, ok := strings.Cut(kv, "=")
				if !ok || k == "" {
					return fmt.Errorf("%q: expected KEY=VALUE", kv)
				}
				set[k] = v
			}
			if len(set) == 0 && len(unset) == 0 {
				return errors.New("nothing to change: pass KEY=VALUE or --unset KEY")
			}
			for _, k := range unset {
				if _, both := set[k]; both {
					return fmt.Errorf("%s is both set and unset", k)
				}
			}
			if err := bundle.ValidateValues(set); err != nil {
				return err
			}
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
			cur, err := c.Draft(ctx, cfg.ProjectID, env)
			if err != nil {
				return err
			}
			next := maps.Clone(cur.Values)
			maps.Copy(next, set)
			var missing []string
			for _, k := range unset {
				if _, ok := next[k]; !ok {
					missing = append(missing, k)
				}
				delete(next, k)
			}
			updated := !maps.Equal(next, cur.Values)
			if updated {
				if _, err := c.PutDraft(ctx, cfg.ProjectID, env, next, cur.BaseVersion); err != nil {
					if api.IsCode(err, "draft_conflict") {
						return fmt.Errorf("draft changed on the server since read; re-run set: %w", err)
					}
					return err
				}
			}
			old, err := a.latestValues(ctx, c, cfg, e)
			if err != nil {
				return err
			}
			ch := diffValues(old, next)
			if a.jsonOut {
				return a.printJSON(map[string]any{
					"env": env, "updated": updated, "not_in_draft": missing, "draft_values": len(next),
					"draft_digest": draftDigest(next), "latest_version": e.LatestVersion, "changes": ch,
				})
			}
			for _, k := range missing {
				fmt.Fprintf(a.Err, "%s %s is not in the draft\n", a.UI.Yellow("note:"), k)
			}
			if !updated {
				fmt.Fprintf(a.Err, "draft unchanged: %d values (%s)\n", len(next), env)
			} else {
				fmt.Fprintf(a.Err, "draft updated: %d values (%s)\n", len(next), env)
			}
			if len(ch) == 0 {
				fmt.Fprintf(a.Err, "no changes (draft == v%d)\n", e.LatestVersion)
				return nil
			}
			fmt.Fprintf(a.Err, "draft vs v%d:\n", e.LatestVersion)
			a.printChanges(ch)
			fmt.Fprintf(a.Err, "Publish with `envfront publish --env %s`.\n", env)
			return nil
		},
	}
	cmd.Flags().StringVar(&env, "env", "", "environment slug")
	cmd.Flags().StringArrayVar(&unset, "unset", nil, "remove this key from the draft (repeatable)")
	return cmd
}

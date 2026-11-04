package cli

import (
	"errors"
	"fmt"
	"time"

	"github.com/feenv/frontend-env-cli/internal/api"
	"github.com/feenv/frontend-env-cli/internal/keystore"
	"github.com/spf13/cobra"
)

func (a *App) cmdLogin() *cobra.Command {
	var token string
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Log in via device flow and store the token in the OS keychain",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			cfg, err := a.loadConfigOpt()
			if err != nil {
				return err
			}
			apiURL := a.apiURL(cfg)
			st, err := a.store()
			if err != nil {
				return err
			}
			if token == "" {
				anon := api.New(apiURL, "", a.HTTP)
				ds, err := anon.DeviceStart(ctx)
				if err != nil {
					return err
				}
				fmt.Fprintf(a.Err, "Open %s and enter code: %s\n", a.UI.Bold(ds.VerificationURI), a.UI.Bold(ds.UserCode))
				fmt.Fprintln(a.Err, "Waiting for approval...")
				interval := time.Duration(ds.Interval) * time.Second
				if interval <= 0 {
					interval = 5 * time.Second
				}
				deadline := a.Now().Add(time.Duration(ds.ExpiresIn) * time.Second)
				for {
					res, err := anon.DevicePoll(ctx, ds.DeviceCode)
					if err == nil {
						token = res.Token
						break
					}
					if errors.Is(err, api.ErrDevicePending) {
						if a.Now().After(deadline) {
							return errors.New("device code expired; run `feenv login` again")
						}
						a.Sleep(interval)
						continue
					}
					if errors.Is(err, api.ErrDeviceExpired) {
						return errors.New("device code expired; run `feenv login` again")
					}
					return err
				}
			}
			c := api.New(apiURL, token, a.HTTP)
			me, err := c.Me(ctx)
			if err != nil {
				return fmt.Errorf("token rejected: %w", err)
			}
			if err := keystore.SaveToken(st, apiURL, token); err != nil {
				return err
			}
			fmt.Fprintf(a.Err, "Logged in as %s (%s)\n", me.User.Email, apiURL)
			return nil
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "store a personal access token instead of using device flow")
	return cmd
}

func (a *App) cmdWhoami() *cobra.Command {
	return &cobra.Command{
		Use:   "whoami",
		Short: "Show the current user and orgs",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := a.loadConfigOpt()
			if err != nil {
				return err
			}
			c, apiURL, err := a.client(cfg)
			if err != nil {
				return err
			}
			me, err := c.Me(cmd.Context())
			if err != nil {
				return err
			}
			if a.jsonOut {
				return a.printJSON(me)
			}
			fmt.Fprintf(a.Out, "%s  %s\napi: %s\nuser key: %v\n", me.User.Email, me.User.Name, apiURL, me.User.HasUserKey)
			for _, o := range me.Orgs {
				fmt.Fprintf(a.Out, "  org %-24s %-9s %-5s role=%s\n", o.Slug, o.Kind, o.Plan, o.Role)
			}
			return nil
		},
	}
}

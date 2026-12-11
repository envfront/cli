# When a release is rejected

Every release, from every source (embedded at build time, `localStorage`, fetch, SSE), goes through the same checks. A rejected release changes nothing: the app keeps the last good values and the SDK reports `on('error', { reason })`. The CLI prints the reason and exits `2`.

| Reason              | Meaning                                                                                                        | What to do                                                                                                                             |
| ------------------- | -------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `unknown_key`       | The release is signed by a key that is not in `publicKeys`                                                     | Usually a key rotation the app has not been rebuilt for. Ask the developer whether a rotation is in progress. Do not add keys yourself |
| `bad_sig`           | The signature does not match the bytes                                                                         | The release was altered after signing. Report it as a security finding                                                                 |
| `rollback`          | The version is not greater than the one already held                                                           | An older release was served again. Report it. Do not clear `localStorage` or `~/.envfront/heads.json` to make it pass                  |
| `bad_chain`         | A release does not link to its predecessor (`envfront audit`)                                                  | History was rewritten. Report it                                                                                                       |
| `mismatch`          | The payload is for another project or environment; or `publish_via` on the server differs from `envfront.json` | Check `projectId` and the environment name in the app's config. A changed `publish_via` nobody intended is an incident                 |
| `future`            | `issued_at` is more than 300 s ahead                                                                           | Clock skew on the publishing or the reading machine                                                                                    |
| `stale`             | `expires_at` has passed                                                                                        | With `onStale: 'warn'` it is applied with a warning, with `'reject'` it is not. The developer publishes a fresh release                |
| `bad_format`        | The payload is not valid (bad key name, non-string value)                                                      | Keys must match `^[A-Z][A-Z0-9_]*$`                                                                                                    |
| `too_large`         | A size guard tripped (payload over 1 MiB, a value over 8 KiB, over `maxPayload`)                               | Shrink the value; large blobs do not belong in env                                                                                     |
| `unsupported`       | `@envfront/core/light` on a runtime without WebCrypto Ed25519                                                  | Use the default `@envfront/core` entry                                                                                                 |
| `not_found`         | No release yet for this environment (404)                                                                      | The developer publishes the first release                                                                                              |
| `network`, `sse`    | Transport errors                                                                                               | The SDK retries, falls back to polling and keeps the last good values. Check the delivery URL (`cdnUrl` / `baseUrl`) and connectivity  |
| `override_disabled` | `env.override()` without `devOverrides: true`                                                                  | Pass `devOverrides: import.meta.env.DEV`                                                                                               |

`on('gap', { from, to })` is not an error: the client skipped versions and still applied the newest.

## Build fails in `@envfront/vite`

- "nothing to embed" or a 404: the environment has no release, or the build has no network. First release: the developer publishes. No network in CI: commit `.envfront/embedded.json` and set `ENVFRONT_OFFLINE=1`.
- A verification reason from the table: see the table. `optional: true` is for a project without a first release, not for this.
- The wrong environment is embedded: the plugin takes `ENVFRONT_ENV`, then `environments.default`, then `production`.

## Values do not update in an open tab

1. Was the change published? `envfront diff` shows changes that are still only in the draft.
2. Does the published version reach the CDN? `envfront pull --format json` shows the version apps receive.
3. Is the app on the same project and environment? Compare `env.meta` (version, hash, source) in the browser with the pull.
4. Is `realtime: false` set? Then updates arrive with the next poll (`pollInterval`, default 60 s). Hidden tabs reconnect on focus.
5. Listen to `env.on('error', console.warn)`: a rejected release explains itself there.

## CLI errors that are not trust failures (exit `1`)

| Message or code                                | Next step                                                                                   |
| ---------------------------------------------- | ------------------------------------------------------------------------------------------- |
| not logged in                                  | The developer runs `envfront login`                                                         |
| `draft_conflict`                               | Someone changed the draft meanwhile: read it again, then re-apply                           |
| user key is locked, wrong passphrase, no grant | The developer unlocks (`envfront unlock`) or asks a signer for `envfront key grant <email>` |
| `insufficient_role`                            | Their role or token scope is too low for this action                                        |
| `cli_only`, `session_required`                 | The action is only allowed from the CLI, or only from the dashboard                         |
| `plan_limit`, `billing_read_only`              | A plan or billing matter for the developer                                                  |

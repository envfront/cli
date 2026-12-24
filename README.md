# envfront CLI

`envfront`: the CLI for [envfront](https://envfront.app), signed runtime env for frontends. Sign releases locally with a key only your team holds, publish from CI, pull verified values for local dev, and audit the release chain.

Docs: <https://envfront.app/docs>. The release format and key formats it signs and verifies live in [`github.com/envfront/bundle`](https://github.com/envfront/bundle).

## Install

```sh
brew install envfront/tap/envfront                       # macOS and Linux
go install github.com/envfront/cli/cmd/envfront@latest   # anywhere else; needs Go 1.27 or newer
```

The Homebrew formula is in [`envfront/homebrew-tap`](https://github.com/envfront/homebrew-tap). It builds the tagged source of this repository, and its bottles are built in that repository's CI: what you install is compiled from what you can read here.

## Quickstart

```sh
envfront login                      # device flow; token goes to the OS keychain
envfront key setup                  # one-time: your user key (passphrase + recovery key)
envfront init                       # link an existing project: writes envfront.json

envfront push --from .env.production        # replace the draft with a file
envfront set API_URL=https://api.example.com   # or change single keys
envfront diff                               # draft vs latest release
envfront publish --env production           # sign locally, create release v(N+1)

envfront pull --prefix VITE_ -o .env.envfront  # verified values for local dev
envfront run --prefix VITE_ -- vite         # or inject straight into a process
envfront audit                              # verify the whole chain + local head
```

`envfront.json` is committed. Its `publicKeys` is the trust anchor your SDK and this CLI verify against: review changes to it like you review a lockfile.

### Create a project from the CLI (no dashboard)

```sh
envfront login                                   # device-flow tokens carry read,write,publish,admin
envfront key setup                               # once per account
cd my-app
envfront project create --org acme --name "My App" --init
#   generates the Ed25519 signing key on this machine, wraps its seed for your
#   user key (self-grant), registers only the public half, writes envfront.json
envfront push --from .env.production
envfront publish -y
```

`project create` needs a token with the `admin` scope (login tokens have it; org tokens must be created with `read,write,publish,admin`) and the team-admin role. Free plans are limited to 3 projects (`402 plan_limit`).

The whole flow works without ever opening the dashboard, so a team that wants to keep browser JavaScript away from its keys can run `login → key setup → project create --init → push → publish` and then switch the project to CLI-only mode (one-time, in the dashboard, or ask an org owner).

## Commands

| Command                                                                            | What it does                                                                              |
| ---------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| `login [--token T]`                                                                | Device flow (or store a PAT). Token stored in OS keychain                                 |
| `whoami`                                                                           | Current user + orgs                                                                       |
| `init [--org --team --project --env --force]`                                      | Write `envfront.json`                                                                     |
| `key setup`                                                                        | Create your X25519 user key; prints the recovery key once                                 |
| `key gen [--project] [--activate]`                                                 | New Ed25519 signing key, registered + self-granted, added to `envfront.json`              |
| `key grant <email>` / `key revoke <email>`                                         | Wrap the signing key for a teammate / remove their grant                                  |
| `key export [-o file]`                                                             | Raw 32-byte seed for CI (`ENVFRONT_SIGNING_KEY`). Audit-logged                            |
| `key rotate [--activate [--kid]] [--retire <kid>]`                                 | Three-step rotation: new key + re-grants → activate → retire (see runbook)                |
| `unlock [--ttl 15m]` / `lock`                                                      | Cache / clear the decrypted user key                                                      |
| `pull [--env] [--format env\|json] [-o] [--prefix]`                                | Fetch latest from the CDN, verify, print                                                  |
| `push [--env] --from .env`                                                         | Replace the draft with a dotenv file (no publish)                                         |
| `set [KEY=VALUE]... [--unset KEY]... [--env]`                                      | Change single keys of the draft, keep the rest (no publish)                               |
| `diff [--env]`                                                                     | Draft vs latest release                                                                   |
| `publish [--env] [--from file] [-y] [--expires-days N] [--kid] [--expect-draft D]` | Sign + publish. `--expect-draft`: only if the draft still has this digest (`diff --json`) |
| `verify <envelope.json> [--public-key K]...`                                       | Offline verification                                                                      |
| `audit [--env]`                                                                    | Download chain, verify every signature and link, compare with the local head              |
| `run [--env] [--prefix] -- cmd...`                                                 | Pull + verify, inject values into the child environment                                   |
| `releases [--env] [--limit]`                                                       | List releases (`--json` includes `issued_at` / `expires_at`)                              |
| `project create --org O --name N [--slug] [--team] [--init]`                       | New project; signing key generated locally, self-granted; `--init` writes `envfront.json` |
| `project show`                                                                     | Project, publish mode, signing keys with grant counts                                     |
| `env list` / `env create <slug> [--protected]` / `env show [slug]`                 | Environments                                                                              |
| `grant list [--kid]`                                                               | Who holds which signing key                                                               |
| `webhook list\|add <url>\|rm\|enable\|disable\|test\|deliveries`                   | Publish webhooks (HMAC-signed generic, or Slack)                                          |
| `token list` / `token revoke <id>`                                                 | Your personal access tokens, incl. device-flow logins                                     |
| `verify-webhook --secret S --signature H [--body B]`                               | Check an `X-Envfront-Signature` header like a receiver would (exit 2 on fail)             |
| `org list` / `org show [org]`                                                      | Orgs; plan, limits, billing status, this month's usage (read-only)                        |
| `team list [--org]` / `member list [--org]`                                        | Teams, members with roles and user-key status (read-only)                                 |
| `usage [--org] [--from --to]`                                                      | Delivery requests / SSE peak / bytes per day and project                                  |
| `audit-log [--org] [--from --to] [--format csv\|jsonl] [-o file]`                  | Export the org audit log                                                                  |
| `mcp [--read-only] [--allow-publish]`                                              | Model Context Protocol server on stdio for AI coding agents                               |

Global flags: `--api`, `--cdn`, `--config`, `--json`, `--no-color`, `--strict` (default on when `CI=true`).

`--org` on the read-only org commands defaults to the linked project's org (`envfront.json`), or to your only org. Membership, invites, roles, billing and org settings are **session-only** on the server: tokens cannot change them, so there are no `member add`/`invite` commands; use the dashboard. `audit-log` may also be refused with `session_required` depending on the server policy; the CLI then points you to the dashboard export.

`pull` and `run` take `--reject-stale` (exit 2 when the release is past its `expires_at`; otherwise just a warning) and `pull --env-file` is an alias of `-o`.

Environment variables:

| Var                                    | Purpose                                                                                                    |
| -------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `ENVFRONT_TOKEN`                       | PAT; overrides the keychain. Scopes: `read`, `write`, `publish`, `admin` (device-flow logins get all four) |
| `ENVFRONT_SIGNING_KEY`                 | Raw Ed25519 seed (base64url / base64 / hex). Skips user key + grants                                       |
| `ENVFRONT_PASSPHRASE`                  | Key passphrase for non-interactive use                                                                     |
| `ENVFRONT_API_URL`, `ENVFRONT_CDN_URL` | Override `envfront.json` URLs                                                                              |
| `ENVFRONT_HOME`                        | State dir (default `~/.envfront`): `heads.json`, fallback credentials                                      |
| `ENVFRONT_KEYSTORE`                    | `file` forces the 0600 file backend instead of the OS keychain                                             |

## AI coding agents

`envfront mcp` serves the linked project to an agent (Claude Code, Cursor, Codex, Gemini CLI, VS Code, ...) over the Model Context Protocol on stdio:

```sh
claude mcp add --transport stdio envfront -- envfront mcp
```

```json
{ "mcpServers": { "envfront": { "command": "envfront", "args": ["mcp"] } } }
```

| Tool                                            | What it does                                                                          |
| ----------------------------------------------- | ------------------------------------------------------------------------------------- |
| `status`, `values`, `diff`, `releases`, `audit` | Read: project and login, published values (verified), draft diff, history, chain      |
| `set`                                           | Edit single keys of the draft. Off with `--read-only`                                 |
| `publish`                                       | Only with `--allow-publish`, only unprotected environments, only with an unlocked key |

A draft is not live, so by default the agent prepares a change and you run `envfront publish`. The passphrase, the signing key and the token never pass through the model: the commands behind the tools cannot prompt. With `--allow-publish`, unlock first (`envfront unlock`) and `envfront lock` when done; `publish` takes the `draft_digest` of the diff you were shown and refuses a draft that changed since.

[`skills/envfront`](skills/envfront) is an [Agent Skill](https://agentskills.io) that teaches an agent the SDK wiring, the CLI and the rules. Claude Code installs skill and MCP server together:

```
/plugin install envfront --marketplace envfront/cli
```

Other agents: `npx skills add envfront/cli`, or copy the folder into the agent's skills directory. Details: <https://envfront.app/docs/agents>.

## Key rotation runbook

Rotation keeps the app verifying throughout: both keys are trusted until the old one is retired.

```sh
envfront key rotate                       # 1. new key, self-grant, re-grant every current signer,
                                       #    envfront.json publicKeys = [old, new]
# rebuild + deploy the app with both public keys (envfront.json / @envfront/vite picks them up)
envfront key rotate --activate            # 2. new releases are signed with the new key
# wait until every client runs the new build
envfront key rotate --retire k_<old>      # 3. retired server-side, removed from envfront.json; rebuild once more
```

Step 1 needs your user key (passphrase or `envfront unlock`); `ENVFRONT_SIGNING_KEY` cannot create grants. Signers whose public key cannot be fetched are skipped and listed; re-grant them later with `envfront key grant <email> --kid k_<new>`. Retiring the active key is refused (`key_active`).

## CLI-only mode

A project can be set to `publish_via: cli` in the dashboard. The server then refuses to sign, grant, or hand out wrapped keys to browser sessions; only tokens (this CLI) can. `envfront init` records the mode in `envfront.json` as `publishVia`. Every command that reads the project compares it with the server and prints a red warning when it changed; with `--strict` (automatic when `CI=true`) it exits 2 instead, so a pipeline stops if someone flipped the project back to dashboard mode. Treat an unexpected flip as an incident: rotate the key.

## Webhooks

```sh
envfront webhook add https://ci.example.com/envfront     # prints the secret once
envfront webhook test wh_...
envfront webhook deliveries wh_...
```

Every generic delivery carries `X-Envfront-Signature: t=<unix>,v1=<hex>` where `v1 = HMAC-SHA256(secret, "<t>." + body)`. Verify it before trusting the body, and reject deliveries older than 5 minutes:

```sh
envfront verify-webhook --secret "$ENVFRONT_WEBHOOK_SECRET" --signature "$SIG" --body-file req.json
```

`internal/webhook` is the reference implementation (pinned test vector: secret `whsec_test`, `t=1730700000`, body `{"a":1}`). Slack URLs (`hooks.slack.com`) receive a plain `{"text": ...}` message and are not signed.

## CI (GitHub Actions)

Publishing from a pipeline:

```yaml
- uses: actions/setup-go@v7
  with: { go-version: stable }
- run: go install github.com/envfront/cli/cmd/envfront@latest
- run: envfront publish --env production --from .env.production -y
  env:
    ENVFRONT_TOKEN: ${{ secrets.ENVFRONT_TOKEN }}             # PAT with scope "publish"
    ENVFRONT_SIGNING_KEY: ${{ secrets.ENVFRONT_SIGNING_KEY }} # from `envfront key export`
```

Gate deploys on the chain: `envfront audit` exits 2 if the server's history no longer matches what this machine saw before. With `CI=true` the CLI is also strict about `publish_via` (exit 2 if the project was switched away from CLI-only mode).

This repo's own CI (`.github/workflows/ci.yml`) runs gofmt/vet/test on Linux and macOS and a `goreleaser --snapshot` build; `rerun.yml` runs a job again when GitHub gave it no runner (its hosted macOS runners are short); `release.yml` drafts a GitHub release with the binaries on `v*` tags. The Homebrew formula is not pushed from here: [`envfront/homebrew-tap`](https://github.com/envfront/homebrew-tap) picks up the new tag and builds it from source.

## Exit codes

| Code | Meaning                                                                                                                  |
| ---- | ------------------------------------------------------------------------------------------------------------------------ |
| 0    | OK                                                                                                                       |
| 1    | Generic error (network, auth, usage, API error)                                                                          |
| 2    | **Verification failure**: `bad_sig`, `unknown_key`, `rollback`, `bad_chain`, `mismatch`, `future`, `stale`, `bad_format` |
| n    | `envfront run`: the child's exit code                                                                                    |

## How signing works here

- Releases are signed over the exact payload bytes with `"envfront/release/v1\n"` prepended (see `github.com/envfront/bundle`). The server stores bytes as-is and only relays.
- Your **user key** (X25519) is encrypted with Argon2id(passphrase) and a recovery key; the server stores only ciphertext.
- A project **signing key** (Ed25519) is wrapped per teammate (**grant**). The wrapped secret is the 32-byte Ed25519 seed. Only someone who already holds a grant can create one for you: the server, and any admin without a grant, cannot.
- `publish` resolves the key as: `ENVFRONT_SIGNING_KEY` → otherwise your grant unwrapped with your user key.
- `pull`/`run`/`audit` store the last observed `{version, hash}` per project/env in `~/.envfront/heads.json` and refuse rollbacks and rewritten history (exit 2).

## Keystore trade-off (`unlock`)

`envfront unlock` decrypts your user key once and stores the **decrypted X25519 private key** in the OS keychain (or the 0600 fallback file) with an expiry (default 15 min). Any process running as your OS user can read it while unlocked. If that is unacceptable, skip `unlock`: every signing command then prompts for the passphrase (or reads `ENVFRONT_PASSPHRASE`). A memory-only agent is planned.

When no OS keychain is available (headless Linux, some CI), the CLI warns once and uses `$ENVFRONT_HOME/credentials.json` (0600).

## Development

```sh
make build && ./bin/envfront --help
make test
make lint
```

The CLI imports `github.com/envfront/bundle` (release format) and `github.com/envfront/bundle/keys` (key formats) at the version pinned in `go.mod`; there is no `replace` directive, so `go install github.com/envfront/cli/cmd/envfront@latest` works.


### `retiredPublicKeys`

`envfront key rotate --retire <kid>` moves the old public key from `publicKeys` to `retiredPublicKeys`. The SDK never reads that list; only `envfront audit` uses it so historical releases signed with retired keys still verify offline.


## Security notes

- Secrets on disk: the keystore file fallback is `0600` in a `0700` directory, written via temp file + rename. `pull -o`, `key export -o` and `audit-log -o` force `0600` even when the target already exists with looser permissions. `~/.envfront/heads.json` is written atomically (temp + rename) so a crash cannot truncate the rollback floor.
- `envfront.json` is the trust anchor: an unparsable `publicKeys` entry fails closed (no verification is skipped); `retiredPublicKeys` are only used by `audit`.
- `ENVFRONT_SIGNING_KEY` and the PAT are never echoed in errors or logs; `key export` prints the seed only to stdout (or a `0600` file) with a warning and is audit-logged server-side.
- `run` executes the child with `exec` (no shell) and forwards signals; injected values are plain environment variables.
- `.env` parsing handles BOM, CRLF, `export`, quoted `#`, multi-line double quotes; keys are validated server-side on publish.
- TLS verification is never disabled. Plain `http://` to a non-loopback API/CDN host prints a warning once per URL (`--strict` does not change this).
- Webhook signature verification uses a constant-time comparison.

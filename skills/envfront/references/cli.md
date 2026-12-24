# CLI cheat sheet

Install: `brew install envfront/tap/envfront` (macOS, Linux), or `go install github.com/envfront/cli/cmd/envfront@latest` (Go 1.27 or newer).

Global flags: `--json` (machine-readable output), `--config <path>` (default: search upward for `envfront.json`), `--api`, `--cdn`, `--strict` (exit `2` on trust warnings; on by default when `CI=true`), `--no-color`.

## Safe for an agent to run

| Command                                                                                                           | What it does                                                              |
| ----------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------- |
| `envfront whoami`                                                                                                 | Current user, orgs, whether a user key exists                             |
| `envfront project show`                                                                                           | Project, publish mode, signing keys and how many signers hold each        |
| `envfront env list` / `env show [slug]`                                                                           | Environments, latest version, whether protected                           |
| `envfront pull [--env E] [--format env\|json] [-o file] [--prefix P]`                                             | Latest release, verified; print or write (`0600`)                         |
| `envfront diff [--env E]`                                                                                         | Draft vs latest release                                                   |
| `envfront set KEY=VALUE ... [--unset KEY] [--env E]`                                                              | Change single keys of the draft, keep the rest. Does not publish          |
| `envfront push [--env E] [--from .env]`                                                                           | Replace the whole draft with a dotenv file. Does not publish              |
| `envfront releases [--env E] [--limit 20]`                                                                        | Release history                                                           |
| `envfront audit [--env E]`                                                                                        | Verify every signature and link of the chain, compare with the local head |
| `envfront verify <envelope.json>`                                                                                 | Offline verification of one release                                       |
| `envfront run [--env E] [--prefix P] -- cmd...`                                                                   | Pull + verify, run `cmd` with the values in its environment               |
| `envfront org list` / `org show`, `team list`, `member list`, `usage`, `grant list`, `token list`, `webhook list` | Read-only listings                                                        |

## The developer runs these

| Command                                                                 | Why not an agent                                                                                                                               |
| ----------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `envfront login`                                                        | Device flow in their browser; stores a token in the OS keychain                                                                                |
| `envfront key setup`                                                    | Asks for a new passphrase and prints the recovery key once                                                                                     |
| `envfront unlock [--ttl 15m]` / `lock`                                  | Asks for the passphrase; caches the decrypted user key                                                                                         |
| `envfront publish [--env E] [-y] [--expires-days N] [--expect-draft D]` | Signs and releases to running apps. Asks to confirm unless `-y`; `--expect-draft` refuses a draft whose `draft_digest` (`diff --json`) changed |
| `envfront init`, `project create ... --init`                            | Chooses or creates the project; writes the trust anchor into `envfront.json`                                                                   |
| `envfront key gen` / `grant` / `revoke` / `rotate`                      | Changes who can sign and which keys the app trusts                                                                                             |
| `envfront key export`                                                   | Prints the raw signing key                                                                                                                     |
| `envfront env create`, `webhook add` / `rm`, `token revoke`             | Changes project setup                                                                                                                          |

## Exit codes

| Code | Meaning                                                                                                                                              |
| ---- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0    | OK                                                                                                                                                   |
| 1    | Network, auth, usage or API error                                                                                                                    |
| 2    | Verification or trust failure: `bad_sig`, `unknown_key`, `rollback`, `bad_chain`, `mismatch`, `future`, `stale`, `bad_format`, changed `publish_via` |
| n    | `envfront run`: the child's exit code                                                                                                                |

## Environment variables

`ENVFRONT_TOKEN` (personal access token, overrides the keychain), `ENVFRONT_SIGNING_KEY` (raw signing seed, CI only), `ENVFRONT_PASSPHRASE`, `ENVFRONT_API_URL`, `ENVFRONT_CDN_URL`, `ENVFRONT_HOME` (state directory, default `~/.envfront`), `ENVFRONT_KEYSTORE=file`. Do not print, set or log the first three.

## Publishing from CI

```yaml
- uses: actions/setup-go@v7
  with: { go-version: stable }
- run: go install github.com/envfront/cli/cmd/envfront@latest
- run: envfront publish --env production --from .env.production -y
  env:
    ENVFRONT_TOKEN: ${{ secrets.ENVFRONT_TOKEN }}             # token with scope "publish"
    ENVFRONT_SIGNING_KEY: ${{ secrets.ENVFRONT_SIGNING_KEY }} # from `envfront key export`, run once by a signer
```

`envfront audit --env production` before a deploy stops the pipeline (exit `2`) when the chain no longer matches what the runner saw last time.

## Key rotation, in three steps the developer runs

```sh
envfront key rotate                    # new key, envfront.json publicKeys = [old, new]
# rebuild and deploy the app with both keys
envfront key rotate --activate         # new releases use the new key
# wait until every client runs the new build
envfront key rotate --retire k_<old>   # then rebuild once more
```

## MCP server

`envfront mcp` serves the linked project over the Model Context Protocol on stdio: `status`, `values`, `diff`, `releases`, `audit`, `set`. `--read-only` drops `set`. `--allow-publish` adds `publish` for unprotected environments; it needs an unlocked key, never asks for the passphrase, and takes the `draft_digest` of the diff the developer approved.

Full reference: <https://envfront.app/docs/cli.md>

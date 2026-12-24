---
name: envfront
description: Work with envfront, which delivers a frontend's environment values at runtime as releases signed with the team's own key and verified by the SDK inside the app, so a value changes without a rebuild. Use when the user mentions envfront, envfront.json, an @envfront/* package, the envfront CLI or its MCP server; wants runtime env or config for a Vite, React, Vue, Svelte or Next.js app without rebuilding; asks to read, change, diff, publish or pull env values; or when an app or a build rejects a release (bad_sig, unknown_key, rollback, stale, mismatch).
license: MIT
---

# envfront

envfront moves a frontend's environment values out of the build. A **project** is one app; it has **environments** (`production`, `staging`, ...). Editing values changes a **draft**. Publishing signs the draft with an Ed25519 key that only the developer's team holds and appends an immutable **release**. The app loads the latest release from a CDN, the SDK verifies it against the public key compiled into the app, applies it, and keeps listening for the next one. The servers only store and forward signed bytes.

`envfront.json` in the repository links it to a project. Its `publicKeys` are the trust anchor for the SDK, the Vite plugin and the CLI.

## Rules that do not bend

1. **Never touch key material.** Do not ask for, read, print or store the key passphrase, the recovery key, a signing key (`ENVFRONT_SIGNING_KEY`, the output of `envfront key export`) or a token. Do not set `ENVFRONT_PASSPHRASE`. When a command needs the passphrase, the developer types it in their own terminal.
2. **The developer runs the commands that create or unlock keys**: `envfront login`, `key setup` (prints a recovery key once), `key gen`, `key grant`, `key export`, `key rotate`, `unlock`, `project create`. Explain what they do and give the exact command; do not run them.
3. **Every value is public.** It ships to the browser. If asked to store a private API key, a database URL or any credential, say that it does not belong in a frontend at all and do not add it.
4. **Publishing is the developer's decision.** A release reaches every running app within seconds and cannot be withdrawn, only followed by another one. Publish only when the developer asked for that environment in this conversation and has seen the diff. A protected environment (`production` is protected by default) is always published by the developer: hand them `envfront publish --env <env>`.
5. **A verification failure is a finding, not an obstacle.** `bad_sig`, `unknown_key`, `rollback`, `bad_chain`, `mismatch`, `future`, a changed `publish_via`, CLI exit code `2`: stop and report it. Never make it pass by editing `publicKeys`, adding `--no-check`, setting `optional: true`, catching the error or clearing caches.
6. **Do not edit `publicKeys` or `publishVia` in `envfront.json` by hand.** The CLI writes them (`init`, `key gen`, `key rotate`). A diff to that file deserves the attention a lockfile gets.

## Find out where things stand

Look for `envfront.json` (search upward from the working directory). Then:

| Question                       | MCP tool (server `envfront`) | CLI                                                                                  |
| ------------------------------ | ---------------------------- | ------------------------------------------------------------------------------------ |
| Linked? logged in? which envs? | `status`                     | `envfront whoami --json`, `envfront project show --json`, `envfront env list --json` |
| What do apps receive now?      | `values`                     | `envfront pull --format json [--env E]`                                              |
| What would publishing change?  | `diff`                       | `envfront diff --json [--env E]`                                                     |
| Change keys of the draft       | `set`                        | `envfront set KEY=VALUE ... [--unset KEY] [--env E]`                                 |
| History                        | `releases`                   | `envfront releases --json [--env E]`                                                 |
| Is the chain intact?           | `audit`                      | `envfront audit [--env E]`                                                           |
| Publish                        | `publish`, only if listed    | the developer: `envfront publish --env E`                                            |

Prefer the MCP tools when the server is connected; they run the same CLI code. Without `--env` everything uses `environments.default` of `envfront.json`.

- No CLI: `brew install envfront/tap/envfront` (macOS, Linux), or `go install github.com/envfront/cli/cmd/envfront@latest` (Go 1.27 or newer).
- "not logged in": ask the developer to run `envfront login`.
- No `envfront.json`: the developer runs `envfront init` (existing project) or `envfront project create --org <org> --name "<name>" --init` (new one; needs `envfront key setup` once per account).

## Change values

1. Read the current state: `values` and `diff` (the draft may already hold someone's pending change).
2. Edit single keys with `set`. Keys match `^[A-Z][A-Z0-9_]*$`, values are strings. `envfront push --from <file>` replaces the whole draft with a dotenv file: use it only when the developer wants exactly that file.
3. Show the resulting diff. Keep its `draft_digest`: it names exactly the draft you showed.
4. Publishing: tell the developer the command (`envfront publish --env <env>`), or, if the `publish` tool exists and they said yes to that diff, call it with that `draft_digest`. When it answers that the draft changed, show the new diff and ask again. Never work around a refusal.

Nothing reaches an app before step 4. Say so when you report: "the draft is updated, not live yet".

## Add envfront to an app

Vite + React, the shortest path (other frameworks and SSR: [references/sdk.md](references/sdk.md)):

```sh
bun add @envfront/core @envfront/react    # or npm / pnpm / yarn
bun add -d @envfront/vite
```

```ts
// vite.config.ts
import envfront from '@envfront/vite'
export default defineConfig({ plugins: [react(), envfront()] }) // reads envfront.json
```

```ts
// src/env.ts (import it first in the entry file)
import { createEnv } from '@envfront/core'
import type { EnvfrontEnv } from './envfront' // generated by the plugin: src/envfront.d.ts

export const env = createEnv<EnvfrontEnv>({ ...__ENVFRONT_CONFIG__, embedded: __ENVFRONT_EMBEDDED__ })
```

```tsx
// src/main.tsx
import { EnvProvider, useEnvValue } from '@envfront/react'
import { env } from './env'

<EnvProvider env={env} fallback={<p>loading…</p>}><App /></EnvProvider>

const apiUrl = useEnvValue('API_URL') // re-renders when a new release changes API_URL
```

At build time the plugin fetches the latest release, verifies it, embeds it (first paint already has verified values) and generates the key types. It fails the build when verification fails, in dev too. That needs at least one published release: if there is none, the developer publishes first.

Commit `envfront.json`. Add `.envfront/` to `.gitignore` unless CI builds without network (then commit `.envfront/embedded.json` and build with `ENVFRONT_OFFLINE=1`).

## Move build-time env to runtime

For each `import.meta.env.VITE_X` / `process.env.NEXT_PUBLIC_X`:

- A public value that should change without a rebuild (API base URL, feature flag, public key of a third-party service, CDN host): add the key to the draft and read it with `useEnvValue('X')` / `env.get('X')`.
- A value needed before the app starts or by the bundler itself (base path, build mode, sourcemap switches): leave it in the build.
- A secret: it must not be in the frontend bundle today either. Flag it instead of moving it.

Values arrive asynchronously in principle. Code that read a constant at module scope must now read inside a component, after `await env.ready`, or subscribe (`env.subscribe`, `useEnvValue`). Code that cannot change yet keeps working with `envfront run --prefix VITE_ -- vite`, which injects verified values as `VITE_*` process env.

## Local development

- `envfront pull --prefix VITE_ -o .env.envfront` writes verified values to a `0600` file; `envfront run --prefix VITE_ -- <cmd>` injects them into a process.
- `createEnv({ ..., devOverrides: import.meta.env.DEV })` enables `env.override({ API_URL: 'http://localhost:3000' })` and `?__envfront_env=staging`. Both are inert in production builds; never enable them unconditionally.

## When a release is rejected

The SDK never throws on data: it reports through `env.on('error', e => ...)` with `e.reason` and keeps the last good values. The CLI exits `2`. Read [references/troubleshooting.md](references/troubleshooting.md) before proposing a fix; most reasons mean "tell the developer", not "change the code".

## More

- [references/sdk.md](references/sdk.md): Vue, Svelte, Next.js / SSR, `@envfront/core/light`, every option.
- [references/cli.md](references/cli.md): commands, environment variables, exit codes, CI, key rotation.
- [references/troubleshooting.md](references/troubleshooting.md): error reasons and what each one calls for.
- Full documentation: <https://envfront.app/llms.txt>

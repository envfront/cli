# SDK wiring by framework

Packages: `@envfront/core` (`createEnv`, verification, fetch + SSE + polling, persistence), `@envfront/react`, `@envfront/vue`, `@envfront/svelte`, `@envfront/vite` (build-time embed + type generation), `@envfront/node` (servers, SSR, edge). Every framework package wraps the same `env` instance from `@envfront/core`.

## The instance

```ts
// src/env.ts
import { createEnv } from '@envfront/core'
import type { EnvfrontEnv } from './envfront' // src/envfront.d.ts, written by @envfront/vite

export const env = createEnv<EnvfrontEnv>({ ...__ENVFRONT_CONFIG__, embedded: __ENVFRONT_EMBEDDED__ })
```

`__ENVFRONT_CONFIG__` is `{ projectId, environment, publicKeys, baseUrl }` from `envfront.json`; `__ENVFRONT_EMBEDDED__` is the release verified at build time. Without the Vite plugin, pass `projectId`, `environment` and `publicKeys` yourself and leave `embedded` out.

| Member                                            | Use                                                                                            |
| ------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| `ready: Promise<void>`                            | Resolves after the first verified apply or the first fetch attempt; never rejects              |
| `get(key)`, `all()`                               | Current values (`string \| undefined`; a frozen snapshot)                                      |
| `subscribe(fn)`                                   | `fn(values, meta)` on every change; returns an unsubscribe function                            |
| `on('change' \| 'error' \| 'gap' \| 'stale', fn)` | Events; `error` carries `reason`                                                               |
| `version`, `hash`, `meta`                         | Of the applied release; `meta.source` is `embedded`, `persisted`, `fetch`, `sse` or `override` |
| `refresh()`, `close()`                            | Force a fetch; stop SSE and polling                                                            |
| `override(values)`                                | Dev only, needs `devOverrides: true`                                                           |

Options worth knowing: `environment` may be a function (`() => location.hostname.startsWith('staging') ? 'staging' : 'production'`); `onStale: 'warn' | 'reject'` decides whether an expired release is still applied; `realtime: false` turns SSE off (polling every `pollInterval`, default 60 s); `persist: 'localStorage' | 'memory'`; `baseUrl` for a self-hosted delivery URL.

`@envfront/core/light` is the same API on WebCrypto Ed25519 (smaller; Chrome 113+, Safari 17+, Firefox 130+, Node 20+). It verifies asynchronously: render after `await env.ready` or behind a provider `fallback`. On a runtime without WebCrypto Ed25519 every release is rejected with reason `unsupported`.

## React

```tsx
import { EnvProvider, useEnv, useEnvValue, useEnvInstance } from '@envfront/react'

<EnvProvider env={env} fallback={<Splash />}><App /></EnvProvider>

const apiUrl = useEnvValue('API_URL')        // re-renders only when API_URL changes
const { values, version, hash } = useEnv()   // whole snapshot
const instance = useEnvInstance()            // the Env itself
```

React 18 or newer. Each hook also takes an explicit `env` argument when there is no provider.

## Vue 3

```vue
<script setup lang="ts">
import { EnvProvider } from '@envfront/vue'
import { env } from './env'
</script>
<template>
  <EnvProvider :env="env">
    <template #fallback><p>Loading env…</p></template>
    <Page />
  </EnvProvider>
</template>
```

```ts
import { useEnv, useEnvValue, useEnvMeta, useEnvReady } from '@envfront/vue'
const apiUrl = useEnvValue('API_URL') // ShallowRef<string | undefined>
```

`provideEnv(env)` in `setup()` replaces the component.

## Svelte 4 and 5

```svelte
<script lang="ts">
  import EnvProvider from '@envfront/svelte/EnvProvider.svelte'
  import { env } from './env'
</script>
<EnvProvider {env}>
  <p slot="fallback">Loading env…</p>
  <Page />
</EnvProvider>
```

```svelte
<script lang="ts">
  import { getEnvContext, envValue } from '@envfront/svelte'
  const apiUrl = envValue(getEnvContext(), 'API_URL') // a svelte/store Readable
</script>
<p>{$apiUrl}</p>
```

Also `envStore(env)`, `envMeta(env)`, `envReady(env)`, `ready(env)` for `{#await}`.

## Vite plugin

```ts
import envfront from '@envfront/vite'
export default defineConfig({ plugins: [envfront()] })
```

Reads `envfront.json`. The environment comes from `ENVFRONT_ENV`, then `environments.default`, then `production`. Options: `typegen` (default `src/envfront.d.ts`, `false` to skip), `cacheFile` (default `.envfront/embedded.json`), `offline` (or `ENVFRONT_OFFLINE=1`: cache only, no network), `optional: true` (do not fail the build when nothing can be embedded: only for a project that has no release yet, never to silence a verification failure).

A release that fails verification fails the build. With the network down the cache is used with a warning.

## Servers, SSR, Next.js

```ts
import { fetchEnv } from '@envfront/node'

const r = await fetchEnv<{ API_URL: string }>({ projectId, environment: 'production', publicKeys })
r.values.API_URL
r.envelope // verified; hand it to the browser as `embedded`
```

`fetchEnv` caches in memory (`cacheTtlMs`, default 30 s) and throws `EnvfrontVerifyError` with a `reason`. `createNodeEnv(...)` is the long-lived polling variant.

Next.js app router: call `fetchEnv()` in a server component, render with `r.values`, and pass `r.envelope` to a client component that calls `createEnv({ projectId, environment, publicKeys, embedded })`. The client verifies the envelope again, so the first paint has verified values and the live connection takes over. Working code: `examples/next-app` in <https://github.com/envfront/sdk>; the other examples there are `vite-react`, `vue-vite`, `svelte-vite` and `hostname-env`.

Full reference: <https://envfront.app/docs/sdk.md>

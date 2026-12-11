# @cloy/sdk — Developer Guide

| Field | Value |
|-------|-------|
| Package name | `@cloy/sdk` |
| Current version | `2.0.2` |
| Entry point | `dist/index.js` |
| Types | `dist/index.d.ts` |
| License | MIT |
| Repository | https://github.com/clovin-security/cloy-sdk-js |

## Dev process

```bash
npm ci
npm run build       # tsc → dist/
npm run dev         # tsc --watch
npm test            # vitest
npm pack --dry-run  # check the tarball contents
```

Publishing (`npm publish --access public`) is done by a Clovin Security maintainer.

## API surface

| Export | Description |
|--------|-------------|
| `CloyClient` | Pipeline HTTP client — runs, status, findings, webhooks |
| `PERSONA_LABELS` | Display names for SDK `PersonaType` personas |
| `resolveAuthHeaders` | Fail-closed auth header builder |
| `CollaborationClient` / `EnterpriseInfraClient` | Integration connector clients |
| `ApiKeysClient` | Tenant API key management (JWT) |

## Credentials, versions, retries

- Key families: `cloy_live_*`, `cloy_test_*` (also `cloy_sk_*`, `cloy_pub_*`) platform keys; `cloy_mcp_*` MCP tokens (McpProtocolClient only);
  `cloy_ext_*` extension tokens; any other token is a session/OAuth bearer. `CloyClient` validates at construction and throws `CloyKeyError`
  (with a `code`) naming the family, never the value. Hooks, events, debug logs and thrown errors carry masked keys only.
- Rotation: pass `keyProvider` (sync or async) instead of `apiKey`; it runs before every request. A 401 triggers one re-read and a retry,
  only if the provider now returns a different key.
- Every request sends `X-Cloy-SDK-Name` and `X-Cloy-SDK-Version`. `src/sdkInfo.ts` is the single place holding the version: keep it equal to
  package.json. Responses are inspected for `Deprecation`, `Sunset` and `X-Cloy-Min-SDK-Version`; each distinct signal goes once to `onWarning`
  (and the `warning` event) and never throws.
- Retries: 429 and 503 only, `maxRetries` (default 3), full-jitter backoff from `retryBaseDelayMs`, `Retry-After` (seconds or date) honored up
  to `maxRetryDelayMs`. Only GET/HEAD/OPTIONS/PUT/DELETE retry; POST retries only with a caller `{ idempotencyKey }`.
- No runtime dependencies (built-in `fetch`, Node 18+).

## Version history

### 2.0.2 — current

The version served from the download packet and sent in the `X-Cloy-SDK-Version` header. `package.json`, `src/sdkInfo.ts`, the Python
`pyproject.toml` and `constants.py`, both README titles and the table above all carry this number; a test fails when they disagree.

### 1.0.0 — earlier numbering

An earlier public numbering used 1.0.0. The served packet uses the 2.x line, so 2.0.2 is the number to quote.

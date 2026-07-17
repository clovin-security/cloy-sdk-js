# @cloy/sdk — Developer Guide

> **Type:** Shared NPM Library | **Status:** ✅ Built & Local | **Publisher:** Clovin Security

---

## Identity

| Field | Value |
|-------|-------|
| Package name | `@cloy/sdk` |
| Current version | `1.0.0` |
| Entry point | `dist/index.js` |
| Types | `dist/index.d.ts` |
| License | MIT |
| Used by | `vscode`, `vscode-extension`, `github`, `slack`, `jira` |

---

## Dev Process

### Install
```bash
cd CLOVIN/cloy-plugin-zone/cloy-sdk
npm install
```

### Build
```bash
npm run build       # tsc → dist/
npm run dev         # tsc --watch
```

### Test
```bash
npm test            # vitest run
```

### Publish to npm (when ready)
```bash
npm login           # login as clovin-security org member
npm publish --access public
```

> **Note:** Until published to npm, all consumers use `"@cloy/sdk": "file:../sdk"`.
> After publishing, update all dependents to `"@cloy/sdk": "^1.0.0"`.

---

## API Surface

| Export | Description |
|--------|-------------|
| `CloyClient` | Main HTTP client — scan triggers, status polling, findings fetch |
| `PERSONA_LABELS` | Display names for all 12 security personas |
| `PipelineRunCreate` | Type for starting a pipeline run |
| `ScanResult` / `Finding` | Result and finding types |

---

## Version History

### [1.0.0] — 2026-03-14
- Initial release: CloyClient with API key auth
- Persona labels for all 12 agents
- Pipeline run create/status/results helpers
- TypeScript types for all API responses

---

## Pending Tasks

- [ ] Publish to `npmjs.com` under `@cloy` org
- [ ] Add vitest unit tests for CloyClient
- [ ] Add `exports` field for ESM/CJS dual build
- [ ] Document all exported types in README

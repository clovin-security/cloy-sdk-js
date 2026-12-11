import { describe, it, expect, vi, afterEach } from "vitest";
import { CloyClient, CloyTimeoutError } from "@cloy-sdk-src/client";
import { CloyKeyError, validateCredential, redactKey, redactHeaders, classifyCredential } from "@cloy-sdk-src/keys";
import { compareSemver, readVersionSignals } from "@cloy-sdk-src/sdkWarnings";
import { SDK_VERSION } from "@cloy-sdk-src/sdkInfo";
import { maskSecretText } from "@cloy-sdk-src/logger";

const LIVE = "cloy_live_OSmUSNtQ-ueyUuZb5fZXAuEj2lIekrKWrKvVe3aV8kY";
const TEST = "cloy_test_abcdefghijklmnop";

function res(status: number, body: unknown, headers: Record<string, string> = {}) {
  const h = new Headers(headers);
  return { ok: status >= 200 && status < 300, status, statusText: "x", headers: h, text: async () => (typeof body === "string" ? body : JSON.stringify(body)) } as unknown as Response;
}

const original = globalThis.fetch;
afterEach(() => { globalThis.fetch = original; vi.restoreAllMocks(); });

describe("credential validation", () => {
  it("recognises families", () => {
    expect(classifyCredential(LIVE)).toBe("apiKey");
    expect(classifyCredential(TEST)).toBe("apiKey");
    expect(classifyCredential("cloy_mcp_live_abcdef")).toBe("mcpToken");
    expect(classifyCredential("eyJhbGciOi.payload.sig")).toBe("bearer");
  });
  it("rejects mcp, unknown cloy_ prefix, whitespace and empty with clear codes", () => {
    expect(() => validateCredential("cloy_mcp_live_abcdef")).toThrow(/McpProtocolClient/);
    expect(() => validateCredential("cloy_zzz_abcdefghijk")).toThrow(/unrecognised/);
    expect(() => validateCredential("cloy_live_abc def ghijk")).toThrow(CloyKeyError);
    expect(() => validateCredential("  ")).toThrow(/empty/);
    expect(() => validateCredential("plainsessiontoken123", "apiKey")).toThrow(/Invalid Cloy API key/);
  });
  it("never echoes the value in the error", () => {
    try { validateCredential("cloy_mcp_SUPERSECRETVALUE123"); } catch (e) { expect(String(e)).not.toContain("SUPERSECRET"); }
    try { new CloyClient({ apiKey: "cloy_zzz_SUPERSECRETVALUE123" }); } catch (e) { expect(String(e)).not.toContain("SUPERSECRET"); }
  });
  it("redacts keys and headers, including cloy_sk_", () => {
    expect(redactKey(LIVE)).toBe("cloy_live_***");
    expect(redactHeaders({ "X-Cloy-Api-Key": LIVE, Authorization: "Bearer abc.def.ghi", A: "b" })).toEqual({ "X-Cloy-Api-Key": "cloy_live_***", Authorization: "Bearer ***", A: "b" });
    expect(maskSecretText("key cloy_sk_live_abcdefghij failed")).not.toContain("abcdefghij");
  });
  it("client accepts a session bearer, and does not expose the key via JSON", () => {
    const c = new CloyClient({ bearerToken: "eyJhbGciOi.payload.signature" });
    expect(JSON.stringify(c)).not.toContain("eyJhbGciOi");
    const d = new CloyClient({ apiKey: LIVE });
    expect(JSON.stringify(d)).not.toContain("OSmUSNt");
  });
});

describe("headers, warnings, hooks", () => {
  it("sends SDK name and version and redacts the key in hooks", async () => {
    const f = vi.fn().mockResolvedValue(res(200, { data: { status: "ok", version: "x" } }));
    globalThis.fetch = f as typeof fetch;
    const seen: Record<string, string>[] = [];
    const c = new CloyClient({ apiKey: LIVE, onRequest: (_m, _p, h) => seen.push(h) });
    await c.health();
    const h = (f.mock.calls[0][1] as RequestInit).headers as Record<string, string>;
    expect(h["X-Cloy-SDK-Name"]).toBe("cloy-sdk-js");
    expect(h["X-Cloy-SDK-Version"]).toBe(SDK_VERSION);
    expect(h["X-Cloy-Api-Key"]).toBe(LIVE);
    expect(seen[0]["X-Cloy-Api-Key"]).toBe("cloy_live_***");
  });
  it("surfaces deprecation, sunset and min-version once, without throwing", async () => {
    const f = vi.fn().mockImplementation(async () => res(200, { data: {} }, { Deprecation: "@1688169599", Sunset: "Wed, 11 Nov 2026 23:59:59 GMT", "X-Cloy-Min-SDK-Version": "9.0.0" }));
    globalThis.fetch = f as typeof fetch;
    const warnings: any[] = [];
    const c = new CloyClient({ apiKey: LIVE, onWarning: (w) => { warnings.push(w); throw new Error("handler boom"); } });
    await c.health();
    await c.health();
    expect(warnings.map((w) => w.kind).sort()).toEqual(["deprecation", "sunset", "upgradeRequired"]);
    expect(warnings.find((w) => w.kind === "upgradeRequired").minSdkVersion).toBe("9.0.0");
  });
  it("no upgrade warning when min version is not newer", () => {
    expect(readVersionSignals(new Headers({ "X-Cloy-Min-SDK-Version": "1.0.0" }), "/x")).toEqual([]);
    expect(compareSemver("1.0.0", "1.2.0")).toBeLessThan(0);
  });
});

describe("key rotation", () => {
  it("uses the provider on every request and retries once on 401 with a rotated key", async () => {
    const keys = [LIVE, LIVE, TEST];
    let i = 0;
    const provider = vi.fn(() => keys[Math.min(i++, keys.length - 1)]);
    const f = vi.fn()
      .mockResolvedValueOnce(res(401, { detail: "bad key" }))
      .mockResolvedValueOnce(res(200, { data: { status: "ok", version: "1" } }));
    globalThis.fetch = f as typeof fetch;
    const c = new CloyClient({ keyProvider: provider });
    keys[1] = TEST;
    const out = await c.health();
    expect(out.status).toBe("ok");
    expect((f.mock.calls[0][1] as RequestInit).headers).toMatchObject({ "X-Cloy-Api-Key": LIVE });
    expect((f.mock.calls[1][1] as RequestInit).headers).toMatchObject({ "X-Cloy-Api-Key": TEST });
  });
  it("wraps provider failure without leaking and rejects an mcp token", async () => {
    const c = new CloyClient({ keyProvider: () => { throw new Error("vault down cloy_live_SECRETSECRET1"); } });
    await expect(c.health()).rejects.toThrow(/key provider failed/);
    await expect(c.health()).rejects.not.toThrow(/SECRETSECRET1/);
    const d = new CloyClient({ keyProvider: async () => "cloy_mcp_live_abcdefgh" });
    await expect(d.health()).rejects.toBeInstanceOf(CloyKeyError);
  });
});

describe("retries and timeout", () => {
  const fast = { retryBaseDelayMs: 1, maxRetryDelayMs: 20 };
  it("retries an idempotent GET on 503 then succeeds", async () => {
    const f = vi.fn().mockResolvedValueOnce(res(503, {})).mockResolvedValueOnce(res(200, { data: { status: "ok", version: "1" } }));
    globalThis.fetch = f as typeof fetch;
    const c = new CloyClient({ apiKey: LIVE, ...fast });
    await expect(c.health()).resolves.toMatchObject({ status: "ok" });
    expect(f).toHaveBeenCalledTimes(2);
  });
  it("honors Retry-After (capped) on 429", async () => {
    const f = vi.fn().mockResolvedValueOnce(res(429, {}, { "Retry-After": "1" })).mockResolvedValueOnce(res(200, { data: { status: "ok", version: "1" } }));
    globalThis.fetch = f as typeof fetch;
    const events: any[] = [];
    const c = new CloyClient({ apiKey: LIVE, ...fast, maxRetryDelayMs: 5 });
    c.on("retry", (e) => events.push(e.data));
    await c.health();
    expect(events[0].delayMs).toBe(5);
  });
  it("does not retry POST without an idempotency key, and does not retry 500/502", async () => {
    const f = vi.fn().mockResolvedValue(res(503, { detail: "busy" }));
    globalThis.fetch = f as typeof fetch;
    const c = new CloyClient({ apiKey: LIVE, ...fast });
    await expect(c.startRun({ persona: "pentester", target: "https://example.com" })).rejects.toMatchObject({ statusCode: 503 });
    expect(f).toHaveBeenCalledTimes(1);
    const g = vi.fn().mockResolvedValue(res(502, "<html>bad gateway</html>"));
    globalThis.fetch = g as typeof fetch;
    await expect(c.health()).rejects.toMatchObject({ statusCode: 502 });
    expect(g).toHaveBeenCalledTimes(1);
  });
  it("retries POST when the caller supplies an idempotency key, reusing it", async () => {
    const f = vi.fn().mockResolvedValueOnce(res(503, {})).mockResolvedValueOnce(res(200, { data: { runId: "r1", sessionId: "s1" } }));
    globalThis.fetch = f as typeof fetch;
    const c = new CloyClient({ apiKey: LIVE, ...fast });
    await c.startRun({ persona: "pentester", target: "https://example.com" }, { idempotencyKey: "idem-1" });
    expect(f).toHaveBeenCalledTimes(2);
    expect((f.mock.calls[1][1] as RequestInit).headers).toMatchObject({ "Idempotency-Key": "idem-1" });
  });
  it("gives up after maxRetries with the server error", async () => {
    const f = vi.fn().mockResolvedValue(res(503, { detail: "busy" }));
    globalThis.fetch = f as typeof fetch;
    const c = new CloyClient({ apiKey: LIVE, ...fast, maxRetries: 2 });
    await expect(c.health()).rejects.toMatchObject({ statusCode: 503 });
    expect(f).toHaveBeenCalledTimes(3);
  });
  it("times out per request, including a stalled body", async () => {
    globalThis.fetch = ((_u: string, init: RequestInit) => new Promise((_r, rej) => init.signal!.addEventListener("abort", () => rej(new DOMException("aborted", "AbortError"))))) as typeof fetch;
    const c = new CloyClient({ apiKey: LIVE });
    await expect(c.getRunStatus("r1", { timeoutMs: 20 })).rejects.toBeInstanceOf(CloyTimeoutError);
  });
  it("masks keys in thrown network errors", async () => {
    globalThis.fetch = vi.fn().mockRejectedValue(new Error("connect failed for cloy_live_ABCDEFGHIJKL")) as typeof fetch;
    const c = new CloyClient({ apiKey: LIVE, ...fast });
    await expect(c.health()).rejects.toThrow("cloy_***");
  });
});

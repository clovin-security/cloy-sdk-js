import { describe, it, expect, vi, afterEach } from "vitest";
import { ApiKeysClient } from "@cloy-sdk-src/apiKeys";

// R25-10 live finding (SDK-004): ApiKeysClient.validateKey sent the key as a
// ?apiKey= query param, but POST /api/v1/keys/validate declares
// apiKey: str = Body(..., embed=True) — every call answered 422.

function res(status: number, body: unknown) {
  const h = new Headers();
  return { ok: status >= 200 && status < 300, status, statusText: "x", headers: h, json: async () => body } as unknown as Response;
}

const JWT = "eyJhbGciOi.payload.signature";
const original = globalThis.fetch;
afterEach(() => { globalThis.fetch = original; vi.restoreAllMocks(); });

describe("ApiKeysClient.validateKey wire contract", () => {
  it("sends apiKey in the JSON body, not the query string", async () => {
    const f = vi.fn().mockResolvedValue(res(200, { success: true, data: { valid: true } }));
    globalThis.fetch = f as typeof fetch;
    const c = new ApiKeysClient({ bearerToken: JWT, baseUrl: "http://127.0.0.1:1" });
    const out = await c.validateKey("cloy_test_abc123");
    expect(out).toEqual({ valid: true });
    const [url, init] = f.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("http://127.0.0.1:1/api/v1/keys/validate");
    expect(url).not.toContain("apiKey=");
    expect(JSON.parse(String(init.body))).toEqual({ apiKey: "cloy_test_abc123" });
  });
});

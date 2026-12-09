import { describe, it, expect, vi, afterEach } from "vitest";
import { CloyClient, CloyApiError, SDK_VERSION } from "@cloy-sdk-src/client";

describe("CloyClient", () => {
  it("requires apiKey or bearerToken", () => {
    expect(() => new CloyClient({} as any)).toThrow("Cloy API key or bearer token is required");
  });

  it("validates apiKey format", () => {
    expect(() => new CloyClient({ apiKey: "invalid" })).toThrow("Invalid Cloy API key");
    expect(() => new CloyClient({ apiKey: "cloy_sk_live_abc" })).not.toThrow();
    expect(() => new CloyClient({ apiKey: "cloy_live_OSmUSNtQ-ueyUuZb5fZXAuEj2lIekrKWrKvVe3aV8kY" })).not.toThrow();
  });

  it("exports SDK_VERSION", () => {
    expect(SDK_VERSION).toBe("1.0.0");
  });

  it("rejects localhost targets", async () => {
    const client = new CloyClient({ apiKey: "cloy_sk_live_test" });
    await expect(client.startRun({ persona: "pentester", target: "http://localhost:8080" }))
      .rejects.toThrow("private IP range");
  });
});

describe("CloyClient.triggerWebhook", () => {
  const originalFetch = globalThis.fetch;

  afterEach(() => {
    globalThis.fetch = originalFetch;
    vi.restoreAllMocks();
  });

  it("sends X-Cloy-Webhook-Secret and X-Cloy-Signature sha256= prefix", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ data: { triggered: true, runId: "run_1" } }),
    });
    globalThis.fetch = fetchMock as typeof fetch;

    const client = new CloyClient({ apiKey: "cloy_sk_live_testkey1" });
    const result = await client.triggerWebhook("wh_abc", "whsec_test", { ref: "main" });

    expect(result.triggered).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(1);

    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const headers = init.headers as Record<string, string>;
    expect(headers["X-Cloy-Webhook-Secret"]).toBe("whsec_test");
    expect(headers["X-Cloy-Signature"]).toMatch(/^sha256=[a-f0-9]{64}$/);
    expect(headers["Content-Type"]).toBe("application/json");
    expect(init.body).toBe(JSON.stringify({ ref: "main" }));
  });
});

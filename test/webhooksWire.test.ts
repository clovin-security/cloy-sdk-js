import { describe, it, expect, vi, afterEach } from "vitest";
import { WebhooksClient } from "@cloy-sdk-src/webhooks";

// R25-10 live finding (SDK-006): WebhooksClient contract drift vs /api/v1/webhooks.
// createWebhook sent {name, url, events, enabled, secret?}; the backend accepts
// only {url, events, description}. name/secret/enabled were silently dropped.
// listEvents hit GET /events (static catalog, params ignored); delivery log is
// GET /deliveries with webhookId/status/limit filters.

function res(status: number, body: unknown) {
  const h = new Headers();
  return { ok: status >= 200 && status < 300, status, statusText: "x", headers: h, json: async () => body, text: async () => JSON.stringify(body) } as unknown as Response;
}

const JWT = "eyJhbGciOi.payload.signature";
const original = globalThis.fetch;
afterEach(() => { globalThis.fetch = original; vi.restoreAllMocks(); });

describe("WebhooksClient wire contract", () => {
  it("createWebhook maps name to description and omits unsupported fields", async () => {
    const f = vi.fn().mockResolvedValue(res(201, { success: true, data: { id: "w1", secret: "s3cr3t" } }));
    globalThis.fetch = f as typeof fetch;
    const c = new WebhooksClient({ bearerToken: JWT, baseUrl: "http://127.0.0.1:1" });
    await c.createWebhook({ name: "ci-hook", url: "https://example.com/h", events: ["agent.completed"] });
    const [url, init] = f.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("http://127.0.0.1:1/api/v1/webhooks");
    expect(JSON.parse(String(init.body))).toEqual({
      url: "https://example.com/h",
      events: ["agent.completed"],
      description: "ci-hook",
    });
  });

  it("createWebhook rejects secret and enabled=false the API cannot honour", async () => {
    const f = vi.fn().mockResolvedValue(res(201, { success: true, data: { id: "w1" } }));
    globalThis.fetch = f as typeof fetch;
    const c = new WebhooksClient({ bearerToken: JWT, baseUrl: "http://127.0.0.1:1" });
    await expect(c.createWebhook({ name: "n", url: "https://example.com/h", events: ["agent.completed"], secret: "x" })).rejects.toThrow(/secret/i);
    await expect(c.createWebhook({ name: "n", url: "https://example.com/h", events: ["agent.completed"], enabled: false })).rejects.toThrow(/enabled/i);
    expect(f).not.toHaveBeenCalled();
  });

  it("listEvents reads /deliveries with filters and reshapes to events", async () => {
    const f = vi.fn().mockResolvedValue(res(200, {
      success: true,
      data: { deliveries: [{ id: "d1", webhookId: "w1", status: "delivered" }], total: 1 },
    }));
    globalThis.fetch = f as typeof fetch;
    const c = new WebhooksClient({ bearerToken: JWT, baseUrl: "http://127.0.0.1:1" });
    const out = await c.listEvents({ webhookId: "w1", status: "delivered", limit: 10 });
    const [url] = f.mock.calls[0] as unknown as [string];
    expect(url).toContain("/api/v1/webhooks/deliveries?");
    expect(url).toContain("webhookId=w1");
    expect(url).toContain("status=delivered");
    expect(url).toContain("limit=10");
    expect(out).toEqual({ events: [{ id: "d1", webhookId: "w1", status: "delivered" }], total: 1 });
  });
});

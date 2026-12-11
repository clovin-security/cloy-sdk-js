/** INT-237 (2026-12-10): createRoute sent destination / destinationConfig / filters; the backend model needs destination_type / destination_config /
 * conditions (live 422 'destination_type Field required'). The client now sends the backend's wire names. */
import { afterEach, describe, expect, it, vi } from "vitest";
import { FindingRoutesClient } from "@cloy-sdk-src/findingRoutes";

function reply(status: number, body: unknown): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: "x",
    headers: new Headers({ "content-type": "application/json" }),
    text: async () => JSON.stringify(body),
    json: async () => body,
  } as unknown as Response;
}

describe("finding route wire names", () => {
  const original = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = original;
    vi.restoreAllMocks();
  });

  it("createRoute sends destination_type, destination_config and conditions", async () => {
    const fetchMock = vi.fn().mockResolvedValue(reply(200, { success: true, data: { id: "r1" } }));
    globalThis.fetch = fetchMock as typeof fetch;
    const client = new FindingRoutesClient({ bearerToken: "t".repeat(30), baseUrl: "https://api.example.test" });
    await client.createRoute({
      name: "r",
      destination: "slack",
      destinationConfig: { webhook_url: "https://hooks.example.test/x" },
      filters: { severities: ["critical", "high"], types: ["sast"], personas: ["p"] },
    });
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("https://api.example.test/api/v1/finding-routes");
    const body = JSON.parse(init.body);
    expect(body.destination_type).toBe("slack");
    expect(body.destination_config).toEqual({ webhook_url: "https://hooks.example.test/x" });
    expect(body.conditions).toEqual({ min_severity: "high", types: ["sast"], personas: ["p"] });
    expect(body.destination).toBeUndefined();
    expect(body.destinationConfig).toBeUndefined();
    expect(body.filters).toBeUndefined();
  });

  it("updateRoute maps the same names and keeps enabled=false", async () => {
    const fetchMock = vi.fn().mockResolvedValue(reply(200, { success: true, data: { id: "r1" } }));
    globalThis.fetch = fetchMock as typeof fetch;
    const client = new FindingRoutesClient({ bearerToken: "t".repeat(30), baseUrl: "https://api.example.test" });
    await client.updateRoute("abc", { enabled: false, destination: "slack", filters: { severities: ["low"] } });
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("https://api.example.test/api/v1/finding-routes/abc");
    expect(JSON.parse(init.body)).toEqual({ enabled: false, destination_type: "slack", conditions: { min_severity: "low" } });
  });
});

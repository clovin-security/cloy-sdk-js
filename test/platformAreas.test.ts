import { afterEach, describe, expect, it, vi } from "vitest";

import { CloyNotSupportedError } from "@cloy-sdk-src/errors";
import { PLATFORM_AREAS, PlatformAreaClient, apiKeyAccessTable } from "@cloy-sdk-src/platformAreas";

const KEY = "cloy_test_" + "a".repeat(40);
const BASE = "https://api.example.test";

function ok(body: unknown = { ok: true }, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

describe("SDK coverage decisions (SDK-066..074)", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("has a decision for every coverage row", () => {
    expect(apiKeyAccessTable().map((a) => a.row)).toEqual(
      [66, 67, 68, 69, 70, 71, 72, 73, 74].map((n) => `SDK-0${n}`),
    );
    for (const a of apiKeyAccessTable()) {
      expect(a.reason).toBeTruthy();
      if (a.access === "ui-only") expect(a.prefixes).toEqual([]);
      else expect(a.prefixes.every((p) => p.startsWith("/api/v1/"))).toBe(true);
    }
  });

  it("matches the agreed split", () => {
    const m = Object.fromEntries(Object.entries(PLATFORM_AREAS).map(([k, a]) => [k, a.access]));
    expect(m).toMatchObject({
      post_quantum: "read", data_security: "read", agent_assurance: "read",
      asvm: "run", compliance: "run", workflows: "run",
      email_browser_security: "ui-only", soc_and_domains: "ui-only", org_and_billing: "ui-only",
    });
  });

  it.each(["email_browser_security", "soc_and_domains", "org_and_billing"])("%s builds no client", (area) => {
    expect(() => new PlatformAreaClient(area, { apiKey: KEY, baseUrl: BASE })).toThrow(CloyNotSupportedError);
  });

  it("rejects unknown areas, missing credentials and MCP tokens", () => {
    expect(() => new PlatformAreaClient("nope", { apiKey: KEY })).toThrow(/Unknown platform area/);
    expect(() => new PlatformAreaClient("asvm", {})).toThrow(/requires bearerToken or apiKey/);
    expect(() => new PlatformAreaClient("asvm", { apiKey: "cloy_mcp_" + "a".repeat(40) })).toThrow();
  });

  it("GETs inside a read area with the key header and query", async () => {
    const fetchMock = vi.fn().mockResolvedValue(ok({ items: [] }));
    vi.stubGlobal("fetch", fetchMock);
    const c = new PlatformAreaClient("data_security", { apiKey: KEY, baseUrl: BASE });
    expect(await c.get("/data-security/inventory", { limit: 5 })).toEqual({ items: [] });
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe(`${BASE}/api/v1/data-security/inventory?limit=5`);
    expect(init.method).toBe("GET");
    expect(JSON.stringify(init.headers)).toContain(KEY);
  });

  it("refuses POST in a read area without a request", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    const c = new PlatformAreaClient("post_quantum", { apiKey: KEY, baseUrl: BASE });
    await expect(c.post("/post-quantum/scan", {})).rejects.toBeInstanceOf(CloyNotSupportedError);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("POSTs in a run area with an idempotency key", async () => {
    const fetchMock = vi.fn().mockResolvedValue(ok({ scanId: "s1" }, 202));
    vi.stubGlobal("fetch", fetchMock);
    const c = new PlatformAreaClient("asvm", { apiKey: KEY, baseUrl: BASE });
    expect(await c.post("/asvm/scans", { target: "example.com" })).toEqual({ scanId: "s1" });
    const init = fetchMock.mock.calls[0][1];
    expect(init.method).toBe("POST");
    expect(init.headers["Idempotency-Key"]).toBeTruthy();
  });

  it.each([
    "/organizations/members",
    "/compliance/../organizations/members",
    "/compliance/%2e%2e/organizations",
    "/compliance//evil",
    "/compliance\\evil",
    "/compliance?x=1",
    "/compliance#frag",
    "compliance/frameworks",
    "https://evil.example/compliance",
    "/complianceX/frameworks",
    "",
  ])("refuses path %j without a request", async (path) => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    const c = new PlatformAreaClient("compliance", { apiKey: KEY, baseUrl: BASE });
    await expect(c.get(path)).rejects.toThrow();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("covers the four compliance route families", async () => {
    vi.stubGlobal("fetch", vi.fn().mockImplementation(async () => ok()));
    const c = new PlatformAreaClient("compliance", { apiKey: KEY, baseUrl: BASE });
    for (const p of ["/compliance/frameworks", "/domains/risk-management/risks", "/evidence/items", "/reports/list"]) {
      await expect(c.get(p)).resolves.toEqual({ ok: true });
    }
  });

  it("turns an error response into a typed error carrying the status", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(ok({ detail: "Insufficient permissions" }, 403)));
    const c = new PlatformAreaClient("workflows", { apiKey: KEY, baseUrl: BASE });
    await expect(c.get("/workflows")).rejects.toMatchObject({ statusCode: 403 });
  });
});

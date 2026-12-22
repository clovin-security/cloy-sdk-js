/**
 * GET /pipeline/personas and GET /pipeline/tools return
 * {data: {<catalog>: {<id>: {name, ...}}, total}} — a keyed map, not the
 * entry array the SDK declares. These specs pin the normalization both
 * methods now apply (audit: CHAT-APPS-BACKEND-CONTRACT-AUDIT §4.3).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { CloyClient } from "@cloy-sdk-src/client";

const KEY = "cloy_live_testkey000000000000000000000000";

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

function mockCatalog(data: unknown): ReturnType<typeof vi.fn> {
  const fetchMock = vi.fn().mockResolvedValue(reply(200, { success: true, data }));
  globalThis.fetch = fetchMock as typeof fetch;
  return fetchMock;
}

const makeClient = () => new CloyClient({ apiKey: KEY, baseUrl: "https://api.example.test" });

describe("listPersonas catalog envelope", () => {
  const original = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = original;
    vi.restoreAllMocks();
  });

  it("converts the {personas: map, total} envelope to entry objects", async () => {
    const fetchMock = mockCatalog({
      personas: {
        pentester: { name: "Penetration Tester", description: "Web/API assessment", bestFor: ["web apps"] },
        cloud_security: { name: "Cloud Security Engineer", description: "Cloud infra", bestFor: ["aws"] },
        vciso: { name: "vCISO Advisor" },
        forensics: { description: "DFIR" },
      },
      total: 4,
    });

    const out = await makeClient().listPersonas();

    expect(String(fetchMock.mock.calls[0][0])).toBe("https://api.example.test/api/v1/pipeline/personas");
    expect(out).toEqual([
      { persona: "pentester", label: "Penetration Tester", description: "Web/API assessment" },
      { persona: "cloud_security", label: "Cloud Security Engineer", description: "Cloud infra" },
      { persona: "vciso", label: "vCISO Advisor", description: "" },
      { persona: "forensics", label: "forensics", description: "DFIR" },
    ]);
  });

  it("passes an array payload through unchanged", async () => {
    mockCatalog([{ persona: "pentester", label: "Penetration Tester", description: "x" }]);
    const out = await makeClient().listPersonas();
    expect(out).toEqual([{ persona: "pentester", label: "Penetration Tester", description: "x" }]);
  });

  it("returns [] for an empty, missing or null personas payload", async () => {
    mockCatalog({ personas: {}, total: 0 });
    expect(await makeClient().listPersonas()).toEqual([]);

    mockCatalog({ total: 9 });
    expect(await makeClient().listPersonas()).toEqual([]);

    mockCatalog(null);
    expect(await makeClient().listPersonas()).toEqual([]);
  });
});

describe("listTools catalog envelope", () => {
  const original = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = original;
    vi.restoreAllMocks();
  });

  it("converts the {tools: map, total} envelope to entry objects", async () => {
    const fetchMock = mockCatalog({
      tools: {
        nessus: { name: "Tenable Nessus", formats: [".nessus"], description: "Nessus export" },
        sarif: { name: "SARIF (Universal)", formats: [".sarif"] },
        burp: {},
      },
      total: 3,
    });

    const out = await makeClient().listTools();

    expect(String(fetchMock.mock.calls[0][0])).toBe("https://api.example.test/api/v1/pipeline/tools");
    expect(out).toEqual([
      { tool: "nessus", label: "Tenable Nessus" },
      { tool: "sarif", label: "SARIF (Universal)" },
      { tool: "burp", label: "burp" },
    ]);
  });

  it("passes an array payload through unchanged", async () => {
    mockCatalog([{ tool: "sarif", label: "SARIF" }]);
    const out = await makeClient().listTools();
    expect(out).toEqual([{ tool: "sarif", label: "SARIF" }]);
  });

  it("returns [] for an empty, missing or null tools payload", async () => {
    mockCatalog({ tools: {}, total: 0 });
    expect(await makeClient().listTools()).toEqual([]);

    mockCatalog({ total: 9 });
    expect(await makeClient().listTools()).toEqual([]);

    mockCatalog(null);
    expect(await makeClient().listTools()).toEqual([]);
  });
});

describe("pipeline health response shape", () => {
  const original = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = original;
    vi.restoreAllMocks();
  });

  it("accepts the backend's bare public health document", async () => {
    const health = {
      status: "ok",
      check: "liveness",
      readiness: "not_observed",
      service: "cloy-pipeline-integration",
      version: "1.0.0",
    };
    const fetchMock = vi.fn().mockResolvedValue(reply(200, health));
    globalThis.fetch = fetchMock as typeof fetch;

    const out = await makeClient().health();

    expect(String(fetchMock.mock.calls[0][0])).toBe("https://api.example.test/api/v1/pipeline/health");
    expect(out).toEqual(health);
  });

  it("still accepts a success/data envelope health document", async () => {
    const health = { status: "ok", version: "1.0.0" };
    mockCatalog(health);
    await expect(makeClient().health()).resolves.toEqual(health);
  });
});

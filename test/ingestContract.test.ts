/** L19 (2026-12-10): ingest() sent {tool, data}; POST /pipeline/ingest needs toolFormat, target and content (live 422). */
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

describe("ingest contract", () => {
  const original = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = original;
    vi.restoreAllMocks();
  });

  it("sends toolFormat, target and content, and reads rawFindingsCount", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      reply(200, { success: true, data: { ingestId: "i1", runId: "r1", status: "pending", toolFormat: "sarif", rawFindingsCount: 3 } }),
    );
    globalThis.fetch = fetchMock as typeof fetch;
    const client = new CloyClient({ apiKey: KEY, baseUrl: "https://api.example.test" });
    const out = await client.ingest({ tool: "sarif", data: { version: "2.1.0" }, target: "repo-a", toolName: "codeql" });
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("https://api.example.test/api/v1/pipeline/ingest");
    const body = JSON.parse(init.body);
    expect(body.toolFormat).toBe("sarif");
    expect(body.target).toBe("repo-a");
    expect(body.toolName).toBe("codeql");
    expect(JSON.parse(body.content)).toEqual({ version: "2.1.0" });
    expect(body.tool).toBeUndefined();
    expect(body.data).toBeUndefined();
    expect(out.ingestId).toBe("i1");
    expect(out.findingsIngested).toBe(3);
  });

  it("sends string content unchanged and gives a missing target a default", async () => {
    const fetchMock = vi.fn().mockResolvedValue(reply(200, { success: true, data: { ingestId: "i2", status: "pending" } }));
    globalThis.fetch = fetchMock as typeof fetch;
    const client = new CloyClient({ apiKey: KEY, baseUrl: "https://api.example.test" });
    await client.ingest({ tool: "nessus", data: "<xml/>" });
    const body = JSON.parse(fetchMock.mock.calls[0][1].body);
    expect(body.content).toBe("<xml/>");
    expect(body.target).toBe("unspecified");
  });
});

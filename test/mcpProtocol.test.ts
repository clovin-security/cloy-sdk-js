import { describe, it, expect, vi, afterEach } from "vitest";
import { McpProtocolClient } from "@cloy-sdk-src/mcpProtocol";

describe("McpProtocolClient", () => {
  const originalFetch = globalThis.fetch;

  afterEach(() => {
    globalThis.fetch = originalFetch;
    vi.restoreAllMocks();
  });

  it("requires cloy_mcp_* token", () => {
    expect(() => new McpProtocolClient({ mcpToken: "cloy_sk_live_bad" })).toThrow("cloy_mcp_");
  });

  it("listResources calls resources/list RPC", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        jsonrpc: "2.0",
        id: 1,
        result: { resources: [{ uri: "cloy://docs", name: "Docs" }] },
      }),
    });
    globalThis.fetch = fetchMock as typeof fetch;

    const client = new McpProtocolClient({ mcpToken: "cloy_mcp_live_testtoken" });
    const result = await client.listResources();

    expect(result.resources).toHaveLength(1);
    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const body = JSON.parse(String(init.body));
    expect(body.method).toBe("resources/list");
  });

  it("readResource calls resources/read RPC with uri", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        jsonrpc: "2.0",
        id: 1,
        result: { contents: [{ uri: "cloy://docs", text: "{}" }] },
      }),
    });
    globalThis.fetch = fetchMock as typeof fetch;

    const client = new McpProtocolClient({ mcpToken: "cloy_mcp_live_testtoken" });
    const result = await client.readResource("cloy://docs");

    expect(result.contents[0].uri).toBe("cloy://docs");
    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const body = JSON.parse(String(init.body));
    expect(body.method).toBe("resources/read");
    expect(body.params.uri).toBe("cloy://docs");
  });

  it("subscribeSse opens GET /api/v1/mcp/sse", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      body: {
        getReader: () => ({
          read: async () => ({ done: true, value: undefined }),
        }),
      },
    });
    globalThis.fetch = fetchMock as typeof fetch;

    const client = new McpProtocolClient({ mcpToken: "cloy_mcp_live_testtoken" });
    const resp = await client.subscribeSse();

    expect(resp.ok).toBe(true);
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toContain("/api/v1/mcp/sse");
    const headers = init.headers as Record<string, string>;
    expect(headers.Authorization).toBe("Bearer cloy_mcp_live_testtoken");
    expect(headers.Accept).toBe("text/event-stream");
  });
});

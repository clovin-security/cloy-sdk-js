import { describe, it, expect, vi, afterEach } from "vitest";
import { McpClient } from "@cloy-sdk-src/mcp";

describe("McpClient", () => {
  const originalFetch = globalThis.fetch;

  afterEach(() => {
    globalThis.fetch = originalFetch;
    vi.restoreAllMocks();
  });

  it("requires apiKey or bearerToken", () => {
    expect(() => new McpClient({} as never)).toThrow("apiKey or bearerToken is required");
  });

  it("connect sends McpServerConnectRequest body", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        data: {
          connectionId: "conn_1",
          serverId: "custom",
          serverName: "My MCP",
          status: "connected",
          config: {},
        },
      }),
    });
    globalThis.fetch = fetchMock as typeof fetch;

    const client = new McpClient({ bearerToken: "jwt-token" });
    const conn = await client.connect({
      serverId: "custom",
      serverName: "My MCP",
      serverUrl: "https://mcp.example.com/sse",
      credentials: { apiKey: "secret" },
      config: { timeout: 30 },
    });

    expect(conn.connectionId).toBe("conn_1");
    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual({
      serverId: "custom",
      serverName: "My MCP",
      serverUrl: "https://mcp.example.com/sse",
      credentials: { apiKey: "secret" },
      config: { timeout: 30 },
    });
  });
});

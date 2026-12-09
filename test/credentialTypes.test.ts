import { describe, expect, it } from "vitest";

import { ApiKeysClient } from "@cloy-sdk-src/apiKeys";
import { resolveAuthHeaders } from "@cloy-sdk-src/auth";
import { FindingRoutesClient } from "@cloy-sdk-src/findingRoutes";
import { LlmProvidersClient } from "@cloy-sdk-src/llmProviders";
import { McpSessionClient } from "@cloy-sdk-src/mcpSession";
import { McpTokensClient } from "@cloy-sdk-src/mcpTokens";
import { ProxyClient } from "@cloy-sdk-src/proxy";
import { RaspSensorClient } from "@cloy-sdk-src/rasp";

const MCP = "cloy_mcp_live_abcdef";
const EXT = "cloy_ext_abcdef";
const KEY = "cloy_live_abcdefghij";

describe("per-client credential types", () => {
  it("no REST client sends an MCP or extension token", () => {
    for (const token of [MCP, EXT]) {
      expect(() => resolveAuthHeaders({ bearerToken: token })).toThrow(token.slice(0, 8));
      expect(() => resolveAuthHeaders({ apiKey: token })).toThrow(token.slice(0, 8));
      expect(() => new RaspSensorClient({ bearerToken: token })).toThrow(token.slice(0, 8));
      expect(() => new LlmProvidersClient({ bearerToken: token })).toThrow(token.slice(0, 8));
      expect(() => new FindingRoutesClient({ bearerToken: token })).toThrow(token.slice(0, 8));
    }
    expect(() => new LlmProvidersClient({ bearerToken: "jwt" }).setToken(MCP)).toThrow("cloy_mcp_");
  });

  it("person-action clients need a user JWT", () => {
    for (const Client of [ApiKeysClient, McpTokensClient, McpSessionClient]) {
      expect(() => new Client({ bearerToken: KEY })).toThrow("requires a user JWT");
      expect(() => new Client({ bearerToken: MCP })).toThrow("requires a user JWT");
      expect(() => new Client({ bearerToken: "eyJ.a.b" })).not.toThrow();
    }
  });

  it("the proxy socket refuses API keys and MCP tokens", () => {
    for (const sessionToken of [KEY, MCP]) {
      expect(() => new ProxyClient({ mode: "monitor", sessionToken } as never).start()).toThrow("extension token");
    }
  });
});

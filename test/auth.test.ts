import { describe, it, expect } from "vitest";
import {
  isPipelineApiKey,
  isMcpToken,
  isExtensionToken,
  resolveAuthHeaders,
  resolveMcpAuthHeaders,
} from "@cloy-sdk-src/auth";

describe("auth helpers", () => {
  it("detects pipeline API keys", () => {
    expect(isPipelineApiKey("cloy_live_OSmUSNtQ-ueyUuZb5fZXAuEj2lIekrKWrKvVe3aV8kY")).toBe(true);
    expect(isPipelineApiKey("cloy_sk_live_abc")).toBe(true);
    expect(isPipelineApiKey("cloy_mcp_live_abc")).toBe(false);
  });

  it("detects MCP tokens", () => {
    expect(isMcpToken("cloy_mcp_live_abc")).toBe(true);
    expect(isMcpToken("cloy_live_abc1234567")).toBe(false);
  });

  it("detects extension tokens", () => {
    expect(isExtensionToken("cloy_ext_abc123")).toBe(true);
    expect(isExtensionToken("cloy_live_abc1234567")).toBe(false);
  });

  it("resolves API key headers", () => {
    expect(resolveAuthHeaders({ apiKey: "cloy_live_abc1234567" })).toEqual({
      "X-Cloy-Api-Key": "cloy_live_abc1234567",
    });
  });

  it("resolves bearer token headers", () => {
    expect(resolveAuthHeaders({ bearerToken: "eyJ.test.token" })).toEqual({
      Authorization: "Bearer eyJ.test.token",
    });
  });

  it("resolves MCP auth headers", () => {
    expect(resolveMcpAuthHeaders("cloy_mcp_live_abc")).toEqual({
      Authorization: "Bearer cloy_mcp_live_abc",
    });
  });

  it("rejects invalid MCP tokens", () => {
    expect(() => resolveMcpAuthHeaders("cloy_sk_live_abc")).toThrow("cloy_mcp_");
  });
});

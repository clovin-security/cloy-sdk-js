
import type { CloyAuthConfig } from "./types";

const PIPELINE_KEY_PREFIXES = [
  "cloy_live_",
  "cloy_test_",
  "cloy_sk_",
  "cloy_pub_live_",
  "cloy_pub_test_",
] as const;

export function isPipelineApiKey(token: string): boolean {
  if (!token || token.length < 12) return false;
  if (token.startsWith("cloy_mcp_") || token.startsWith("cloy_ext_")) return false;
  return PIPELINE_KEY_PREFIXES.some((prefix) => token.startsWith(prefix));
}

export function isMcpToken(token: string): boolean {
  return Boolean(token) && token.startsWith("cloy_mcp_");
}

export function isExtensionToken(token: string): boolean {
  return Boolean(token) && token.startsWith("cloy_ext_");
}

export function resolveAuthHeaders(
  config: Partial<Pick<CloyAuthConfig, "apiKey" | "bearerToken">>,
): Record<string, string> {
  const apiKey = config.apiKey?.trim();
  const bearer = config.bearerToken?.trim();

  if (bearer && !isPipelineApiKey(bearer)) {
    return { Authorization: `Bearer ${bearer}` };
  }

  const key = apiKey || (bearer && isPipelineApiKey(bearer) ? bearer : undefined);
  if (key) {
    return { "X-Cloy-Api-Key": key };
  }

  if (bearer) {
    return { Authorization: `Bearer ${bearer}` };
  }

  throw new Error("Cloy API key or bearer token is required");
}

export function resolveMcpAuthHeaders(mcpToken: string): Record<string, string> {
  if (!isMcpToken(mcpToken)) {
    throw new Error("McpProtocolClient requires a cloy_mcp_* token");
  }
  return { Authorization: `Bearer ${mcpToken}` };
}

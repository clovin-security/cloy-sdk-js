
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

/** REST routes accept a user JWT or a platform key; MCP and extension tokens are for their own endpoints. */
export function assertRestCredential(
  config: Partial<Pick<CloyAuthConfig, "apiKey" | "bearerToken">>,
): void {
  for (const value of [config.apiKey?.trim(), config.bearerToken?.trim()]) {
    if (!value) continue;
    if (isMcpToken(value)) {
      throw new Error("A cloy_mcp_* token works only with McpProtocolClient; use a user JWT or a platform API key");
    }
    if (isExtensionToken(value)) {
      throw new Error("A cloy_ext_* extension token works only on the extension WebSocket; use a user JWT or a platform API key");
    }
  }
}

/** Clients for person actions (keys, MCP tokens, MCP session) need the signed-in user's JWT. */
export function assertSessionCredential(client: string, bearerToken: string): void {
  if (bearerToken.trim().startsWith("cloy_")) {
    throw new Error(`${client} requires a user JWT; cloy_* keys and tokens are not accepted`);
  }
}

export function resolveAuthHeaders(
  config: Partial<Pick<CloyAuthConfig, "apiKey" | "bearerToken">>,
): Record<string, string> {
  const apiKey = config.apiKey?.trim();
  const bearer = config.bearerToken?.trim();
  assertRestCredential(config);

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

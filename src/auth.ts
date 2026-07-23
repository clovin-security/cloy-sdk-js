/**
 * @fileoverview Auth header builders for pipeline, MCP, and extension tokens.
 *
 * Responsibilities: classify token kinds (`cloy_live_*` / `cloy_mcp_*` /
 * `cloy_ext_*`) and build fail-closed HTTP auth headers for SDK clients.
 * Boundaries: does not validate secrets against the API — only format and
 * presence checks. Callers must supply real keys/tokens from env or vault.
 * System interactions: consumed by `client.ts`, `apiKeys.ts`, collaboration /
 * enterprise-infra clients, and MCP modules.
 *
 * @packageDocumentation
 * @module Auth
 */

import type { CloyAuthConfig } from "./types";

/** Platform secret keys (cloy_live_* / cloy_test_*) plus legacy cloy_sk_*. */
const PIPELINE_KEY_PREFIXES = [
  "cloy_live_",
  "cloy_test_",
  "cloy_sk_",
  "cloy_pub_live_",
  "cloy_pub_test_",
] as const;

/**
 * Check if a token is a pipeline API key.
 *
 * Accepts platform keys (`cloy_live_*`, `cloy_test_*`), public keys
 * (`cloy_pub_*`), and legacy `cloy_sk_*` keys. Rejects MCP / extension tokens.
 *
 * @param token - The token string to check
 * @returns `true` if the token is a pipeline API key format
 */
export function isPipelineApiKey(token: string): boolean {
  if (!token || token.length < 12) return false;
  if (token.startsWith("cloy_mcp_") || token.startsWith("cloy_ext_")) return false;
  return PIPELINE_KEY_PREFIXES.some((prefix) => token.startsWith(prefix));
}

/**
 * Check if a token is an MCP bearer token.
 *
 * @param token - The token string to check
 * @returns `true` if the token starts with `cloy_mcp_`
 */
export function isMcpToken(token: string): boolean {
  return Boolean(token) && token.startsWith("cloy_mcp_");
}

/**
 * Check if a token is a browser extension token.
 *
 * @param token - The token string to check
 * @returns `true` if the token starts with `cloy_ext_`
 *
 * @example
 * ```typescript
 * if (isExtensionToken(token)) {
 *   headers.Authorization = `Bearer ${token}`;
 * }
 * ```
 */
export function isExtensionToken(token: string): boolean {
  return Boolean(token) && token.startsWith("cloy_ext_");
}

/**
 * Build HTTP headers for pipeline / integration API calls.
 *
 * Resolves the correct authentication header based on the provided config.
 * Prefers bearer tokens for JWT auth; uses `X-Cloy-Api-Key` for pipeline keys.
 * Throws when neither credential is present (fail-closed).
 *
 * @param config - Object containing `apiKey` and/or `bearerToken`
 * @param config.apiKey - A platform pipeline API key (`cloy_live_*` / `cloy_sk_*` / …)
 * @param config.bearerToken - A JWT bearer token
 * @returns A record of HTTP headers to include in the request
 * @throws {Error} When neither apiKey nor bearerToken is provided
 *
 * @example
 * const headers = resolveAuthHeaders({ apiKey: "cloy_live_..." });
 * // → { "X-Cloy-Api-Key": "cloy_live_..." }
 */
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

/**
 * Build auth headers for MCP protocol (`cloy_mcp_*`) calls.
 *
 * Uses Bearer token auth for the MCP JSON-RPC message endpoint.
 *
 * @param mcpToken - A `cloy_mcp_*` token
 * @returns A record containing the `Authorization: Bearer <token>` header
 * @throws {Error} When the token does not start with `cloy_mcp_`
 *
 * @example
 * const headers = resolveMcpAuthHeaders("cloy_mcp_live_...");
 * // → { Authorization: "Bearer cloy_mcp_live_..." }
 */
export function resolveMcpAuthHeaders(mcpToken: string): Record<string, string> {
  if (!isMcpToken(mcpToken)) {
    throw new Error("McpProtocolClient requires a cloy_mcp_* token");
  }
  return { Authorization: `Bearer ${mcpToken}` };
}

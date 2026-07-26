/**
 * @fileoverview MCP server catalog and connection management client.
 *
 * @packageDocumentation
 * @module MCP
 */

import { CloyApiError } from "./errors";
import type { CloyAuthConfig } from "./types";
import { resolveAuthHeaders } from "./auth";

const DEFAULT_BASE_URL = "https://api.clovinsec.com";
const DEFAULT_TIMEOUT = 30_000;
const SDK_VERSION = "2.0.1";

const IDEMPOTENT_METHODS = new Set(["POST", "PUT", "PATCH"]);
const RETRY_STATUSES = new Set([429, 502, 503, 504]);
const MAX_RETRIES = 3;
const RETRY_BASE_DELAY_MS = 1_000;

/**
 * Generate a cryptographically random URL-safe token.
 *
 * @param bytes - Number of random bytes to encode
 * @returns URL-safe base64 string
 * @throws {Error} When Web Crypto API is unavailable
 */
function randomToken(bytes = 16): string {
  const buf = new Uint8Array(bytes);
  const cryptoApi = globalThis.crypto;
  if (!cryptoApi?.getRandomValues) {
    throw new Error("Secure random unavailable: Web Crypto API required");
  }
  cryptoApi.getRandomValues(buf);
  return btoa(String.fromCharCode(...buf)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

/**
 * Sleep for the given duration.
 *
 * @param ms - Duration in milliseconds
 */
async function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** Information about an MCP server in the platform catalog. */
export interface McpServerInfo {
  /** Unique server identifier */
  id: string;
  /** Human-readable server name */
  name: string;
  /** Description of the server's capabilities */
  description: string;
  /** Category this server belongs to */
  category: string;
  /** Server version string */
  version: string;
  /** List of supported capabilities */
  capabilities: string[];
  /** JSON Schema for server configuration */
  configSchema: Record<string, unknown>;
  /** URL to documentation */
  docsUrl?: string;
  /** URL to an icon image */
  iconUrl?: string;
}

/** A tenant's connection to an MCP server. */
export interface McpConnection {
  /** Unique connection identifier */
  connectionId: string;
  /** Catalog server ID this connection points to */
  serverId: string;
  /** Display name of the connected server */
  serverName: string;
  /** Connection status */
  status: "connected" | "disconnected" | "error";
  /** Server-specific configuration (API keys, endpoints, etc.) */
  config: Record<string, unknown>;
  /** ISO timestamp when the connection was established */
  connectedAt?: string;
  /** ISO timestamp of the last successful ping */
  lastPingAt?: string;
  /** Error message if status is "error" */
  error?: string;
}

/**
 * Request body for connecting to an MCP server.
 *
 * Mirrors backend `McpServerConnectRequest`.
 */
export interface McpServerConnectRequest {
  /** Catalog server ID or `custom` */
  serverId: string;
  /** Display name for the connection */
  serverName: string;
  /** MCP server URL or `npx:` command */
  serverUrl: string;
  /** Credential key-value pairs (encrypted server-side) */
  credentials?: Record<string, string>;
  /** Additional server configuration */
  config?: Record<string, unknown>;
}

/**
 * Client for the MCP server catalog and connections API.
 *
 * @example
 * ```typescript
 * const mcp = new McpClient({ bearerToken: "jwt..." });
 * const conn = await mcp.connect({
 *   serverId: "custom",
 *   serverName: "Postgres",
 *   serverUrl: "https://mcp.example.com",
 * });
 * ```
 */
export class McpClient {
  private auth: CloyAuthConfig;
  private readonly baseUrl: string;
  private readonly timeout: number;
  private readonly onRequest?: (method: string, path: string, headers: Record<string, string>) => void;
  private readonly onResponse?: (method: string, path: string, statusCode: number, durationMs: number, requestId: string) => void;
  private _lastRequestId = "";

  /**
   * Create a new McpClient.
   *
   * @param config - Authentication and configuration options
   * @throws {Error} When neither apiKey nor bearerToken is provided
   */
  constructor(config: CloyAuthConfig) {
    if (!config.apiKey?.trim() && !config.bearerToken?.trim()) {
      throw new Error("apiKey or bearerToken is required");
    }
    this.auth = {
      ...config,
      apiKey: config.apiKey?.trim() || undefined,
      bearerToken: config.bearerToken?.trim() || undefined,
    };
    this.baseUrl = (config.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.timeout = config.timeout ?? DEFAULT_TIMEOUT;
    this.onRequest = config.onRequest;
    this.onResponse = config.onResponse;
  }

  /**
   * Update the bearer token used for API requests.
   *
   * @param token - The new bearer token
   * @throws {Error} When token is empty
   */
  setToken(token: string): void {
    if (!token?.trim()) throw new Error("Bearer token is required");
    this.auth = { ...this.auth, bearerToken: token.trim() };
  }

  /**
   * Return the request ID of the most recent API request.
   *
   * @returns The last X-Cloy-Request-Id header value
   */
  getLastRequestId(): string {
    return this._lastRequestId;
  }

  private async request<T>(
    method: string,
    path: string,
    body?: unknown,
    query?: Record<string, string>,
    idempotencyKey?: string,
  ): Promise<T> {
    let url = `${this.baseUrl}/api/v1/integrations/mcp-servers${path}`;
    if (query) {
      const qs = new URLSearchParams(query).toString();
      if (qs) url += `?${qs}`;
    }

    const headers: Record<string, string> = {
      ...resolveAuthHeaders(this.auth),
      "Content-Type": "application/json",
      "User-Agent": `@cloy/sdk/${SDK_VERSION}`,
      "X-Cloy-Request-Id": randomToken(16),
    };
    this._lastRequestId = headers["X-Cloy-Request-Id"];
    if (IDEMPOTENT_METHODS.has(method)) {
      headers["Idempotency-Key"] = idempotencyKey ?? randomToken(24);
    }

    const hookStartTime = Date.now();
    this.onRequest?.(method, path, headers);

    let delayMs = RETRY_BASE_DELAY_MS;
    let lastErr: Error = new Error("No attempts made");
    for (let attempt = 0; attempt <= MAX_RETRIES; attempt++) {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), this.timeout);
      try {
        const resp = await fetch(url, {
          method,
          headers,
          body: body ? JSON.stringify(body) : undefined,
          signal: ctrl.signal,
        });

        if (!RETRY_STATUSES.has(resp.status)) {
          this.onResponse?.(method, path, resp.status, Date.now() - hookStartTime, this._lastRequestId);
          const json = await resp.json();
          if (!resp.ok) {
            throw new CloyApiError(
              json?.detail ?? json?.message ?? resp.statusText,
              resp.status,
              json,
            );
          }
          return (json?.data ?? json) as T;
        }

        if (attempt === MAX_RETRIES) {
          lastErr = new CloyApiError(`Server error (${resp.status}) after ${MAX_RETRIES} retries`, resp.status, {});
          this.onResponse?.(method, path, resp.status, Date.now() - hookStartTime, this._lastRequestId);
          break;
        }

        const retryAfter = resp.headers.get("Retry-After");
        if (retryAfter && /^\d+$/.test(retryAfter.trim())) {
          delayMs = parseInt(retryAfter, 10) * 1_000;
        } else {
          delayMs = Math.min(delayMs * 2, 60_000);
        }
        await sleep(delayMs);
      } finally {
        clearTimeout(timer);
      }
    }
    throw lastErr;
  }

  /**
   * List all available MCP servers from the platform catalog.
   *
   * @param options - Optional filter parameters
   * @returns A list of catalog servers with total count
   * @throws {CloyApiError} When the API returns an error
   */
  async listCatalog(options?: {
    category?: string;
    search?: string;
  }): Promise<{ servers: McpServerInfo[]; total: number }> {
    const q: Record<string, string> = {};
    if (options?.category) q.category = options.category;
    if (options?.search) q.search = options.search;
    return this.request("GET", "/catalog", undefined, q);
  }

  /**
   * List all MCP server categories.
   *
   * @returns A list of available category names
   * @throws {CloyApiError} When the API returns an error
   */
  async listCategories(): Promise<{ categories: string[] }> {
    return this.request("GET", "/categories");
  }

  /**
   * List all MCP servers connected by the tenant.
   *
   * @returns A list of active connections with total count
   * @throws {CloyApiError} When the API returns an error
   */
  async listConnections(): Promise<{
    connections: McpConnection[];
    total: number;
  }> {
    return this.request("GET", "");
  }

  /**
   * Connect to an MCP server from the catalog.
   *
   * @param request - Connection request matching backend `McpServerConnectRequest`
   * @returns The created connection details
   * @throws {CloyApiError} When the API returns an error
   *
   * @example
   * ```typescript
   * const conn = await mcp.connect({
   *   serverId: "custom",
   *   serverName: "My MCP",
   *   serverUrl: "https://mcp.example.com/sse",
   *   credentials: { apiKey: "..." },
   * });
   * ```
   */
  async connect(request: McpServerConnectRequest): Promise<McpConnection> {
    return this.request("POST", "", request);
  }

  /**
   * Disconnect and remove an MCP server connection.
   *
   * @param connectionId - The connection ID to remove
   * @throws {CloyApiError} When the API returns an error
   */
  async disconnect(connectionId: string): Promise<void> {
    await this.request("DELETE", `/${connectionId}`);
  }

  /**
   * Test connectivity to a connected MCP server.
   *
   * @param connectionId - The connection ID to test
   * @returns Test results including success, latency, and capabilities
   * @throws {CloyApiError} When the API returns an error
   */
  async testConnection(connectionId: string): Promise<{
    success: boolean;
    latencyMs?: number;
    capabilities?: string[];
    error?: string;
  }> {
    return this.request("POST", `/${connectionId}/test`);
  }
}

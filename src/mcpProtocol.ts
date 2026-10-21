/**
 * @fileoverview MCP JSON-RPC protocol client for `/api/v1/mcp/*` endpoints.
 *
 * @packageDocumentation
 * @module McpProtocol
 */

import { CloyApiError } from "./errors";
import { resolveMcpAuthHeaders } from "./auth";

const DEFAULT_BASE_URL = "https://api.clovinsec.com";
const DEFAULT_TIMEOUT = 30_000;

/**
 * Negotiable MCP protocol versions, newest-first — mirrors the CLI server
 * (`cli/agent/tools/mcp/mcpServer.py`) and the backend
 * `MCP_SUPPORTED_PROTOCOL_VERSIONS`. A candidate is accepted only when the
 * server explicitly echoes it; the legacy 2024-11-05 pin stays last so old
 * peers can still be negotiated with, never assumed silently.
 */
const MCP_SUPPORTED_PROTOCOL_VERSIONS = [
  "2025-11-25",
  "2025-06-18",
  "2025-03-26",
  "2024-11-05",
] as const;

const SDK_VERSION = "2.0.1";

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

/** Definition of an MCP tool available through a protocol connection. */
export interface McpToolDefinition {
  /** Tool name (used for tools/call) */
  name: string;
  /** Human-readable description of what the tool does */
  description?: string;
  /** JSON Schema for the tool's input parameters */
  inputSchema?: Record<string, unknown>;
}

/** Definition of an MCP resource exposed by the protocol endpoint. */
export interface McpResourceDefinition {
  /** Resource URI */
  uri: string;
  /** Human-readable resource name */
  name: string;
  /** Description of the resource contents */
  description?: string;
  /** MIME type of the resource payload */
  mimeType?: string;
}

/** Contents returned from `resources/read`. */
export interface McpResourceContents {
  /** Resource URI that was read */
  uri: string;
  /** MIME type of the contents */
  mimeType?: string;
  /** Text contents when the resource is textual */
  text?: string;
  /** Base64-encoded binary contents */
  blob?: string;
}

/** Information about the MCP protocol endpoint. */
export interface McpProtocolInfo {
  /** Server name */
  name: string;
  /** Server version */
  version: string;
  /** Supported MCP protocol version */
  protocolVersion: string;
  /** Server capabilities */
  capabilities?: Record<string, unknown>;
  /** Server identification information */
  serverInfo?: { name: string; version: string };
  /** Authentication configuration */
  auth?: { type: string; tokenPrefix?: string; manageTokensUrl?: string };
}

/** Options for subscribing to the MCP SSE stream. */
export interface McpSseSubscribeOptions {
  /** Callback invoked for each SSE event chunk */
  onEvent?: (event: { event?: string; data: string }) => void;
  /** Optional abort signal to stop the stream */
  signal?: AbortSignal;
}

type JsonRpcResponse<T> = {
  jsonrpc: "2.0";
  id?: number | string | null;
  result?: T;
  error?: { code: number; message: string; data?: unknown };
};

/**
 * Error returned by the MCP protocol API.
 *
 * Extends {@link CloyApiError} for consistent error handling across the SDK.
 */
export class McpApiError extends CloyApiError {}

/**
 * Client for the MCP JSON-RPC protocol endpoint.
 *
 * Communicates with `POST /api/v1/mcp/message` using a `cloy_mcp_*`
 * token created in Organization Settings.
 *
 * @example
 * ```typescript
 * const mcp = new McpProtocolClient({ mcpToken: "cloy_mcp_live_..." });
 * const info = await mcp.getInfo();
 * const { tools } = await mcp.listTools();
 * const { resources } = await mcp.listResources();
 * ```
 */
export class McpProtocolClient {
  private readonly token: string;
  private readonly baseUrl: string;
  private readonly timeout: number;
  private readonly onRequest?: (method: string, path: string, headers: Record<string, string>) => void;
  private readonly onResponse?: (method: string, path: string, statusCode: number, durationMs: number, requestId: string) => void;
  private requestId = 0;
  private _lastRequestId = "";

  /**
   * Create a new McpProtocolClient.
   *
   * @param config - Configuration options
   * @param config.mcpToken - A `cloy_mcp_*` token for authentication
   * @param config.baseUrl - Base URL (default: https://api.clovinsec.com)
   * @param config.timeout - Request timeout in ms (default: 30000)
   * @param config.onRequest - Callback before each API request
   * @param config.onResponse - Callback after each API response
   * @throws {Error} When the token does not start with `cloy_mcp_`
   */
  constructor(config: {
    mcpToken: string;
    baseUrl?: string;
    timeout?: number;
    onRequest?: (method: string, path: string, headers: Record<string, string>) => void;
    onResponse?: (method: string, path: string, statusCode: number, durationMs: number, requestId: string) => void;
  }) {
    if (!config.mcpToken?.startsWith("cloy_mcp_")) {
      throw new Error("McpProtocolClient requires a cloy_mcp_* token");
    }
    this.token = config.mcpToken;
    this.baseUrl = (config.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.timeout = config.timeout ?? DEFAULT_TIMEOUT;
    this.onRequest = config.onRequest;
    this.onResponse = config.onResponse;
  }

  /**
   * Return the request ID of the most recent API request.
   *
   * @returns The last X-Cloy-Request-Id header value
   */
  getLastRequestId(): string {
    return this._lastRequestId;
  }

  /**
   * Get MCP protocol endpoint info.
   *
   * @returns The MCP protocol information including capabilities and auth config
   * @throws {McpApiError} When the API returns an error
   *
   * @example
   * ```typescript
   * const info = await mcp.getInfo();
   * console.log(info.protocolVersion);
   * ```
   */
  async getInfo(): Promise<McpProtocolInfo> {
    const headers: Record<string, string> = {
      ...resolveMcpAuthHeaders(this.token),
      Accept: "application/json",
      "User-Agent": `@cloy/sdk/${SDK_VERSION}`,
      "X-Cloy-Request-Id": randomToken(16),
    };
    this._lastRequestId = headers["X-Cloy-Request-Id"];

    const path = "/api/v1/mcp/info";
    const hookStartTime = Date.now();
    this.onRequest?.("GET", path, headers);

    let delayMs = RETRY_BASE_DELAY_MS;
    let lastErr: Error = new Error("No attempts made");
    for (let attempt = 0; attempt <= MAX_RETRIES; attempt++) {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), this.timeout);
      try {
        const resp = await fetch(`${this.baseUrl}${path}`, {
          method: "GET",
          headers,
          signal: ctrl.signal,
        });

        if (!RETRY_STATUSES.has(resp.status)) {
          this.onResponse?.("GET", path, resp.status, Date.now() - hookStartTime, this._lastRequestId);
          const json = await resp.json();
          if (!resp.ok) {
            throw new McpApiError(
              json?.detail ?? json?.message ?? resp.statusText,
              resp.status,
              json,
            );
          }
          return json as McpProtocolInfo;
        }

        if (attempt === MAX_RETRIES) {
          lastErr = new McpApiError(`Server error (${resp.status}) after ${MAX_RETRIES} retries`, resp.status, {});
          this.onResponse?.("GET", path, resp.status, Date.now() - hookStartTime, this._lastRequestId);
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
   * Perform the MCP handshake with the server.
   *
   * Negotiates the protocol version newest-first over
   * `MCP_SUPPORTED_PROTOCOL_VERSIONS`: a candidate is accepted only when the
   * server's reply echoes exactly the requested version. When no candidate
   * matches, the last mismatch is thrown (fail closed — a legacy
   * 2024-11-05 peer is honored only via that explicit echo, never silently).
   *
   * @param clientInfo - Optional client identification (name and version)
   * @returns Server capabilities and info from the handshake
   * @throws {McpApiError} When the RPC call fails or no supported protocol
   *   version is negotiated
   */
  async initialize(clientInfo?: { name: string; version: string }) {
    const resolvedClient = clientInfo ?? { name: "@cloy/sdk", version: SDK_VERSION };
    let lastError: McpApiError | null = null;
    for (const version of MCP_SUPPORTED_PROTOCOL_VERSIONS) {
      const result = await this.rpc<{
        protocolVersion?: string;
        capabilities: Record<string, unknown>;
        serverInfo: Record<string, unknown>;
      }>("initialize", {
        protocolVersion: version,
        capabilities: {},
        clientInfo: resolvedClient,
      });
      if (result?.protocolVersion === version) {
        return result;
      }
      lastError = new McpApiError(
        `MCP server replied protocolVersion ${String(result?.protocolVersion)} for requested ${version}`,
        0,
        result ?? {},
      );
    }
    throw lastError ?? new McpApiError("MCP server negotiated no supported protocol version", 0, {});
  }

  /**
   * List tools available for this token's scopes.
   *
   * @returns A list of tool definitions
   * @throws {McpApiError} When the RPC call fails
   */
  async listTools(): Promise<{ tools: McpToolDefinition[] }> {
    return this.rpc("tools/list", {});
  }

  /**
   * List resources available for this token's scopes.
   *
   * @returns A list of resource definitions
   * @throws {McpApiError} When the RPC call fails
   *
   * @example
   * ```typescript
   * const { resources } = await mcp.listResources();
   * ```
   */
  async listResources(): Promise<{ resources: McpResourceDefinition[] }> {
    return this.rpc("resources/list", {});
  }

  /**
   * Read a resource by URI.
   *
   * @param uri - The resource URI returned from {@link listResources}
   * @param params - Optional additional read parameters
   * @returns Resource contents
   * @throws {McpApiError} When the RPC call fails
   *
   * @example
   * ```typescript
   * const contents = await mcp.readResource("cloy://findings/latest");
   * ```
   */
  async readResource(
    uri: string,
    params: Record<string, unknown> = {},
  ): Promise<{ contents: McpResourceContents[] }> {
    return this.rpc("resources/read", { uri, ...params });
  }

  /**
   * Execute an MCP tool by name.
   *
   * @param name - The tool name to call
   * @param args - Arguments to pass to the tool
   * @returns The tool execution result
   * @throws {McpApiError} When the RPC call fails
   */
  async callTool(name: string, args: Record<string, unknown> = {}) {
    return this.rpc("tools/call", { name, arguments: args });
  }

  /**
   * Subscribe to the MCP SSE stream at `GET /api/v1/mcp/sse`.
   *
   * The server emits an `endpoint` event pointing to the JSON-RPC message
   * handler, followed by keep-alive pings.
   *
   * @param options - Stream handling options
   * @returns The fetch `Response` with a readable SSE body
   * @throws {McpApiError} When the stream cannot be opened
   *
   * @example
   * ```typescript
   * const resp = await mcp.subscribeSse({
   *   onEvent: ({ event, data }) => console.log(event, data),
   * });
   * ```
   */
  async subscribeSse(options: McpSseSubscribeOptions = {}): Promise<Response> {
    const path = "/api/v1/mcp/sse";
    const headers: Record<string, string> = {
      ...resolveMcpAuthHeaders(this.token),
      Accept: "text/event-stream",
      "User-Agent": `@cloy/sdk/${SDK_VERSION}`,
      "X-Cloy-Request-Id": randomToken(16),
    };
    this._lastRequestId = headers["X-Cloy-Request-Id"];

    const hookStartTime = Date.now();
    this.onRequest?.("GET", path, headers);

    const resp = await fetch(`${this.baseUrl}${path}`, {
      method: "GET",
      headers,
      signal: options.signal,
    });

    this.onResponse?.("GET", path, resp.status, Date.now() - hookStartTime, this._lastRequestId);

    if (!resp.ok || !resp.body) {
      let message = `SSE connect failed: ${resp.status}`;
      try {
        const json = await resp.json();
        message = json?.detail ?? json?.message ?? message;
      } catch (parseErr: unknown) {
        if (!(parseErr instanceof SyntaxError) && !(parseErr instanceof TypeError)) {
          throw parseErr;
        }
      }
      throw new McpApiError(message, resp.status);
    }

    if (options.onEvent) {
      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      void (async () => {
        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            buffer += decoder.decode(value, { stream: true });
            const chunks = buffer.split("\n\n");
            buffer = chunks.pop() ?? "";
            for (const chunk of chunks) {
              const lines = chunk.split("\n");
              let eventName: string | undefined;
              let data = "";
              for (const line of lines) {
                if (line.startsWith("event: ")) eventName = line.slice(7).trim();
                if (line.startsWith("data: ")) data += line.slice(6);
              }
              if (data || eventName) {
                options.onEvent?.({ event: eventName, data });
              }
            }
          }
        } catch (streamErr: unknown) {
          const aborted =
            (streamErr instanceof DOMException && streamErr.name === "AbortError") ||
            (streamErr instanceof Error && streamErr.name === "AbortError");
          if (!aborted) {
            options.onEvent?.({
              event: "error",
              data: streamErr instanceof Error ? streamErr.message : String(streamErr),
            });
          }
        }
      })();
    }

    return resp;
  }

  /**
   * Make a low-level JSON-RPC call against the MCP message endpoint.
   *
   * @param method - The JSON-RPC method name
   * @param params - Parameters for the method
   * @returns The result from the JSON-RPC response
   * @throws {McpApiError} When the RPC call fails or returns an error
   */
  async rpc<T = unknown>(method: string, params: Record<string, unknown> = {}): Promise<T> {
    const id = ++this.requestId;
    const path = "/api/v1/mcp/message";

    const headers: Record<string, string> = {
      ...resolveMcpAuthHeaders(this.token),
      "Content-Type": "application/json",
      Accept: "application/json",
      "User-Agent": `@cloy/sdk/${SDK_VERSION}`,
      "X-Cloy-Request-Id": randomToken(16),
    };
    this._lastRequestId = headers["X-Cloy-Request-Id"];
    headers["Idempotency-Key"] = randomToken(24);

    const hookStartTime = Date.now();
    this.onRequest?.("POST", path, headers);

    let delayMs = RETRY_BASE_DELAY_MS;
    let lastErr: Error = new Error("No attempts made");
    for (let attempt = 0; attempt <= MAX_RETRIES; attempt++) {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), this.timeout);
      try {
        const resp = await fetch(`${this.baseUrl}${path}`, {
          method: "POST",
          headers,
          body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
          signal: ctrl.signal,
        });

        const json = (await resp.json()) as JsonRpcResponse<T>;

        if (!RETRY_STATUSES.has(resp.status)) {
          this.onResponse?.("POST", path, resp.status, Date.now() - hookStartTime, this._lastRequestId);
          if (!resp.ok || json.error) {
            throw new McpApiError(
              json.error?.message ?? resp.statusText,
              resp.status,
              json,
            );
          }
          return json.result as T;
        }

        if (attempt === MAX_RETRIES) {
          lastErr = new McpApiError(
            json?.error?.message ?? `Server error (${resp.status}) after ${MAX_RETRIES} retries`,
            resp.status,
            json ?? {},
          );
          this.onResponse?.("POST", path, resp.status, Date.now() - hookStartTime, this._lastRequestId);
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
}

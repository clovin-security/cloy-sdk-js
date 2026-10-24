
import { CloyApiError } from "./errors";
import { resolveMcpAuthHeaders } from "./auth";

const DEFAULT_BASE_URL = "https://api.clovinsec.com";
const DEFAULT_TIMEOUT = 30_000;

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

function randomToken(bytes = 16): string {
  const buf = new Uint8Array(bytes);
  const cryptoApi = globalThis.crypto;
  if (!cryptoApi?.getRandomValues) {
    throw new Error("Secure random unavailable: Web Crypto API required");
  }
  cryptoApi.getRandomValues(buf);
  return btoa(String.fromCharCode(...buf)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

async function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export interface McpToolDefinition {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
}

export interface McpResourceDefinition {
  uri: string;
  name: string;
  description?: string;
  mimeType?: string;
}

export interface McpResourceContents {
  uri: string;
  mimeType?: string;
  text?: string;
  blob?: string;
}

export interface McpProtocolInfo {
  name: string;
  version: string;
  protocolVersion: string;
  capabilities?: Record<string, unknown>;
  serverInfo?: { name: string; version: string };
  auth?: { type: string; tokenPrefix?: string; manageTokensUrl?: string };
}

export interface McpSseSubscribeOptions {
  onEvent?: (event: { event?: string; data: string }) => void;
  signal?: AbortSignal;
}

type JsonRpcResponse<T> = {
  jsonrpc: "2.0";
  id?: number | string | null;
  result?: T;
  error?: { code: number; message: string; data?: unknown };
};

export class McpApiError extends CloyApiError {}

export class McpProtocolClient {
  private readonly token: string;
  private readonly baseUrl: string;
  private readonly timeout: number;
  private readonly onRequest?: (method: string, path: string, headers: Record<string, string>) => void;
  private readonly onResponse?: (method: string, path: string, statusCode: number, durationMs: number, requestId: string) => void;
  private requestId = 0;
  private _lastRequestId = "";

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

  getLastRequestId(): string {
    return this._lastRequestId;
  }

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

  async listTools(): Promise<{ tools: McpToolDefinition[] }> {
    return this.rpc("tools/list", {});
  }

  async listResources(): Promise<{ resources: McpResourceDefinition[] }> {
    return this.rpc("resources/list", {});
  }

  async readResource(
    uri: string,
    params: Record<string, unknown> = {},
  ): Promise<{ contents: McpResourceContents[] }> {
    return this.rpc("resources/read", { uri, ...params });
  }

  async callTool(name: string, args: Record<string, unknown> = {}) {
    return this.rpc("tools/call", { name, arguments: args });
  }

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

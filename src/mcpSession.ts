
import { CloyApiError } from "./errors";
import type { CloyAuthConfig } from "./types";
import { assertSessionCredential, resolveAuthHeaders } from "./auth";

const DEFAULT_BASE_URL = "https://api.clovinsec.com";
const DEFAULT_TIMEOUT = 30_000;
const SDK_VERSION = "2.0.1";

const IDEMPOTENT_METHODS = new Set(["POST", "PUT", "PATCH"]);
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

export interface McpSessionFileChange {
  path: string;
  changeType?: string;
  linesAdded?: number;
  linesRemoved?: number;
}

export interface McpSessionCommand {
  command: string;
  exitCode?: number | null;
  durationMs?: number;
}

export interface McpSessionError {
  type?: string;
  message: string;
  file?: string;
  fixAttempted?: boolean;
  fixSucceeded?: boolean;
}

export interface McpSessionSnapshotRequest {
  sessionKind?: string;
  workspaceRoot?: string;
  activeFile?: string;
  filesChanged?: McpSessionFileChange[];
  commands?: McpSessionCommand[];
  errors?: McpSessionError[];
  metadata?: Record<string, unknown>;
}

export interface McpSessionSnapshot extends McpSessionSnapshotRequest {
  id?: string;
  updatedAt?: string;
}

export class McpSessionApiError extends CloyApiError {}

export class McpSessionClient {
  private auth: CloyAuthConfig;
  private readonly baseUrl: string;
  private readonly timeout: number;
  private _lastRequestId = "";

  constructor(config: CloyAuthConfig) {
    if (!config.bearerToken?.trim()) {
      throw new Error("McpSessionClient requires bearerToken (JWT)");
    }
    assertSessionCredential("McpSessionClient", config.bearerToken);
    this.auth = { ...config, bearerToken: config.bearerToken.trim() };
    this.baseUrl = (config.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.timeout = config.timeout ?? DEFAULT_TIMEOUT;
  }

  getLastRequestId(): string {
    return this._lastRequestId;
  }

  private async request<T>(
    method: string,
    path: string,
    body?: unknown,
  ): Promise<T> {
    const url = `${this.baseUrl}/api/v1/integrations/mcp-session${path}`;

    const headers: Record<string, string> = {
      ...resolveAuthHeaders(this.auth),
      "Content-Type": "application/json",
      "User-Agent": `@cloy/sdk/${SDK_VERSION}`,
      "X-Cloy-Request-Id": randomToken(16),
    };
    this._lastRequestId = headers["X-Cloy-Request-Id"];
    if (IDEMPOTENT_METHODS.has(method)) {
      headers["Idempotency-Key"] = randomToken(24);
    }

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
          const json = await resp.json();
          if (!resp.ok) {
            throw new McpSessionApiError(
              json?.detail?.message ?? json?.detail ?? json?.message ?? resp.statusText,
              resp.status,
              json,
            );
          }
          return (json?.data ?? json) as T;
        }

        if (attempt === MAX_RETRIES) {
          lastErr = new McpSessionApiError(`Server error (${resp.status}) after ${MAX_RETRIES} retries`, resp.status, {});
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

  async upsertSnapshot(snapshot: McpSessionSnapshotRequest): Promise<McpSessionSnapshot> {
    return this.request("POST", "/snapshot", snapshot);
  }

  async getSnapshot(): Promise<McpSessionSnapshot> {
    return this.request("GET", "/snapshot");
  }
}

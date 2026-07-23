/**
 * @fileoverview Client for MCP session snapshots at `/api/v1/integrations/mcp-session`.
 *
 * @packageDocumentation
 * @module McpSession
 */

import { CloyApiError } from "./errors";
import type { CloyAuthConfig } from "./types";
import { resolveAuthHeaders } from "./auth";

const DEFAULT_BASE_URL = "https://api.clovinsec.com";
const DEFAULT_TIMEOUT = 30_000;
const SDK_VERSION = "2.0.0";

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

/** A file change recorded in an MCP session snapshot. */
export interface McpSessionFileChange {
  /** File path relative to workspace root */
  path: string;
  /** Change type such as `modified` or `added` */
  changeType?: string;
  /** Lines added */
  linesAdded?: number;
  /** Lines removed */
  linesRemoved?: number;
}

/** A shell command recorded in an MCP session snapshot. */
export interface McpSessionCommand {
  /** Command string */
  command: string;
  /** Process exit code */
  exitCode?: number | null;
  /** Duration in milliseconds */
  durationMs?: number;
}

/** An error recorded in an MCP session snapshot. */
export interface McpSessionError {
  /** Error type */
  type?: string;
  /** Error message */
  message: string;
  /** Related file path */
  file?: string;
  /** Whether a fix was attempted */
  fixAttempted?: boolean;
  /** Whether the fix succeeded */
  fixSucceeded?: boolean;
}

/** Request body for upserting an MCP session snapshot. */
export interface McpSessionSnapshotRequest {
  /** Session kind, default `external_coding_agent` */
  sessionKind?: string;
  /** Workspace root path */
  workspaceRoot?: string;
  /** Currently active file path */
  activeFile?: string;
  /** Changed files in the session */
  filesChanged?: McpSessionFileChange[];
  /** Commands executed in the session */
  commands?: McpSessionCommand[];
  /** Errors encountered in the session */
  errors?: McpSessionError[];
  /** Arbitrary metadata */
  metadata?: Record<string, unknown>;
}

/** Stored MCP session snapshot returned by the API. */
export interface McpSessionSnapshot extends McpSessionSnapshotRequest {
  /** Snapshot record ID */
  id?: string;
  /** ISO timestamp when the snapshot was saved */
  updatedAt?: string;
}

/**
 * Error returned by the MCP Session API.
 */
export class McpSessionApiError extends CloyApiError {}

/**
 * Client for MCP session snapshot ingest and retrieval.
 *
 * Used by external coding agents to share workspace context with Cloy.
 *
 * @example
 * ```typescript
 * const session = new McpSessionClient({ bearerToken: "jwt..." });
 * await session.upsertSnapshot({
 *   workspaceRoot: "/workspace/app",
 *   activeFile: "src/main.ts",
 * });
 * const latest = await session.getSnapshot();
 * ```
 */
export class McpSessionClient {
  private auth: CloyAuthConfig;
  private readonly baseUrl: string;
  private readonly timeout: number;
  private _lastRequestId = "";

  /**
   * @param config - Authentication and configuration options
   * @throws {Error} When bearerToken is not provided
   */
  constructor(config: CloyAuthConfig) {
    if (!config.bearerToken?.trim()) {
      throw new Error("McpSessionClient requires bearerToken (JWT)");
    }
    this.auth = { ...config, bearerToken: config.bearerToken.trim() };
    this.baseUrl = (config.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.timeout = config.timeout ?? DEFAULT_TIMEOUT;
  }

  /**
   * @returns The last X-Cloy-Request-Id header value
   */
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

  /**
   * Upsert the latest MCP session snapshot for the current user.
   *
   * @param snapshot - Snapshot payload
   * @returns Saved snapshot metadata
   */
  async upsertSnapshot(snapshot: McpSessionSnapshotRequest): Promise<McpSessionSnapshot> {
    return this.request("POST", "/snapshot", snapshot);
  }

  /**
   * Read the latest MCP session snapshot for the current user.
   *
   * @returns The latest snapshot, if one exists
   */
  async getSnapshot(): Promise<McpSessionSnapshot> {
    return this.request("GET", "/snapshot");
  }
}

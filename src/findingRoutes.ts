/**
 * @fileoverview Finding routing rules client.
 *
 * @packageDocumentation
 * @module FindingRoutes
 */

import { CloyApiError } from "./errors";

const DEFAULT_BASE_URL = "https://api.clovinsec.com";
const DEFAULT_TIMEOUT = 30_000;
const SDK_VERSION = "2.0.0";

const IDEMPOTENT_METHODS = new Set(["POST", "PUT", "PATCH"]);
const RETRY_STATUSES = new Set([429, 502, 503, 504]);
const MAX_RETRIES = 3;
const RETRY_BASE_DELAY_MS = 1_000;

/** A finding routing rule. */
export interface FindingRoute {
  /** Unique route identifier */
  id: string;
  /** Human-readable name */
  name: string;
  /** Destination type (e.g., "jira", "slack", "pagerduty") */
  destination: string;
  /** Destination-specific configuration */
  destinationConfig: Record<string, unknown>;
  /** Filters that determine which findings match this route */
  filters: {
    /** Include findings with these severities */
    severities?: string[];
    /** Include findings of these types */
    types?: string[];
    /** Include findings from these personas */
    personas?: string[];
    /** Minimum CVSS score to route */
    minCvss?: number;
  };
  /** Whether the route is active */
  enabled: boolean;
  /** ISO timestamp of creation */
  createdAt: string;
  /** ISO timestamp of last update */
  updatedAt: string;
}

/** Parameters for creating a new finding route. */
export interface CreateFindingRouteRequest {
  /** Human-readable name */
  name: string;
  /** Destination type (e.g., "jira", "slack", "pagerduty") */
  destination: string;
  /** Destination-specific configuration */
  destinationConfig: Record<string, unknown>;
  /** Filters that determine which findings match this route */
  filters?: {
    /** Include findings with these severities */
    severities?: string[];
    /** Include findings of these types */
    types?: string[];
    /** Include findings from these personas */
    personas?: string[];
    /** Minimum CVSS score to route */
    minCvss?: number;
  };
  /** Whether the route is active (default: true) */
  enabled?: boolean;
}

/**
 * Error returned by the Finding Routes API.
 *
 * Extends CloyApiError for consistent error handling across the SDK.
 */
export class FindingRoutesApiError extends CloyApiError {}

/**
 * Client for managing finding routing rules.
 *
 * Controls where security findings are automatically forwarded
 * based on severity, type, and persona filters.
 *
 * @remarks
 * Auth via bearer token. Destinations include Jira, Slack, PagerDuty,
 * email, and other third-party services.
 *
 * @example
 * ```typescript
 * const fr = new FindingRoutesClient({ bearerToken: "jwt..." });
 * const route = await fr.createRoute({
 *   name: "critical-to-jira",
 *   destination: "jira",
 *   destinationConfig: { project: "SEC" },
 *   filters: { severities: ["critical", "high"] }
 * });
 * ```
 */
export class FindingRoutesClient {
  private token: string;
  private readonly baseUrl: string;
  private readonly timeout: number;
  private readonly onRequest?: (method: string, path: string, headers: Record<string, string>) => void;
  private readonly onResponse?: (method: string, path: string, statusCode: number, durationMs: number, requestId: string) => void;
  private _lastRequestId = "";

  /**
   * Create a new FindingRoutesClient.
   *
   * @param config - Configuration options
   * @param config.bearerToken - Bearer token for API auth
   * @param config.baseUrl - Base URL (default: https://api.clovinsec.com)
   * @param config.timeout - Request timeout in ms (default: 30000)
   * @param config.onRequest - Callback before each API request
   * @param config.onResponse - Callback after each API response
   * @throws {Error} When bearerToken is not provided
   */
  constructor(config: {
    bearerToken: string;
    baseUrl?: string;
    timeout?: number;
    onRequest?: (method: string, path: string, headers: Record<string, string>) => void;
    onResponse?: (method: string, path: string, statusCode: number, durationMs: number, requestId: string) => void;
  }) {
    if (!config.bearerToken?.trim()) throw new Error("Bearer token is required");
    this.token = config.bearerToken.trim();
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
    this.token = token.trim();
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
  ): Promise<T> {
    let url = `${this.baseUrl}/api/v1/finding-routes${path}`;
    if (query) {
      const qs = new URLSearchParams(query).toString();
      if (qs) url += `?${qs}`;
    }

    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.token}`,
      "Content-Type": "application/json",
      "User-Agent": `@cloy/sdk/${SDK_VERSION}`,
      "X-Cloy-Request-Id": randomToken(16),
    };
    this._lastRequestId = headers["X-Cloy-Request-Id"];
    if (IDEMPOTENT_METHODS.has(method)) {
      headers["Idempotency-Key"] = randomToken(24);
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
            throw new FindingRoutesApiError(
              json?.detail ?? json?.message ?? resp.statusText,
              resp.status,
              json,
            );
          }
          return (json?.data ?? json) as T;
        }

        if (attempt === MAX_RETRIES) {
          lastErr = new FindingRoutesApiError(`Server error (${resp.status}) after ${MAX_RETRIES} retries`, resp.status, {});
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
   * List all finding routes for the tenant.
   *
   * @returns A list of finding routes with total count
   * @throws {FindingRoutesApiError} When the API returns an error
   *
   * @example
   * const { routes } = await fr.listRoutes();
   */
  async listRoutes(): Promise<{ routes: FindingRoute[]; total: number }> {
    return this.request("GET", "");
  }

  /**
   * Create a new finding route.
   *
   * @param req - The route creation parameters
   * @returns The created route
   * @throws {FindingRoutesApiError} When the API returns an error
   *
   * @example
   * const route = await fr.createRoute({
   *   name: "critical-to-slack",
   *   destination: "slack",
   *   destinationConfig: { channel: "#security" },
   *   filters: { severities: ["critical"] }
   * });
   */
  async createRoute(req: CreateFindingRouteRequest): Promise<FindingRoute> {
    return this.request("POST", "", req);
  }

  /**
   * Get a specific finding route by ID.
   *
   * @param routeId - The route ID
   * @returns The finding route details
   * @throws {FindingRoutesApiError} When the API returns an error
   */
  async getRoute(routeId: string): Promise<FindingRoute> {
    return this.request("GET", `/${routeId}`);
  }

  /**
   * Update fields of an existing finding route.
   *
   * @param routeId - The route ID to update
   * @param updates - Partial route fields to update
   * @returns The updated route
   * @throws {FindingRoutesApiError} When the API returns an error
   */
  async updateRoute(
    routeId: string,
    updates: Partial<CreateFindingRouteRequest>,
  ): Promise<FindingRoute> {
    return this.request("PATCH", `/${routeId}`, updates);
  }

  /**
   * Delete a finding route.
   *
   * @param routeId - The route ID to delete
   * @throws {FindingRoutesApiError} When the API returns an error
   */
  async deleteRoute(routeId: string): Promise<void> {
    await this.request("DELETE", `/${routeId}`);
  }

  /**
   * Test a finding route by sending a sample finding payload.
   *
   * Returns the delivery result for debugging.
   *
   * @param routeId - The route ID to test
   * @param sampleFinding - Optional sample finding payload to send
   * @returns Test result with success status and optional error
   * @throws {FindingRoutesApiError} When the API returns an error
   *
   * @example
   * const result = await fr.testRoute("route_abc");
   * console.log(result.success, result.response);
   */
  async testRoute(
    routeId: string,
    sampleFinding?: Record<string, unknown>,
  ): Promise<{ success: boolean; response?: unknown; error?: string }> {
    return this.request("POST", "/test", { routeId, sampleFinding });
  }
}

// =============================================================================
// UTILS
// =============================================================================

function randomToken(bytes = 16): string {
  const buf = new Uint8Array(bytes);
  const cryptoApi = globalThis.crypto;
  if (!cryptoApi?.getRandomValues) {
    throw new Error("Secure random unavailable: Web Crypto API required");
  }
  cryptoApi.getRandomValues(buf);
  return btoa(String.fromCharCode(...buf)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

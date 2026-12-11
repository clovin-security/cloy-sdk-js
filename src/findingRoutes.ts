
import { sdkHeaders } from "./sdkInfo";
import { assertRestCredential } from "./auth";
import { CloyApiError } from "./errors";

const DEFAULT_BASE_URL = "https://api.clovinsec.com";
const DEFAULT_TIMEOUT = 30_000;

const IDEMPOTENT_METHODS = new Set(["POST", "PUT", "PATCH"]);
const RETRY_STATUSES = new Set([429, 502, 503, 504]);
const MAX_RETRIES = 3;
const RETRY_BASE_DELAY_MS = 1_000;

export interface FindingRoute {
  id: string;
  name: string;
  destination: string;
  destinationConfig: Record<string, unknown>;
  filters: {
    severities?: string[];
    types?: string[];
    personas?: string[];
    minCvss?: number;
  };
  enabled: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface CreateFindingRouteRequest {
  name: string;
  destination: string;
  destinationConfig: Record<string, unknown>;
  filters?: {
    severities?: string[];
    types?: string[];
    personas?: string[];
    minCvss?: number;
  };
  enabled?: boolean;
}

const SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"];

/** Translate the client's field names into the backend's: destination_type, destination_config and conditions.
 * The backend matches on one minimum severity, so `severities` becomes the lowest listed one as `min_severity`;
 * `minCvss` has no backend field and is not sent. */
function toWireBody(req: Partial<CreateFindingRouteRequest>): Record<string, unknown> {
  const body: Record<string, unknown> = {};
  if (req.name !== undefined) body.name = req.name;
  if (req.enabled !== undefined) body.enabled = req.enabled;
  if (req.destination !== undefined) body.destination_type = req.destination;
  if (req.destinationConfig !== undefined) body.destination_config = req.destinationConfig;
  if (req.filters !== undefined) {
    const conditions: Record<string, unknown> = {};
    const listed = new Set((req.filters.severities ?? []).map((s) => String(s).toLowerCase()));
    const lowest = SEVERITY_ORDER.find((s) => listed.has(s));
    if (lowest) conditions.min_severity = lowest;
    if (req.filters.types?.length) conditions.types = req.filters.types;
    if (req.filters.personas?.length) conditions.personas = req.filters.personas;
    if (Object.keys(conditions).length > 0) body.conditions = conditions;
  }
  return body;
}

export class FindingRoutesApiError extends CloyApiError {}

export class FindingRoutesClient {
  private token: string;
  private readonly baseUrl: string;
  private readonly timeout: number;
  private readonly onRequest?: (method: string, path: string, headers: Record<string, string>) => void;
  private readonly onResponse?: (method: string, path: string, statusCode: number, durationMs: number, requestId: string) => void;
  private _lastRequestId = "";

  constructor(config: {
    bearerToken: string;
    baseUrl?: string;
    timeout?: number;
    onRequest?: (method: string, path: string, headers: Record<string, string>) => void;
    onResponse?: (method: string, path: string, statusCode: number, durationMs: number, requestId: string) => void;
  }) {
    if (!config.bearerToken?.trim()) throw new Error("Bearer token is required");
    assertRestCredential(config);
    this.token = config.bearerToken.trim();
    this.baseUrl = (config.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.timeout = config.timeout ?? DEFAULT_TIMEOUT;
    this.onRequest = config.onRequest;
    this.onResponse = config.onResponse;
  }

  setToken(token: string): void {
    if (!token?.trim()) throw new Error("Bearer token is required");
    assertRestCredential({ bearerToken: token });
    this.token = token.trim();
  }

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
      ...sdkHeaders(),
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

  async listRoutes(): Promise<{ routes: FindingRoute[]; total: number }> {
    return this.request("GET", "");
  }

  async createRoute(req: CreateFindingRouteRequest): Promise<FindingRoute> {
    return this.request("POST", "", toWireBody(req));
  }

  async getRoute(routeId: string): Promise<FindingRoute> {
    return this.request("GET", `/${routeId}`);
  }

  async updateRoute(
    routeId: string,
    updates: Partial<CreateFindingRouteRequest>,
  ): Promise<FindingRoute> {
    return this.request("PATCH", `/${routeId}`, toWireBody(updates));
  }

  async deleteRoute(routeId: string): Promise<void> {
    await this.request("DELETE", `/${routeId}`);
  }

  async testRoute(
    routeId: string,
    sampleFinding?: Record<string, unknown>,
  ): Promise<{ success: boolean; response?: unknown; error?: string }> {
    return this.request("POST", "/test", { routeId, sampleFinding });
  }
}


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

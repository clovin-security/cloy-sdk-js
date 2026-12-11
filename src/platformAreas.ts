import type { CloyAuthConfig } from "./types";
import { resolveAuthHeaders } from "./auth";
import { CloyNotSupportedError, resolveCloyError } from "./errors";

/**
 * API-key access decisions for platform areas that had no SDK client (2026-12-10).
 * read = GET only. run = GET and POST only. ui-only = no client; the area is managed in the dashboard.
 * The server still applies the key owner's permissions on every call.
 */
export type PlatformAccess = "read" | "run" | "ui-only";

export interface PlatformArea {
  key: string;
  row: string;
  label: string;
  access: PlatformAccess;
  prefixes: readonly string[];
  reason: string;
}

const API = "/api/v1";
const DEFAULT_BASE_URL = "https://api.clovinsec.com";
const DEFAULT_TIMEOUT = 30_000;

export const PLATFORM_AREAS: Readonly<Record<string, PlatformArea>> = Object.freeze(
  Object.fromEntries(
    (
      [
        {
          key: "post_quantum", row: "SDK-066", label: "Post-quantum readiness", access: "read",
          prefixes: [`${API}/post-quantum`],
          reason: "Crypto inventory and readiness are useful in a CI gate; changes are made in the dashboard.",
        },
        {
          key: "data_security", row: "SDK-067", label: "Data security", access: "read",
          prefixes: [`${API}/data-security`],
          reason: "Inventory, labels and exposure can be read by scripts; policy and labelling changes stay in the dashboard.",
        },
        {
          key: "agent_assurance", row: "SDK-068", label: "Agent assurance, governance, AI-SPM, AI usage control", access: "read",
          prefixes: [`${API}/agent-assurance`, `${API}/agent-governance`, `${API}/ai-spm`, `${API}/ai-usage-control`],
          reason: "Posture and evidence can be read; governance advice is advice only and usage policies are set in the dashboard.",
        },
        {
          key: "email_browser_security", row: "SDK-069", label: "Browser and email security", access: "ui-only",
          prefixes: [],
          reason: "Mailbox connections, mail content and policy are administered by workspace admins in the dashboard; inbound mail integrations and the browser extension use their own tokens.",
        },
        {
          key: "asvm", row: "SDK-070", label: "ASVM", access: "run",
          prefixes: [`${API}/asvm`, `${API}/ctem`],
          reason: "Attack-surface scans and exposure reads are a normal CI and scheduler use.",
        },
        {
          key: "compliance", row: "SDK-071", label: "Compliance, risk, evidence, reports", access: "run",
          prefixes: [`${API}/compliance`, `${API}/domains/risk-management`, `${API}/evidence`, `${API}/reports`],
          reason: "Pipelines upload evidence, start assessments and pull reports.",
        },
        {
          key: "workflows", row: "SDK-072", label: "Workflows and missions", access: "run",
          prefixes: [`${API}/workflows`, `${API}/missions`, `${API}/tasks`],
          reason: "Pipelines trigger workflows and missions and read their results.",
        },
        {
          key: "soc_and_domains", row: "SDK-073", label: "SOC, domain personas, OT, cyber insurance, resilience", access: "ui-only",
          prefixes: [],
          reason: "These consoles carry human approval gates (response actions, claims, policies). Machine access to the personas goes through AgentsClient.",
        },
        {
          key: "org_and_billing", row: "SDK-074", label: "Org, services, subscription, migrations", access: "ui-only",
          prefixes: [],
          reason: "Members, billing, service agreements and migrations are administered by people in the dashboard, not by keys.",
        },
      ] as PlatformArea[]
    ).map((a) => [a.key, Object.freeze(a)]),
  ),
);

/** The decision table sorted by SDK row, for docs and up-front checks. */
export function apiKeyAccessTable(): PlatformArea[] {
  return Object.values(PLATFORM_AREAS).sort((a, b) => a.row.localeCompare(b.row));
}

function methodsFor(access: PlatformAccess): string[] {
  return access === "read" ? ["GET"] : access === "run" ? ["GET", "POST"] : [];
}

function decodeTwice(value: string): string {
  try {
    return decodeURIComponent(decodeURIComponent(value));
  } catch {
    return value;
  }
}

/** Full API path, or throws if the path leaves the area's route prefixes. */
function checkedPath(area: PlatformArea, path: string): string {
  const raw = String(path ?? "");
  if (!raw.startsWith("/") || /[\\?#\s]/.test(raw)) {
    throw new Error(`Invalid path ${JSON.stringify(raw)}: must start with '/' and carry no query, fragment or backslash`);
  }
  const decoded = decodeTwice(raw);
  if (/[\\?#\s]/.test(decoded) || decoded.includes("//") || decoded.split("/").some((s) => s === ".." || s === ".")) {
    throw new Error(`Invalid path ${JSON.stringify(raw)}: dot segments and empty segments are not allowed`);
  }
  const full = `${API}${raw}`;
  for (const prefix of area.prefixes) {
    if (full === prefix || full.startsWith(`${prefix}/`)) return full;
  }
  throw new Error(`Path ${JSON.stringify(raw)} is outside the ${area.key} area`);
}

/** Guarded client for one platform area. Paths are relative to /api/v1; the tenant comes from the credential. */
export class PlatformAreaClient {
  private readonly spec: PlatformArea;
  private readonly auth: CloyAuthConfig;
  private readonly baseUrl: string;
  private readonly timeout: number;

  constructor(area: string, config: CloyAuthConfig) {
    const spec = PLATFORM_AREAS[area];
    if (!spec) {
      throw new Error(`Unknown platform area ${JSON.stringify(area)}; known areas: ${Object.keys(PLATFORM_AREAS).sort().join(", ")}`);
    }
    if (spec.access === "ui-only") {
      throw new CloyNotSupportedError(`${spec.label} (${area}) is managed in the dashboard. ${spec.reason}`);
    }
    if (!config.bearerToken && !config.apiKey) {
      throw new Error("PlatformAreaClient requires bearerToken or apiKey");
    }
    resolveAuthHeaders(config); // refuses MCP and extension tokens before any request
    this.spec = spec;
    this.auth = config;
    this.baseUrl = (config.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.timeout = config.timeout ?? DEFAULT_TIMEOUT;
  }

  get area(): PlatformArea {
    return this.spec;
  }

  get<T = unknown>(path: string, query?: Record<string, string | number | boolean>): Promise<T> {
    return this.request<T>("GET", path, query);
  }

  post<T = unknown>(path: string, body?: unknown): Promise<T> {
    return this.request<T>("POST", path, undefined, body);
  }

  private async request<T>(
    method: string,
    path: string,
    query?: Record<string, string | number | boolean>,
    body?: unknown,
  ): Promise<T> {
    if (!methodsFor(this.spec.access).includes(method)) {
      throw new CloyNotSupportedError(`${method} in ${this.spec.label} (this area allows ${methodsFor(this.spec.access).join(" and ")} only)`);
    }
    const url = new URL(`${this.baseUrl}${checkedPath(this.spec, path)}`);
    for (const [k, v] of Object.entries(query ?? {})) url.searchParams.set(k, String(v));
    const headers: Record<string, string> = { "Content-Type": "application/json", ...resolveAuthHeaders(this.auth) };
    if (method === "POST") headers["Idempotency-Key"] = globalThis.crypto.randomUUID();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeout);
    try {
      const response = await fetch(url.toString(), {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: controller.signal,
      });
      const payload = response.status === 204 ? undefined : await response.json().catch(() => undefined);
      if (!response.ok) {
        const detail =
          payload && typeof payload === "object" && "detail" in payload
            ? String((payload as { detail?: unknown }).detail ?? "")
            : "";
        throw resolveCloyError((detail || `${this.spec.label} ${method} ${path} failed`).slice(0, 240), response.status, payload);
      }
      return payload as T;
    } finally {
      clearTimeout(timer);
    }
  }
}

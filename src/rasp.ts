
import { randomUUID } from "node:crypto";
import type { CloyAuthConfig } from "./types";
import { assertRestCredential, resolveAuthHeaders } from "./auth";
import {
  formatEntitlementHttpError,
  type EntitlementModule,
} from "./entitlements";

const DEFAULT_BASE_URL = "https://api.clovinsec.com";
const DEFAULT_TIMEOUT = 30_000;
const BASE_PATH = "/api/v1/rasp";

const RASP_STATUS_HINTS: Record<number, string> = {
  401: "Unauthorized — valid JWT required for RASP APIs",
  403: "Forbidden — rasp module not entitled (fail-closed)",
  404: "Not found — RASP resource missing",
  422: "Unprocessable entity — check RASP request schema",
};

export type RaspMode = "monitor" | "enforce";
export type RaspLanguage = "python" | "nodejs" | "java" | "dotnet" | "go" | "sidecar" | "ebpf";
/** Mirrors backend RaspAction; any other value is stored as "monitor". */
export type RaspAction = "monitor" | "block" | "terminate";

export interface RaspRegisterRequest {
  agent_id: string;
  application: string;
  language: RaspLanguage;
  environment?: string;
  version?: string;
  mode?: RaspMode;
  /** @deprecated Tenant is JWT-scoped — never send client tenant_id (MUST §12). */
  tenant_id?: string;
  metadata?: Record<string, unknown>;
}

export interface RaspRegisterResponse {
  agent_token?: string;
  agent_id?: string;
  registered_at?: string;
  [key: string]: unknown;
}

export interface RaspEvent {
  event_id: string;
  agent_id: string;
  attack_type: string;
  severity: string;
  action: RaspAction | "monitor" | "block";
  timestamp?: string;
  hook_point?: string;
  stack_trace?: string;
  url?: string;
  method?: string;
  user_identity?: string;
  payload_snippet?: string;
  request_headers?: Record<string, string>;
  request_params?: Record<string, unknown>;
  request_body?: Record<string, unknown>;
  confidence?: number;
  blocked?: boolean;
  risk_score?: number;
  evidence?: Record<string, unknown>;
  lease_id?: string;
  attestation_digest?: string;
  workload_id?: string;
  metadata?: Record<string, unknown>;
}

export interface RaspTelemetryRequest {
  agent_id: string;
  events: RaspEvent[];
}

export interface RaspEvaluateToolCallRequest {
  tool_name: string;
  arguments?: Record<string, unknown>;
  model?: string;
  mcp_server?: string;
  run_id?: string;
  session?: string;
}

export interface RaspEvaluateDecision {
  allowed?: boolean;
  action?: string;
  metadata?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface DlpVerdictInput {
  agentId: string;
  decision: "allow" | "warn" | "block" | "redact";
  findings?: Array<Record<string, unknown>>;
  channel?: string;
  hookPoint?: string;
  url?: string;
  site?: string;
  source?: string;
  mode?: RaspMode;
  eventId?: string;
  metadata?: Record<string, unknown>;
}

export function buildDlpRaspEvent(input: DlpVerdictInput): RaspEvent {
  const decision = String(input.decision || "allow").toLowerCase();
  const isBlock = decision === "block" || decision === "redact";
  const findings = Array.isArray(input.findings) ? input.findings : [];
  const safeFindings = findings.map((f) => {
    if (!f || typeof f !== "object") return f;
    const copy = { ...f };
    delete copy.value;
    return copy;
  });
  const dataClasses = [
    ...new Set(
      safeFindings
        .map((f) => String((f && (f.subtype || f.type)) || "").trim())
        .filter(Boolean),
    ),
  ];
  return {
    event_id: String(input.eventId || randomUUID().replace(/-/g, "")).slice(0, 128),
    agent_id: input.agentId,
    attack_type: "data_exfiltration",
    severity: isBlock ? "high" : "medium",
    action: isBlock ? "block" : "monitor",
    timestamp: new Date().toISOString(),
    hook_point: String(input.hookPoint || input.channel || "client_dlp").slice(0, 256),
    url: input.url ? String(input.url).slice(0, 2048) : undefined,
    confidence: 0.9,
    blocked: isBlock,
    metadata: (() => {
      const meta: Record<string, unknown> = {
        source: input.source || "endpoint_sensor",
        channel: String(input.channel || "unknown").slice(0, 64),
        action_taken: decision,
        verdict: decision,
        site: String(input.site || ""),
        enforcement: input.mode || "monitor",
        data_classes: dataClasses,
        findings: safeFindings.slice(0, 20),
        ...(input.metadata || {}),
      };
      delete meta.tenant_id;
      delete meta.tenantId;
      return meta;
    })(),
  };
}

export class RaspApiError extends Error {
  statusCode: number;
  missingModule: EntitlementModule | null;

  constructor(
    message: string,
    statusCode = 0,
    missingModule: EntitlementModule | null = null,
  ) {
    super(message);
    this.name = "RaspApiError";
    this.statusCode = statusCode;
    this.missingModule = missingModule;
  }
}

export class RaspSensorClient {
  private readonly auth: CloyAuthConfig;
  private readonly baseUrl: string;
  private readonly timeout: number;
  private agentToken: string | undefined;

  constructor(config: CloyAuthConfig & { agentToken?: string }) {
    if (!config.bearerToken && !config.apiKey) {
      throw new Error("RaspSensorClient requires bearerToken or apiKey");
    }
    assertRestCredential(config);
    this.auth = config;
    this.baseUrl = (config.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.timeout = config.timeout ?? DEFAULT_TIMEOUT;
    this.agentToken = config.agentToken;
  }

  getAgentToken(): string | undefined {
    return this.agentToken;
  }

  setAgentToken(token: string | undefined): void {
    this.agentToken = token?.trim() || undefined;
  }

  private headers(): Record<string, string> {
    const token = this.agentToken ?? this.auth.bearerToken;
    if (token) {
      return { "Content-Type": "application/json", Authorization: `Bearer ${token}` };
    }
    return { "Content-Type": "application/json", ...resolveAuthHeaders(this.auth) };
  }

  private async request<T>(
    method: string,
    path: string,
    body?: unknown,
    params?: Record<string, string>,
  ): Promise<T> {
    const url = new URL(`${this.baseUrl}${BASE_PATH}${path}`);
    if (params) {
      for (const [key, value] of Object.entries(params)) {
        if (value) url.searchParams.set(key, value);
      }
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeout);
    try {
      const resp = await fetch(url.toString(), {
        method,
        headers: this.headers(),
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: controller.signal,
      });
      const text = await resp.text();
      let data: unknown = {};
      if (text) {
        try {
          data = JSON.parse(text);
        } catch {
          data = { detail: text.slice(0, 240) };
        }
      }
      if (!resp.ok) {
        const { message, missingModule } = formatEntitlementHttpError(
          resp.status,
          `RASP ${method} ${path}`,
          data,
          RASP_STATUS_HINTS,
        );
        if (missingModule) {
          console.warn(`[RaspSensorClient] ${message}`);
        }
        throw new RaspApiError(message, resp.status, missingModule);
      }
      return data as T;
    } finally {
      clearTimeout(timer);
    }
  }

  async register(body: RaspRegisterRequest): Promise<RaspRegisterResponse> {
    const payload: Record<string, unknown> = {
      agent_id: body.agent_id,
      application: body.application,
      language: body.language,
      mode: body.mode || "monitor",
    };
    if (body.environment) payload.environment = body.environment;
    if (body.version) payload.version = body.version;
    if (body.metadata && typeof body.metadata === "object") {
      const meta = { ...body.metadata };
      delete meta.tenant_id;
      delete meta.tenantId;
      payload.metadata = meta;
    }
    const data = await this.request<RaspRegisterResponse>(
      "POST",
      "/agents/register",
      payload,
    );
    const token = typeof data.agent_token === "string" ? data.agent_token.trim() : "";
    if (token) this.agentToken = token;
    return data;
  }

  async ingestTelemetry(body: RaspTelemetryRequest): Promise<Record<string, unknown>> {
    return this.request("POST", "/telemetry", body);
  }

  async listPolicies(): Promise<Record<string, unknown>> {
    return this.request("GET", "/policies", undefined, { enabled: "true" });
  }

  async evaluateToolCall(body: RaspEvaluateToolCallRequest): Promise<RaspEvaluateDecision> {
    return this.request("POST", "/ai/tool-call/evaluate", body);
  }

  async analyzePrompt(text: string, context?: Record<string, unknown>): Promise<RaspEvaluateDecision> {
    return this.request("POST", "/ai/prompt/analyze", {
      text: text.slice(0, 8000),
      ...(context ? { context } : {}),
    });
  }

  async reportDlpVerdict(input: DlpVerdictInput): Promise<Record<string, unknown>> {
    const event = buildDlpRaspEvent(input);
    return this.ingestTelemetry({ agent_id: input.agentId, events: [event] });
  }
}

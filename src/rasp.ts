/**
 * @fileoverview Thin RASP sensor client (`/api/v1/rasp/*`).
 *
 * Remote sensor transport only — register, telemetry ingest, policy fetch,
 * and backend evaluate helpers. Does not install in-process hooks.
 *
 * @packageDocumentation
 * @module RASP
 */

import type { CloyAuthConfig } from "./types";
import { resolveAuthHeaders } from "./auth";

const DEFAULT_BASE_URL = "https://api.clovinsec.com";
const DEFAULT_TIMEOUT = 30_000;
const BASE_PATH = "/api/v1/rasp";

export type RaspMode = "monitor" | "enforce";
export type RaspLanguage = "python" | "nodejs" | "java" | "dotnet" | "go" | "sidecar" | "ebpf";

export interface RaspRegisterRequest {
  agent_id: string;
  application: string;
  language: RaspLanguage;
  environment?: string;
  version?: string;
  mode?: RaspMode;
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
  action: "monitor" | "block";
  timestamp?: string;
  hook_point?: string;
  stack_trace?: string;
  blocked?: boolean;
  metadata?: Record<string, unknown>;
  [key: string]: unknown;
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

export class RaspApiError extends Error {
  statusCode: number;

  constructor(message: string, statusCode = 0) {
    super(message);
    this.name = "RaspApiError";
    this.statusCode = statusCode;
  }
}

/**
 * Thin HTTP client for CLOY RASP backend APIs.
 *
 * Intended for language-specific remote sensors and sidecars that report
 * events to the same register/ingest/evaluate endpoints as the Python CLI
 * agent — without claiming in-process hook parity.
 */
export class RaspSensorClient {
  private readonly auth: CloyAuthConfig;
  private readonly baseUrl: string;
  private readonly timeout: number;
  private agentToken: string | undefined;

  constructor(config: CloyAuthConfig & { agentToken?: string }) {
    if (!config.bearerToken && !config.apiKey) {
      throw new Error("RaspSensorClient requires bearerToken or apiKey");
    }
    this.auth = config;
    this.baseUrl = (config.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.timeout = config.timeout ?? DEFAULT_TIMEOUT;
    this.agentToken = config.agentToken;
  }

  /** Scoped agent token returned by {@link register}. */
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
      const data = text ? JSON.parse(text) : {};
      if (!resp.ok) {
        const message =
          typeof data === "object" && data && "detail" in data
            ? String((data as { detail: unknown }).detail)
            : `RASP API ${method} ${path} failed (${resp.status})`;
        throw new RaspApiError(message, resp.status);
      }
      return data as T;
    } finally {
      clearTimeout(timer);
    }
  }

  /** POST /agents/register */
  async register(body: RaspRegisterRequest): Promise<RaspRegisterResponse> {
    const data = await this.request<RaspRegisterResponse>("POST", "/agents/register", body);
    const token = typeof data.agent_token === "string" ? data.agent_token.trim() : "";
    if (token) this.agentToken = token;
    return data;
  }

  /** POST /telemetry */
  async ingestTelemetry(body: RaspTelemetryRequest): Promise<Record<string, unknown>> {
    return this.request("POST", "/telemetry", body);
  }

  /** GET /policies */
  async listPolicies(tenantId?: string): Promise<Record<string, unknown>> {
    const params = tenantId ? { tenant_id: tenantId } : undefined;
    return this.request("GET", "/policies", undefined, params);
  }

  /** POST /ai/tool-call/evaluate */
  async evaluateToolCall(body: RaspEvaluateToolCallRequest): Promise<RaspEvaluateDecision> {
    return this.request("POST", "/ai/tool-call/evaluate", body);
  }

  /** POST /ai/prompt/analyze */
  async analyzePrompt(text: string, context?: Record<string, unknown>): Promise<RaspEvaluateDecision> {
    return this.request("POST", "/ai/prompt/analyze", {
      text: text.slice(0, 8000),
      ...(context ? { context } : {}),
    });
  }
}

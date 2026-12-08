/**
 * AgentsClient, SkillsClient and PersonasClient: TypeScript parity with
 * `cloy-sdk-python` (`agents.py`, `skills.py`, `personas.py`).
 * All three wrap `/api/v1/agents`.
 */

import { CloyApiError } from "./errors";
import type { CloyAuthConfig } from "./types";
import { resolveAuthHeaders } from "./auth";

const DEFAULT_BASE_URL = "https://api.clovinsec.com";
const DEFAULT_TIMEOUT = 30_000;
const SDK_VERSION = "2.0.1";
const RETRY_STATUSES = new Set([429, 502, 503, 504]);
const MAX_RETRIES = 3;

export class AgentsApiError extends CloyApiError {}

export interface AgentRunHandle {
  runId: string;
  agentId: string;
  agentName: string;
  status: string;
  taskId: string;
}

export interface AgentRunStatus {
  runId: string;
  status: string;
  rawStatus: string;
  agentId: string;
  persona: string;
  taskId: string;
  sessionId: string;
  error?: string | null;
  iterations?: number | null;
  findingsCount?: number | null;
  createdAt: string;
  metadata: Record<string, unknown>;
}

export interface AgentRunInput {
  task?: string;
  objective?: string;
  target?: string;
  parameters?: Record<string, unknown>;
  metadata?: Record<string, unknown>;
}

export interface AgentRunOptions {
  target?: string;
  parameters?: Record<string, unknown>;
  metadata?: Record<string, unknown>;
}

export interface SkillInfo {
  name: string;
  description: string;
  subagent: string;
  allowedTools: string[];
  tags: string[];
  frameworks: string[];
  version: string;
  maturity: string;
  kbNamespace: string;
  kbTopics: string[];
  frontmatter: Record<string, unknown>;
  body: string;
}

export interface PersonaInfo {
  id: string;
  name: string;
  description: string;
  icon: string;
  requiresTarget: boolean;
  capabilities: string[];
  fields: Record<string, unknown>[];
  integrations: string[];
}

type Json = Record<string, unknown>;

const isObj = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown): string => (v === undefined || v === null ? "" : String(v));
const strList = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : []);

function payload(resp: unknown): Json {
  if (!isObj(resp)) return {};
  const data = resp.data ?? resp;
  return isObj(data) ? data : {};
}

export function parseRunHandle(resp: unknown): AgentRunHandle {
  const d = payload(resp);
  const runId = str(d.runId || d.id || d.taskId);
  return {
    runId,
    agentId: str(d.agentId),
    agentName: str(d.agentName),
    status: str(d.status) || "queued",
    taskId: str(d.taskId) || runId,
  };
}

export function parseRunStatus(resp: unknown): AgentRunStatus {
  const d = payload(resp);
  return {
    runId: str(d.runId || d.id),
    status: str(d.status) || "unknown",
    rawStatus: str(d.rawStatus),
    agentId: str(d.agentId),
    persona: str(d.persona),
    taskId: str(d.taskId),
    sessionId: str(d.sessionId),
    error: (d.error as string | null | undefined) ?? null,
    iterations: (d.iterations as number | null | undefined) ?? null,
    findingsCount: (d.findingsCount as number | null | undefined) ?? null,
    createdAt: str(d.createdAt),
    metadata: isObj(d.metadata) ? d.metadata : {},
  };
}

export function parseSkill(d: Json): SkillInfo {
  const fm = isObj(d.frontmatter) ? d.frontmatter : {};
  return {
    name: str(d.name || fm.name),
    description: str(d.description || fm.description),
    subagent: str(d.subagent || fm.subagent),
    allowedTools: strList(d.allowedTools || d.allowed_tools || fm.allowed_tools || fm["allowed-tools"]),
    tags: strList(d.tags || fm.tags),
    frameworks: strList(d.frameworks || fm.frameworks),
    version: str(d.version || fm.version),
    maturity: str(d.maturity || fm.maturity),
    kbNamespace: str(d.kbNamespace || d.kb_namespace || fm.kb_namespace),
    kbTopics: strList(d.kbTopics || d.kb_topics || fm.kb_topics),
    frontmatter: { ...fm },
    body: str(d.body),
  };
}

export function parsePersona(d: Json): PersonaInfo {
  return {
    id: str(d.id),
    name: str(d.name || d.displayName),
    description: str(d.description),
    icon: str(d.icon),
    requiresTarget: Boolean(d.requiresTarget),
    capabilities: strList(d.capabilities),
    fields: Array.isArray(d.fields) ? (d.fields.filter(isObj) as Json[]) : [],
    integrations: strList(d.integrations),
  };
}

/** Normalize the `run` input argument: a task string or an object with a task. */
export function normalizeRunInput(input: string | AgentRunInput): AgentRunInput & { task: string } {
  if (typeof input === "string") return { task: input };
  if (!isObj(input)) throw new Error("run input must be a task string or object");
  const task = str(input.task || input.objective).trim();
  if (!task) throw new Error("run input requires a non-empty task");
  return { ...input, task };
}

export function buildRunBody(input: string | AgentRunInput, options: AgentRunOptions = {}): Json {
  const f = normalizeRunInput(input);
  const body: Json = { task: f.task };
  if (f.objective) body.objective = f.objective;
  const target = options.target || f.target;
  if (target) body.target = target;
  const parameters = options.parameters || f.parameters;
  if (parameters && Object.keys(parameters).length) body.parameters = { ...parameters };
  const metadata = options.metadata || f.metadata;
  if (metadata && Object.keys(metadata).length) body.metadata = { ...metadata };
  return body;
}

/** Shared transport for the three `/api/v1/agents` clients. */
class AgentsBase {
  private auth: CloyAuthConfig;
  private readonly baseUrl: string;
  private readonly timeout: number;
  private _lastRequestId = "";

  constructor(private readonly config: CloyAuthConfig) {
    if (!config.apiKey && !config.bearerToken) {
      throw new Error("apiKey or bearerToken is required");
    }
    this.auth = config;
    this.baseUrl = (config.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.timeout = config.timeout ?? DEFAULT_TIMEOUT;
  }

  setToken(token: string): void {
    this.auth = { ...this.auth, bearerToken: token };
  }

  getLastRequestId(): string {
    return this._lastRequestId;
  }

  protected async request(
    method: string,
    path: string,
    body?: unknown,
    query?: Record<string, string>,
  ): Promise<unknown> {
    let url = `${this.baseUrl}/api/v1/agents${path}`;
    if (query) {
      const qs = new URLSearchParams(query).toString();
      if (qs) url += `?${qs}`;
    }
    const requestId = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 10)}`;
    this._lastRequestId = requestId;
    const headers: Record<string, string> = {
      ...resolveAuthHeaders(this.auth),
      "Content-Type": "application/json",
      "User-Agent": `@cloy/sdk/${SDK_VERSION}`,
      "X-Cloy-Request-Id": requestId,
    };
    if (method === "POST") headers["Idempotency-Key"] = `${requestId}${Math.random().toString(36).slice(2, 10)}`;
    this.config.onRequest?.(method, path, headers);
    const started = Date.now();

    let delayMs = 1_000;
    for (let attempt = 0; ; attempt++) {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), this.timeout);
      try {
        const resp = await fetch(url, {
          method,
          headers,
          body: body === undefined ? undefined : JSON.stringify(body),
          signal: ctrl.signal,
        });
        if (RETRY_STATUSES.has(resp.status) && attempt < MAX_RETRIES) {
          const ra = resp.headers?.get?.("Retry-After");
          delayMs = ra && /^\d+$/.test(ra.trim()) ? parseInt(ra, 10) * 1_000 : Math.min(delayMs * 2, 60_000);
          await new Promise((r) => setTimeout(r, delayMs));
          continue;
        }
        this.config.onResponse?.(method, path, resp.status, Date.now() - started, requestId);
        const raw = await resp.text();
        let json: Json = {};
        if (raw.trim()) {
          try {
            json = JSON.parse(raw) as Json;
          } catch (err: unknown) {
            const reason = err instanceof Error ? err.message : String(err);
            throw new AgentsApiError(
              `Agents response was not valid JSON (${resp.status}): ${reason}`,
              resp.status,
              raw.slice(0, 500),
            );
          }
        }
        if (!resp.ok) {
          const detail =
            (typeof json.detail === "string" && json.detail) ||
            (typeof json.message === "string" && json.message) ||
            resp.statusText ||
            `HTTP ${resp.status}`;
          throw new AgentsApiError(detail, resp.status, json);
        }
        return json;
      } finally {
        clearTimeout(timer);
      }
    }
  }
}

export class AgentsClient extends AgentsBase {
  /** Start a durable agent run and return its runId. */
  async run(agentName: string, input: string | AgentRunInput, options?: AgentRunOptions): Promise<string> {
    return (await this.startRun(agentName, input, options)).runId;
  }

  /** Start a durable agent run and return the full handle. */
  async startRun(
    agentName: string,
    input: string | AgentRunInput,
    options?: AgentRunOptions,
  ): Promise<AgentRunHandle> {
    if (!agentName?.trim()) throw new Error("agentName is required");
    const resp = await this.request(
      "POST",
      `/${encodeURIComponent(agentName)}/runs`,
      buildRunBody(input, options),
    );
    const handle = parseRunHandle(resp);
    if (!handle.runId) throw new AgentsApiError("Failed to get runId from run response", 0, resp);
    return handle;
  }

  async runStatus(runId: string): Promise<AgentRunStatus> {
    return parseRunStatus(await this.request("GET", `/runs/${encodeURIComponent(runId)}`));
  }

  /** Alias for runStatus. */
  async getRun(runId: string): Promise<AgentRunStatus> {
    return this.runStatus(runId);
  }

  async list(): Promise<Record<string, unknown>[]> {
    const resp = await this.request("GET", "");
    const data = isObj(resp) ? (resp.data ?? resp) : resp;
    const rows = isObj(data) ? data.agents : data;
    return Array.isArray(rows) ? (rows.filter(isObj) as Json[]) : [];
  }
}

export class SkillsClient extends AgentsBase {
  async listSkills(persona: string): Promise<SkillInfo[]> {
    const data = payload(await this.request("GET", `/skills/${encodeURIComponent(persona)}`));
    const rows = Array.isArray(data.skills) ? data.skills : [];
    return rows.filter(isObj).map(parseSkill);
  }

  async getSkill(persona: string, skill: string): Promise<SkillInfo> {
    const resp = await this.request(
      "GET",
      `/skills/${encodeURIComponent(persona)}/${encodeURIComponent(skill)}`,
    );
    const row = payload(resp).skill;
    if (!isObj(row)) throw new AgentsApiError("Skill not found", 404, resp);
    return parseSkill(row);
  }
}

export class PersonasClient extends AgentsBase {
  async list(): Promise<PersonaInfo[]> {
    const data = payload(await this.request("GET", "/personas"));
    const rows = Array.isArray(data.personas) ? data.personas : [];
    return rows.filter(isObj).map(parsePersona);
  }

  async get(personaId: string): Promise<PersonaInfo> {
    const resp = await this.request("GET", "/personas", undefined, { personaId });
    const row = payload(resp).persona;
    if (!isObj(row)) throw new AgentsApiError("Persona not found", 404, resp);
    return parsePersona(row);
  }
}

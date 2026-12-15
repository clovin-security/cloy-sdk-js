

export interface CloyAuthConfig {
  apiKey?: string;
  baseUrl?: string;
  timeout?: number;
  bearerToken?: string;
  pollIntervalMs?: number;
  maxWaitMs?: number;
  keepAlive?: boolean;
  /**
   * Pre-request hook. It observes the outgoing headers with credentials redacted;
   * returning a `Record<string, string>` merges those entries into the real request
   * (lets integrations add identification headers without seeing secrets).
   */
  onRequest?: (method: string, path: string, headers: Record<string, string>) => Record<string, string> | void;
  onResponse?: (method: string, path: string, statusCode: number, durationMs: number, requestId: string) => void;
  cacheResults?: boolean;
  cacheTtlMs?: number;
  /**
   * Key rotation: called before every request and used instead of `apiKey` / `bearerToken`.
   * Return a platform API key or a session/OAuth bearer token.
   */
  keyProvider?: () => string | Promise<string>;
  /** Called (never throws into the request) when the server signals a deprecation, sunset or minimum SDK version. */
  onWarning?: (warning: import("./sdkWarnings").SdkWarning) => void;
  /** Maximum retries for idempotent calls on 429/503 (default 3, 0 disables). */
  maxRetries?: number;
  /** First backoff step in ms before jitter (default 500). */
  retryBaseDelayMs?: number;
  /** Upper bound for any single wait, including Retry-After (default 60000). */
  maxRetryDelayMs?: number;
  /** Optional logger for debug lines; credentials are always masked. */
  logger?: import("./logger").Logger;
}


export type PersonaType =
  | "pentester"
  | "socAnalyst"
  | "redTeamer"
  | "securityArchitect"
  | "securityResearcher"
  | "compliance"
  | "malwareAnalyst"
  | "forensics"
  | "threatIntel"
  | "aiSecurity"
  | "cloudSecurity"
  | "threatHunter"
  | "secureCodeReview"
  | "secOpsManager"
  | "riskManager"
  | "incidentResponder"
  | "personalSecurity"
  | "vciso";

export const PERSONA_LABELS: Record<PersonaType, string> = {
  pentester: "Penetration Tester",
  socAnalyst: "SOC Analyst",
  redTeamer: "Red Team Operator",
  securityArchitect: "Security Architect",
  securityResearcher: "Security Researcher",
  compliance: "Compliance Auditor",
  malwareAnalyst: "Malware Analyst",
  forensics: "Digital Forensics",
  threatIntel: "Threat Intelligence",
  aiSecurity: "ML/AI Security",
  cloudSecurity: "Cloud Security",
  threatHunter: "Threat Hunter",
  secureCodeReview: "Secure Code Review",
  secOpsManager: "SecOps Manager",
  riskManager: "Risk Manager",
  incidentResponder: "Incident Responder",
  personalSecurity: "Personal Security",
  vciso: "vCISO",
};


export type RunStatus =
  | "pending"
  | "running"
  | "completed"
  | "failed"
  | "cancelled"
  | "timeout";

export type ScanType =
  | "full_scan"
  | "quick_scan"
  | "targeted"
  | "retest"
  | "recon"
  | "compliance_check";

export type PipelineRunType = "agent_scan" | "tool_ingest" | "webhook_trigger";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface PipelineRunRequest {
  persona: PersonaType;
  target: string;
  scanType?: ScanType;
  pipelineRunType?: PipelineRunType;
  runType?: ScanType | PipelineRunType;
  maxIterations?: number;
  timeout?: number;
  config?: Record<string, unknown>;
  metadata?: Record<string, unknown>;
  callbackUrl?: string;
  vulnerabilityTypes?: string[];
  customInstructions?: string;
}

export interface PipelineRunResponse {
  runId: string;
  status: RunStatus;
  persona: string;
  target: string;
  runType: PipelineRunType | string;
  createdAt: string;
  estimatedDuration: number;
  message: string;
  sessionId?: string;
}

export interface PipelineRunStatus {
  runId: string;
  status: RunStatus;
  progress: number;
  findingsCount: number;
  currentPhase?: string;
  startedAt?: string;
  completedAt?: string;
  error?: string;
  target?: string;
  persona?: PersonaType;
  summary?: {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
}

export interface Finding {
  id: string;
  title: string;
  severity: Severity;
  type: string;
  description: string;
  evidence?: string;
  remediation?: string;
  cweId?: string;
  cvssScore?: number;
  location?: string;
  target?: string;
  metadata?: Record<string, unknown>;
}

export interface PipelineRunResult {
  runId: string;
  status: RunStatus;
  persona: string;
  target: string;
  findings: Finding[];
  summary: {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  duration: number;
  completedAt: string;
}


export interface IngestRequest {
  /** Tool output format (the API field is toolFormat). */
  tool: ToolFormat;
  /** Raw tool output; an object is sent as JSON text (the API field is content). */
  data: string | Record<string, unknown>;
  /** What was scanned; the API refuses an empty target, so a missing one is sent as "unspecified". */
  target?: string;
  metadata?: Record<string, unknown>;
  toolName?: string;
  analysisPersona?: string;
  callbackUrl?: string;
}

export interface IngestResponse {
  ingestId: string;
  runId?: string;
  status: string;
  /** Findings parsed from the upload (the API field is rawFindingsCount). */
  findingsIngested: number;
  truePositives: number;
  falsePositives: number;
  message: string;
}


export type WebhookTriggerType =
  | "on_push"
  | "on_pull_request"
  | "on_release"
  | "on_schedule"
  | "on_tool_complete"
  | "manual";

export interface WebhookRegistration {
  name: string;
  triggerType: WebhookTriggerType;
  persona: PersonaType;
  target: string;
  enabled?: boolean;
}

export interface WebhookResponse {
  webhookId: string;
  name: string;
  triggerType: WebhookTriggerType;
  persona: string;
  target: string;
  enabled: boolean;
  secret: string;
  endpointUrl: string;
  createdAt: string;
}


export type PluginPlatform =
  | "github"
  | "gitlab"
  | "jira"
  | "slack"
  | "teams"
  | "vscode"
  | "splunk"
  | "servicenow"
  | "terraform"
  | "jenkins"
  | "chrome"
  | "custom";

export interface PluginInfo {
  id: string;
  name: string;
  platform: PluginPlatform;
  version: string;
  description: string;
  capabilities: string[];
}


export interface ApiResponse<T> {
  success: boolean;
  data: T;
  message?: string;
  error?: string;
}


export type EventType =
  | "scan.started"
  | "scan.completed"
  | "scan.failed"
  | "finding.new"
  | "finding.resolved"
  | "finding.false_positive"
  | "agent.message"
  | "plugin.connected"
  | "plugin.disconnected";

export interface CloyEvent {
  id: string;
  type: EventType;
  source: string;
  timestamp: string;
  data: Record<string, unknown>;
}

export interface EventHandler {
  (event: CloyEvent): void | Promise<void>;
}


export type ExtensionPlatform =
  | "vscode"
  | "codespaces"
  | "gitpod"
  | "cloud_code"
  | "jetbrains"
  | "cloud9"
  | "cursor"
  | "windsurf"
  | "eclipse_che"
  | "theia"
  | "coder"
  | "claude_code"
  | "other";

export type ExtensionActivityType =
  | "session.start"
  | "session.end"
  | "session.refresh"
  | "scan.triggered"
  | "scan.completed"
  | "scan.failed"
  | "scan.cancelled"
  | "finding.viewed"
  | "finding.dismissed"
  | "file.scanned"
  | "project.scanned"
  | "config.changed"
  | "error.occurred"
  | "heartbeat"
  | "command.executed"
  | "agent.invoked";

export type ExtensionSessionStatus =
  | "active"
  | "idle"
  | "expired"
  | "terminated"
  | "revoked";

export interface CreateSessionRequest {
  platform: ExtensionPlatform;
  platformVersion: string;
  extensionVersion: string;
  machineId: string;
  osInfo?: string;
  environmentType?: string;
  capabilities?: string[];
  metadata?: Record<string, unknown>;
}

export interface ExtensionSession {
  sessionId: string;
  token: string;
  tokenExpiresAt: string;
  refreshBeforeSeconds: number;
  heartbeatIntervalSeconds: number;
  maxIdleMinutes: number;
  capabilities: {
    agentExecution: boolean;
    realTimeFindings: boolean;
    activityLogging: boolean;
    autoTokenRotation: boolean;
  };
  wsEndpoint: string;
}

export interface ActivityEvent {
  type: ExtensionActivityType;
  timestamp: string;
  sessionId: string;
  data?: Record<string, unknown>;
  durationMs?: number;
}

export interface HeartbeatRequest {
  sessionId: string;
  timestamp: string;
  memoryUsageMb?: number;
  activeScans?: number;
  findingsInView?: number;
  idleSeconds?: number;
  networkLatencyMs?: number;
}

export interface ExtensionAgentRunRequest {
  persona: PersonaType;
  target: string;
  scanType?: "quick_scan" | "full_scan" | "targeted";
  maxIterations?: number;
  timeout?: number;
  sessionId: string;
  scope?: Record<string, unknown>;
  metadata?: Record<string, unknown>;
}

export interface ExtensionAgentRunStatus {
  runId: string;
  status: "queued" | "running" | "completed" | "failed" | "cancelled";
  persona: string;
  target: string;
  pollEndpoint: string;
  resultsEndpoint: string;
  estimatedStartSeconds?: number;
}

export interface SecurityIncidentReport {
  sessionId: string;
  incidentType: string;
  severity: "low" | "medium" | "high" | "critical";
  description: string;
  evidence?: Record<string, unknown>;
}


export type VpnProviderCategory = "mesh" | "traditional" | "ztna" | "enterprise";

export type VpnProtocol = "WireGuard" | "OpenVPN" | "SSL VPN" | "ZTNA" | "HTTPS Tunnel" | "SASE" | "OpenVPN/WireGuard";

export interface VpnProviderInfo {
  id: string;
  name: string;
  protocol: VpnProtocol;
  category: VpnProviderCategory;
  description: string;
  requiredFields: string[];
  optionalFields: string[];
}

export interface VpnCredentialsRequest {
  providerId: string;
  credentials: Record<string, string>;
}

export interface VpnConnectRequest {
  providerId: string;
  config?: Record<string, unknown>;
}

export interface VpnRouteRequest {
  providerId: string;
  cidr: string;
}

export interface VpnDnsRequest {
  providerId: string;
  servers: string[];
}

export interface VpnStatus {
  providerId: string;
  connected: boolean;
  status: string;
  ip?: string;
  latencyMs?: number;
  uptime?: string;
  details: Record<string, unknown>;
}

export interface VpnOperationResult {
  success: boolean;
  providerId: string;
  operation: string;
  message?: string;
  data: Record<string, unknown>;
}

export interface TailscaleAuthKeyRequest {
  reusable?: boolean;
  ephemeral?: boolean;
  tags?: string[];
  description?: string;
}


export type ProxyMode =
  | "intercept"    
  /** @deprecated The browser extension rejects this mode (removed 2026-12-02); kept for older callers. */
  | "inspect"
  | "forward"      
  | "block"
  /** @deprecated The browser extension rejects this mode (removed 2026-12-02); kept for older callers. */
  | "replay";

export type ProxyProtocol = "http" | "https" | "websocket" | "grpc";

export interface ProxyConfig {
  mode: ProxyMode;
  wsEndpoint?: string;
  /** HTTP(S) API base used to mint one-time WS tickets; defaults to the wsEndpoint origin. */
  apiBaseUrl?: string;
  sessionToken?: string;
  protocols?: ProxyProtocol[];
  includePatterns?: string[];
  excludePatterns?: string[];
  captureBody?: boolean;
  maxBodyBytes?: number;
  stripAuthHeaders?: boolean;
  batchSize?: number;
  flushIntervalMs?: number;
}

export interface ProxiedRequest {
  id: string;
  method: string;
  url: string;
  protocol: ProxyProtocol;
  requestHeaders: Record<string, string>;
  requestBodySize?: number;
  requestBodyPreview?: string;
  timestamp: string;
  contextId?: string;
}

export interface ProxiedResponse {
  requestId: string;
  statusCode: number;
  responseHeaders: Record<string, string>;
  responseBodySize?: number;
  responseBodyPreview?: string;
  durationMs: number;
  errorMessage?: string;
}

export interface ProxyFinding {
  requestId: string;
  type: string;
  severity: Severity;
  title: string;
  description: string;
  evidence: string;
  url: string;
  timestamp: string;
}

export interface ProxyStats {
  totalRequests: number;
  totalResponses: number;
  errors: number;
  findings: number;
  byProtocol: Record<ProxyProtocol, number>;
  byMethod: Record<string, number>;
  avgDurationMs: number;
  queueDepth: number;
  lastFlushAt?: string;
}


export interface PipelineMetrics {
  totalRuns: number;
  completed: number;
  failed: number;
  running: number;
  totalFindings: number;
  byType: Record<string, number>;
  successRate: number;
}

export interface PipelineTemplate {
  platform: string;
  content: string;
  filename: string;
  description: string;
}


export type ToolFormat =
  | "sarif"
  | "semgrep"
  | "bandit"
  | "trivy"
  | "snyk"
  | "zap"
  | "nuclei"
  | "checkov"
  | "tfsec"
  | "nessus"
  | "burpsuite"
  | "openvas"
  | "qualys"
  | "rapid7"
  | "sonarqube"
  | "veracode"
  | "checkmarx"
  | "grype"
  | "syft"
  | "gitleaks"
  | "trufflehog"
  | "prowler"
  | "scoutsuite"
  | "generic";

/**
 * @fileoverview Shared type definitions for all SDK clients.
 *
 * Responsibilities: auth config, marketplace persona SSOT for the JS SDK,
 * pipeline/webhook/extension/VPN/proxy request and response contracts.
 * Boundaries: no runtime I/O — wire shapes only. Persona slug SSOT must match
 * backend `agents.contracts.personaContract.PRODUCT_PERSONA_TYPES` (18 rows).
 * System interactions: imported by every client module and `index.ts` re-exports.
 *
 * @packageDocumentation
 * @module Types
 */

// =============================================================================
// AUTH
// =============================================================================

/** Authentication and client configuration options. */
export interface CloyAuthConfig {
  /**
   * Pipeline API key (`cloy_live_*` / `cloy_test_*` / legacy `cloy_sk_*`).
   * Optional when `bearerToken` is set.
   */
  apiKey?: string;
  /** Base URL of the Cloy API (default: https://api.clovinsec.com) */
  baseUrl?: string;
  /** Request timeout in milliseconds (default: 30000) */
  timeout?: number;
  /** Bearer token for session-based auth (extensions/agents) */
  bearerToken?: string;
  /** Polling interval in milliseconds (default: 5000) */
  pollIntervalMs?: number;
  /** Maximum wait time for polling in milliseconds (default: 1800000 = 30 min) */
  maxWaitMs?: number;
  /** Enable HTTP keep-alive (Node 18+ native fetch uses undici with keep-alive by default) */
  keepAlive?: boolean;
  /** Callback invoked before each API request */
  onRequest?: (method: string, path: string, headers: Record<string, string>) => void;
  /** Callback invoked after each API response */
  onResponse?: (method: string, path: string, statusCode: number, durationMs: number, requestId: string) => void;
  /** Enable in-memory caching for getRunResults (default: false) */
  cacheResults?: boolean;
  /** Cache TTL in milliseconds (default: 30000) */
  cacheTtlMs?: number;
}

// =============================================================================
// PERSONAS
// =============================================================================

/**
 * Marketplace security agent persona types.
 *
 * Must stay aligned with backend `PRODUCT_PERSONA_TYPES` (18 rows).
 * Utility/executive personas are not product-run targets for plugins.
 */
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

/** Human-readable labels for each marketplace persona type. */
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

// =============================================================================
// PIPELINE RUNS
// =============================================================================

/** Possible states of a pipeline run. */
export type RunStatus =
  | "pending"
  | "running"
  | "completed"
  | "failed"
  | "cancelled"
  | "timeout";

/** Scan depth / agent iteration profile (stored in metadata.scanType). */
export type ScanType =
  | "full_scan"
  | "quick_scan"
  | "targeted"
  | "retest"
  | "recon"
  | "compliance_check";

/** Backend pipeline run kind (POST /pipeline/runs runType field). */
export type PipelineRunType = "agent_scan" | "tool_ingest" | "webhook_trigger";

/** Finding severity level. */
export type Severity = "critical" | "high" | "medium" | "low" | "info";

/** Parameters for starting a new pipeline run. */
export interface PipelineRunRequest {
  /** The security agent persona to use */
  persona: PersonaType;
  /** Target URL or identifier to scan */
  target: string;
  /** Scan depth — sent as metadata.scanType (preferred) */
  scanType?: ScanType;
  /** Backend run kind; defaults to agent_scan server-side */
  pipelineRunType?: PipelineRunType;
  /**
   * Legacy field still accepted by plugins: scan depth (`ScanType`) or
   * pipeline kind (`PipelineRunType`). Prefer `scanType` / `pipelineRunType`.
   * Unknown values fail closed in `normalizePipelineRunRequest`.
   */
  runType?: ScanType | PipelineRunType;
  /** Maximum agent iterations for the scan */
  maxIterations?: number;
  /** Timeout in milliseconds for the run */
  timeout?: number;
  /** Additional configuration overrides */
  config?: Record<string, unknown>;
  /** Arbitrary metadata to attach to the run */
  metadata?: Record<string, unknown>;
  /** URL to receive async callback on completion */
  callbackUrl?: string;
  /** Specific vulnerability types to scan for */
  vulnerabilityTypes?: string[];
  /** Custom instructions for the AI agent */
  customInstructions?: string;
}

/** Response returned when a pipeline run is created. */
export interface PipelineRunResponse {
  /** Unique run identifier */
  runId: string;
  /** Current run status */
  status: RunStatus;
  /** The persona used for the scan */
  persona: string;
  /** The target that was scanned */
  target: string;
  /** The run kind (agent_scan, tool_ingest, webhook_trigger) */
  runType: PipelineRunType | string;
  /** ISO timestamp when the run was created */
  createdAt: string;
  /** Estimated duration in milliseconds */
  estimatedDuration: number;
  /** Human-readable status message */
  message: string;
  /** Cross-surface session ID — same value in CLI, UI, and plugin callbacks */
  sessionId?: string;
}

/** Current status and progress of a pipeline run. */
export interface PipelineRunStatus {
  /** Unique run identifier */
  runId: string;
  /** Current run status */
  status: RunStatus;
  /** Progress percentage (0–100) */
  progress: number;
  /** Number of findings discovered so far */
  findingsCount: number;
  /** Current phase of the scan */
  currentPhase?: string;
  /** ISO timestamp when the run started */
  startedAt?: string;
  /** ISO timestamp when the run completed */
  completedAt?: string;
  /** Error message if the run failed */
  error?: string;
  /** Target URL or identifier (populated in some API versions) */
  target?: string;
  /** Persona used (populated in some API versions) */
  persona?: PersonaType;
  /** Severity summary (populated in some API versions) */
  summary?: {
    /** Total findings count */
    total: number;
    /** Critical severity count */
    critical: number;
    /** High severity count */
    high: number;
    /** Medium severity count */
    medium: number;
    /** Low severity count */
    low: number;
    /** Info severity count */
    info: number;
  };
}

/** A single security finding discovered during a scan. */
export interface Finding {
  /** Unique finding identifier */
  id: string;
  /** Human-readable finding title */
  title: string;
  /** Severity level */
  severity: Severity;
  /** Finding type/classification */
  type: string;
  /** Detailed description of the finding */
  description: string;
  /** Evidence data (code snippet, request/response, etc.) */
  evidence?: string;
  /** Remediation guidance */
  remediation?: string;
  /** CWE identifier (e.g., "CWE-79") */
  cweId?: string;
  /** CVSS score (0–10) */
  cvssScore?: number;
  /** Location of the finding (file path, URL, etc.) */
  location?: string;
  /** Target system or URL this finding applies to */
  target?: string;
  /** Additional metadata about the finding */
  metadata?: Record<string, unknown>;
}

/** Full result of a completed pipeline run. */
export interface PipelineRunResult {
  /** Unique run identifier */
  runId: string;
  /** Final run status */
  status: RunStatus;
  /** The persona used for the scan */
  persona: string;
  /** The target that was scanned */
  target: string;
  /** All findings discovered during the scan */
  findings: Finding[];
  /** Severity summary statistics */
  summary: {
    /** Total findings count */
    total: number;
    /** Critical severity count */
    critical: number;
    /** High severity count */
    high: number;
    /** Medium severity count */
    medium: number;
    /** Low severity count */
    low: number;
    /** Info severity count */
    info: number;
  };
  /** Total scan duration in milliseconds */
  duration: number;
  /** ISO timestamp when the scan completed */
  completedAt: string;
}

// =============================================================================
// INGESTION
// =============================================================================

/** Request to ingest results from a third-party security tool. */
export interface IngestRequest {
  /** The source tool format */
  tool: ToolFormat;
  /** Raw tool output data (string or structured JSON) */
  data: string | Record<string, unknown>;
  /** Optional target identifier */
  target?: string;
  /** Optional metadata about the ingestion */
  metadata?: Record<string, unknown>;
}

/** Response from a tool ingestion request. */
export interface IngestResponse {
  /** Unique ingestion identifier for polling results */
  ingestId: string;
  /** Current ingestion status */
  status: string;
  /** Number of findings ingested */
  findingsIngested: number;
  /** Number of true positives identified */
  truePositives: number;
  /** Number of false positives identified */
  falsePositives: number;
  /** Human-readable status message */
  message: string;
}

// =============================================================================
// WEBHOOKS
// =============================================================================

/** Trigger types for pipeline webhooks. */
export type WebhookTriggerType =
  | "on_push"
  | "on_pr"
  | "on_schedule"
  | "on_deploy"
  | "manual";

/** Parameters for registering a new pipeline webhook. */
export interface WebhookRegistration {
  /** Human-readable webhook name */
  name: string;
  /** Event trigger type */
  triggerType: WebhookTriggerType;
  /** Persona to use for triggered scans */
  persona: PersonaType;
  /** Target URL or identifier to scan */
  target: string;
  /** Whether the webhook is active (default: true) */
  enabled?: boolean;
}

/** Response returned after webhook registration. */
export interface WebhookResponse {
  /** Unique webhook identifier */
  webhookId: string;
  /** Human-readable webhook name */
  name: string;
  /** Event trigger type */
  triggerType: WebhookTriggerType;
  /** The persona configured for triggered scans */
  persona: string;
  /** Target URL configured for the webhook */
  target: string;
  /** Whether the webhook is active */
  enabled: boolean;
  /** HMAC secret for payload verification */
  secret: string;
  /** Webhook endpoint URL for receiving triggers */
  endpointUrl: string;
  /** ISO timestamp when the webhook was created */
  createdAt: string;
}

// =============================================================================
// PLUGIN METADATA
// =============================================================================

/** Supported plugin platform types. */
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

/** Metadata about a registered Cloy plugin. */
export interface PluginInfo {
  /** Unique plugin identifier */
  id: string;
  /** Human-readable plugin name */
  name: string;
  /** Platform this plugin runs on */
  platform: PluginPlatform;
  /** Plugin version string */
  version: string;
  /** Description of plugin functionality */
  description: string;
  /** List of plugin capabilities */
  capabilities: string[];
}

// =============================================================================
// API RESPONSE WRAPPER
// =============================================================================

/** Standard API response wrapper used by all Cloy APIs. */
export interface ApiResponse<T> {
  /** Whether the request was successful */
  success: boolean;
  /** The response payload */
  data: T;
  /** Optional message from the API */
  message?: string;
  /** Error message if the request failed */
  error?: string;
}

// =============================================================================
// EVENTS (for agent-to-agent / plugin-to-plugin communication)
// =============================================================================

/** Event types for agent-to-agent and plugin-to-plugin communication. */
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

/** A Cloy platform event for inter-plugin communication. */
export interface CloyEvent {
  /** Unique event identifier */
  id: string;
  /** Event type */
  type: EventType;
  /** Source plugin or agent that emitted the event */
  source: string;
  /** ISO timestamp when the event occurred */
  timestamp: string;
  /** Event payload data */
  data: Record<string, unknown>;
}

/** Handler function for Cloy platform events. */
export interface EventHandler {
  (event: CloyEvent): void | Promise<void>;
}

// =============================================================================
// EXTENSION PLATFORM
// =============================================================================

/** Supported cloud IDE and extension platforms. */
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

/** Types of activity events that can be logged from an extension. */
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

/** Possible states of an extension session. */
export type ExtensionSessionStatus =
  | "active"
  | "idle"
  | "expired"
  | "terminated"
  | "revoked";

/** Request to create a new extension session. */
export interface CreateSessionRequest {
  /** The IDE platform (vscode, cursor, windsurf, etc.) */
  platform: ExtensionPlatform;
  /** Version of the IDE platform */
  platformVersion: string;
  /** Version of the Cloy extension */
  extensionVersion: string;
  /** Unique machine identifier */
  machineId: string;
  /** Operating system info */
  osInfo?: string;
  /** Type of environment (e.g., "local", "codespace") */
  environmentType?: string;
  /** List of client capabilities */
  capabilities?: string[];
  /** Additional metadata for the session */
  metadata?: Record<string, unknown>;
}

/** Details of an active extension session. */
export interface ExtensionSession {
  /** Unique session identifier */
  sessionId: string;
  /** Session authentication token */
  token: string;
  /** ISO timestamp when the token expires */
  tokenExpiresAt: string;
  /** Seconds before expiry that a refresh should be attempted */
  refreshBeforeSeconds: number;
  /** Expected interval between heartbeats in seconds */
  heartbeatIntervalSeconds: number;
  /** Maximum idle time in minutes before session is marked IDLE */
  maxIdleMinutes: number;
  /** Session capabilities */
  capabilities: {
    /** Whether the session can execute agent runs */
    agentExecution: boolean;
    /** Whether real-time finding streaming is available */
    realTimeFindings: boolean;
    /** Whether activity logging is enabled */
    activityLogging: boolean;
    /** Whether automatic token rotation is supported */
    autoTokenRotation: boolean;
  };
  /** WebSocket endpoint for real-time communication */
  wsEndpoint: string;
}

/** An activity event recorded during an extension session. */
export interface ActivityEvent {
  /** Type of activity event */
  type: ExtensionActivityType;
  /** ISO timestamp when the event occurred */
  timestamp: string;
  /** Session ID this event belongs to */
  sessionId: string;
  /** Event-specific data payload */
  data?: Record<string, unknown>;
  /** Duration of the activity in milliseconds */
  durationMs?: number;
}

/** Request payload for sending a session heartbeat. */
export interface HeartbeatRequest {
  /** The session ID to heartbeat for */
  sessionId: string;
  /** ISO timestamp of the heartbeat */
  timestamp: string;
  /** Current memory usage in MB */
  memoryUsageMb?: number;
  /** Number of currently active scans */
  activeScans?: number;
  /** Number of findings currently in view */
  findingsInView?: number;
  /** Seconds the session has been idle */
  idleSeconds?: number;
  /** Current network latency in milliseconds */
  networkLatencyMs?: number;
}

/** Request to trigger an agent run from an extension. */
export interface ExtensionAgentRunRequest {
  /** The persona to use for the run */
  persona: PersonaType;
  /** The target URL or identifier to scan */
  target: string;
  /** Scan depth profile */
  scanType?: "quick_scan" | "full_scan" | "targeted";
  /** Maximum agent iterations */
  maxIterations?: number;
  /** Timeout in milliseconds */
  timeout?: number;
  /** Session ID this run belongs to */
  sessionId: string;
  /** Scoping constraints for the run */
  scope?: Record<string, unknown>;
  /** Additional metadata for the run */
  metadata?: Record<string, unknown>;
}

/** Status of an extension-triggered agent run. */
export interface ExtensionAgentRunStatus {
  /** Unique run identifier */
  runId: string;
  /** Current run status */
  status: "queued" | "running" | "completed" | "failed" | "cancelled";
  /** Persona used for the run */
  persona: string;
  /** Target of the run */
  target: string;
  /** URL to poll for run status */
  pollEndpoint: string;
  /** URL to retrieve run results */
  resultsEndpoint: string;
  /** Estimated seconds before the run starts */
  estimatedStartSeconds?: number;
}

/** Report of a security incident detected by the extension. */
export interface SecurityIncidentReport {
  /** Session ID where the incident occurred */
  sessionId: string;
  /** Type of security incident */
  incidentType: string;
  /** Severity of the incident */
  severity: "low" | "medium" | "high" | "critical";
  /** Description of the incident */
  description: string;
  /** Supporting evidence data */
  evidence?: Record<string, unknown>;
}

// =============================================================================
// VPN
// =============================================================================

/** Categories of VPN providers. */
export type VpnProviderCategory = "mesh" | "traditional" | "ztna" | "enterprise";

/** VPN tunnel protocol types. */
export type VpnProtocol = "WireGuard" | "OpenVPN" | "SSL VPN" | "ZTNA" | "HTTPS Tunnel" | "SASE" | "OpenVPN/WireGuard";

/** Information about a supported VPN provider. */
export interface VpnProviderInfo {
  /** Unique provider identifier */
  id: string;
  /** Human-readable provider name */
  name: string;
  /** Tunnel protocol used */
  protocol: VpnProtocol;
  /** Provider category */
  category: VpnProviderCategory;
  /** Description of provider capabilities */
  description: string;
  /** Credential fields required for this provider */
  requiredFields: string[];
  /** Optional credential fields for this provider */
  optionalFields: string[];
}

/** Request to save VPN credentials for a provider. */
export interface VpnCredentialsRequest {
  /** Provider ID to save credentials for */
  providerId: string;
  /** Credential key-value pairs */
  credentials: Record<string, string>;
}

/** Request to connect to a VPN provider. */
export interface VpnConnectRequest {
  /** Provider ID to connect to */
  providerId: string;
  /** Optional connection configuration */
  config?: Record<string, unknown>;
}

/** Request to add a CIDR route through a VPN tunnel. */
export interface VpnRouteRequest {
  /** Provider ID for the VPN connection */
  providerId: string;
  /** CIDR notation for the route (e.g., "10.0.0.0/8") */
  cidr: string;
}

/** Request to configure DNS servers for a VPN tunnel. */
export interface VpnDnsRequest {
  /** Provider ID for the VPN connection */
  providerId: string;
  /** DNS server addresses */
  servers: string[];
}

/** Current status of a VPN connection. */
export interface VpnStatus {
  /** Provider ID */
  providerId: string;
  /** Whether the VPN is currently connected */
  connected: boolean;
  /** Detailed status string */
  status: string;
  /** Assigned IP address of the VPN interface */
  ip?: string;
  /** Current latency in milliseconds */
  latencyMs?: number;
  /** Connection uptime string */
  uptime?: string;
  /** Additional connection details */
  details: Record<string, unknown>;
}

/** Result of a VPN operation (connect, disconnect, configure, etc.). */
export interface VpnOperationResult {
  /** Whether the operation succeeded */
  success: boolean;
  /** Provider ID the operation was for */
  providerId: string;
  /** Name of the operation performed */
  operation: string;
  /** Human-readable result message */
  message?: string;
  /** Additional operation-specific data */
  data: Record<string, unknown>;
}

/** Request to create a Tailscale auth key. */
export interface TailscaleAuthKeyRequest {
  /** Whether the key can be used multiple times (default: false) */
  reusable?: boolean;
  /** Whether nodes are ephemeral (default: true) */
  ephemeral?: boolean;
  /** Optional Tailscale ACL tags */
  tags?: string[];
  /** Human-readable description for the key */
  description?: string;
}

// =============================================================================
// PROXY MODULE
// =============================================================================

/** Proxy operating modes. */
export type ProxyMode =
  | "intercept"    // capture + analyze, forward unchanged
  | "inspect"      // deep inspect: headers, body, certs
  | "forward"      // forward all events to Cloy AI for analysis
  | "block"        // block requests matching AI-detected threats
  | "replay";      // replay captured traffic for testing

/** Network protocols that can be intercepted by the proxy. */
export type ProxyProtocol = "http" | "https" | "websocket" | "grpc";

/** Configuration for the proxy client. */
export interface ProxyConfig {
  /** Operating mode */
  mode: ProxyMode;
  /** Upstream Cloy WebSocket endpoint */
  wsEndpoint?: string;
  /** Extension session token for authenticated forwarding */
  sessionToken?: string;
  /** Protocols to intercept (default: all) */
  protocols?: ProxyProtocol[];
  /** URL patterns to include (glob, default: all) */
  includePatterns?: string[];
  /** URL patterns to exclude (default: internal/health endpoints) */
  excludePatterns?: string[];
  /** Whether to capture request bodies (default: false, privacy) */
  captureBody?: boolean;
  /** Max body size to capture in bytes (default: 4096) */
  maxBodyBytes?: number;
  /** Whether to strip auth headers before forwarding (default: true) */
  stripAuthHeaders?: boolean;
  /** Batch size for event forwarding (default: 50) */
  batchSize?: number;
  /** Flush interval in milliseconds (default: 3000) */
  flushIntervalMs?: number;
}

/** A proxied HTTP request. */
export interface ProxiedRequest {
  /** Unique request identifier */
  id: string;
  /** HTTP method */
  method: string;
  /** Request URL */
  url: string;
  /** Network protocol */
  protocol: ProxyProtocol;
  /** Request headers */
  requestHeaders: Record<string, string>;
  /** Size of the request body */
  requestBodySize?: number;
  /** Preview of the request body */
  requestBodyPreview?: string;
  /** ISO timestamp of the request */
  timestamp: string;
  /** Originating tab or context ID */
  contextId?: string;
}

/** A proxied HTTP response. */
export interface ProxiedResponse {
  /** Correlating request ID from interceptRequest */
  requestId: string;
  /** HTTP status code */
  statusCode: number;
  /** Response headers */
  responseHeaders: Record<string, string>;
  /** Size of the response body */
  responseBodySize?: number;
  /** Preview of the response body */
  responseBodyPreview?: string;
  /** Request duration in milliseconds */
  durationMs: number;
  /** Error message if the request failed */
  errorMessage?: string;
}

/** An AI-detected finding from proxy traffic analysis. */
export interface ProxyFinding {
  /** Correlating request ID */
  requestId: string;
  /** Finding type/classification */
  type: string;
  /** Severity level */
  severity: Severity;
  /** Finding title */
  title: string;
  /** Finding description */
  description: string;
  /** Evidence from the intercepted traffic */
  evidence: string;
  /** URL where the finding was detected */
  url: string;
  /** ISO timestamp when the finding was generated */
  timestamp: string;
}

/** Proxy traffic statistics. */
export interface ProxyStats {
  /** Total requests intercepted */
  totalRequests: number;
  /** Total responses intercepted */
  totalResponses: number;
  /** Number of errors encountered */
  errors: number;
  /** Number of AI findings generated */
  findings: number;
  /** Request counts by protocol */
  byProtocol: Record<ProxyProtocol, number>;
  /** Request counts by HTTP method */
  byMethod: Record<string, number>;
  /** Average request duration in milliseconds */
  avgDurationMs: number;
  /** Current event queue depth */
  queueDepth: number;
  /** ISO timestamp of the last successful flush */
  lastFlushAt?: string;
}

// =============================================================================
// PIPELINE METRICS + TEMPLATES
// =============================================================================

/** Pipeline usage metrics for a tenant. */
export interface PipelineMetrics {
  /** Total runs created */
  totalRuns: number;
  /** Completed runs */
  completed: number;
  /** Failed runs */
  failed: number;
  /** Currently running runs */
  running: number;
  /** Total findings across all runs */
  totalFindings: number;
  /** Finding count by type */
  byType: Record<string, number>;
  /** Overall success rate (0–1) */
  successRate: number;
}

/** A CI/CD integration template. */
export interface PipelineTemplate {
  /** CI/CD platform name (e.g., "github", "gitlab") */
  platform: string;
  /** Template file content */
  content: string;
  /** Suggested filename for the template */
  filename: string;
  /** Description of what the template provides */
  description: string;
}

// =============================================================================
// INGEST — extended tool formats (matches backend SUPPORTED_TOOLS)
// =============================================================================

/** Supported third-party security tool formats for ingestion. */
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

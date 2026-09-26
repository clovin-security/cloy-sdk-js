/**
 * @fileoverview Public entry point for the Clovin Security JavaScript SDK.
 *
 * @packageDocumentation
 * @module Index
 */

// Pipeline API
export { CloyClient, SDK_VERSION, SdkEvent, SdkEventHandler } from "./client";
export { CloyApiError } from "./errors";
export {
  resolveAuthHeaders,
  resolveMcpAuthHeaders,
  isPipelineApiKey,
  isMcpToken,
  isExtensionToken,
} from "./auth";
export { normalizePipelineRunRequest } from "./pipeline";

// Typed API errors
export {
  PipelineLimitExceededError,
  SubscriptionRequiredError,
  InsufficientPermissionsError,
  resolveCloyError,
  extractErrorCode,
} from "./errors";
export type { CloyErrorCode } from "./errors";

// Extension Platform (sessions, browser commands, CLI bridge)
export { ExtensionsClient, ExtensionsApiError } from "./extensions";

// VPN & Network Access
export { VpnClient, VpnApiError } from "./vpn";

// Proxy / Traffic Intercept
export { ProxyClient } from "./proxy";

// Finding Routes
export { FindingRoutesClient, FindingRoutesApiError } from "./findingRoutes";
export type { FindingRoute, CreateFindingRouteRequest } from "./findingRoutes";

// Platform Webhooks
export { WebhooksClient, WebhooksApiError } from "./webhooks";
export type { Webhook, WebhookEvent } from "./webhooks";

// MCP Servers
export { McpClient } from "./mcp";
export type {
  McpServerInfo,
  McpConnection,
  McpServerConnectRequest,
} from "./mcp";

// MCP Protocol
export { McpProtocolClient, McpApiError } from "./mcpProtocol";
export type {
  McpToolDefinition,
  McpProtocolInfo,
  McpResourceDefinition,
  McpResourceContents,
  McpSseSubscribeOptions,
} from "./mcpProtocol";

// MCP Tokens
export { McpTokensClient, McpTokensApiError } from "./mcpTokens";
export type {
  McpEnvironment,
  McpTokenStatus,
  McpScope,
  McpToken,
  CreateMcpTokenRequest,
  CreateMcpTokenResponse,
  RotateMcpTokenResponse,
} from "./mcpTokens";

// API Keys
export { ApiKeysClient, ApiKeysApiError } from "./apiKeys";
export type {
  ApiKey,
  CreateApiKeyRequest,
  CreateApiKeyResponse,
  UpdateApiKeyRequest,
} from "./apiKeys";

// Gateway — client gateway for provider proxy mode
export { ClientGateway, GatewayApiError, enrichClientEvent } from "./gateway";
export type {
  PolicyBundle,
  RegisterResponse,
  ClientEvent,
  UploadEventsResponse,
  HeartbeatResponse,
  ClientGatewayOptions,
} from "./gateway";

// Modular entitlements (gateway / genai_session_dlp / rasp)
export {
  ENTITLEMENT_MODULES,
  normalizeEntitlementModule,
  extractMissingModule,
  sanitizeEntitlementDetail,
  formatMissingModuleMessage,
  formatMonitorOnlyMessage,
  formatEntitlementHttpError,
} from "./entitlements";
export type { EntitlementModule } from "./entitlements";

// Gateway/proxy identity headers (RB-9 residual)
export {
  PROXY_IDENTITY_SCOPE,
  PROXY_IDENTITY_REQUEST_SCHEMA,
  buildProxyIdentityHeaders,
  mergeProxyIdentityHeaders,
} from "./proxyIdentity";
export type { ProxyIdentityInput } from "./proxyIdentity";

// MCP Session snapshots
export { McpSessionClient, McpSessionApiError } from "./mcpSession";
export type {
  McpSessionFileChange,
  McpSessionCommand,
  McpSessionError,
  McpSessionSnapshotRequest,
  McpSessionSnapshot,
} from "./mcpSession";

// Enterprise Collaboration
export { CollaborationClient, CollaborationApiError } from "./collaboration";
export type { CollaborationConnector, ConnectorStatus, ScanResult } from "./collaboration";

// SIEM Operations
export { SiemClient, SiemApiError } from "./siem";
export type { SiemStatus, ElasticsearchRule, WazuhAlert } from "./siem";

// BYOK LLM Providers
export { LlmProvidersClient, LlmProvidersApiError } from "./llmProviders";
export type {
  LlmProvider,
  LlmProviderKey,
  LlmUsageStats,
  LlmUsageLog,
} from "./llmProviders";

// Enterprise Infrastructure Connectors
export { EnterpriseInfraClient, EnterpriseInfraApiError } from "./enterpriseInfra";

// RASP — thin remote sensor transport (register / telemetry / evaluate)
export { RaspSensorClient, RaspApiError, buildDlpRaspEvent } from "./rasp";
export type {
  RaspMode,
  RaspLanguage,
  RaspAction,
  RaspRegisterRequest,
  RaspRegisterResponse,
  RaspEvent,
  RaspTelemetryRequest,
  RaspEvaluateToolCallRequest,
  RaspEvaluateDecision,
  DlpVerdictInput,
} from "./rasp";
export type {
  InfraConnector,
  InfraConnectorStatus,
  InfraScanResult,
} from "./enterpriseInfra";

// Output formatters
export { toMarkdown, toSlackBlocks, toJiraDescription, toSarif, toCsv, toHtml, sortBySeverity } from "./formatters";

// Express middleware (Node.js integration plugins)
export {
  POLL_MS,
  MAX_POLLS,
  securityHeaders,
  securityHeadersJira,
  corsHeaders,
  makeRateLimiter,
  validateCloyWebhook,
  validateTarget,
  safeErr,
  retry,
} from "./middleware";

// All types
export type {
  // Auth
  CloyAuthConfig,
  // Personas
  PersonaType,
  // Pipeline
  RunStatus,
  ScanType,
  PipelineRunType,
  Severity,
  PipelineRunRequest,
  PipelineRunResponse,
  PipelineRunStatus,
  PipelineRunResult,
  PipelineMetrics,
  PipelineTemplate,
  Finding,
  // Ingest
  IngestRequest,
  IngestResponse,
  ToolFormat,
  // Webhooks (pipeline-specific)
  WebhookRegistration,
  WebhookResponse,
  WebhookTriggerType,
  // Plugin metadata
  PluginPlatform,
  PluginInfo,
  // API response wrapper
  ApiResponse,
  // Events
  EventType,
  CloyEvent,
  EventHandler,
  // Extension Platform
  ExtensionPlatform,
  ExtensionActivityType,
  ExtensionSessionStatus,
  CreateSessionRequest,
  ExtensionSession,
  ActivityEvent,
  HeartbeatRequest,
  ExtensionAgentRunRequest,
  ExtensionAgentRunStatus,
  SecurityIncidentReport,
  // VPN
  VpnProviderCategory,
  VpnProtocol,
  VpnProviderInfo,
  VpnCredentialsRequest,
  VpnConnectRequest,
  VpnRouteRequest,
  VpnDnsRequest,
  VpnStatus,
  VpnOperationResult,
  TailscaleAuthKeyRequest,
  // Proxy
  ProxyMode,
  ProxyProtocol,
  ProxyConfig,
  ProxiedRequest,
  ProxiedResponse,
  ProxyFinding,
  ProxyStats,
} from "./types";

export { PERSONA_LABELS } from "./types";

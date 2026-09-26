/**
 * Modular entitlement helpers for SDK / sensor clients.
 *
 * Sellable modules surfaced to callers (never invent prices):
 *   - gateway
 *   - genai_session_dlp  (browser/client session DLP enforce)
 *   - rasp               (backend flag may be asvm_rasp)
 *
 * `entitled:false` on gateway client responses means genai_session_dlp is
 * monitor-only — not a hard failure. HTTP 403 with flag_key / "not enabled"
 * messages name the missing module without echoing secrets or tenant_id.
 *
 * @module entitlements
 */

/** User-facing sellable module slugs. */
export type EntitlementModule = "gateway" | "genai_session_dlp" | "rasp";

export const ENTITLEMENT_MODULES: readonly EntitlementModule[] = [
  "gateway",
  "genai_session_dlp",
  "rasp",
] as const;

/** Map backend flag_key / aliases → user-facing module. */
const FLAG_TO_MODULE: Record<string, EntitlementModule> = {
  gateway: "gateway",
  genai_session_dlp: "genai_session_dlp",
  capability_genai_session_dlp: "genai_session_dlp",
  rasp: "rasp",
  asvm_rasp: "rasp",
};

const SECRETISH =
  /(bearer\s+[a-z0-9._\-+=\/]+|api[_-]?key|token|password|secret|authorization)/i;

/**
 * Normalize a backend flag key or free-text error into a sellable module.
 * Returns null when the text does not identify gateway / genai_session_dlp / rasp.
 */
export function normalizeEntitlementModule(
  raw: unknown,
): EntitlementModule | null {
  if (raw == null) return null;
  const text = String(raw).trim().toLowerCase();
  if (!text) return null;
  if (FLAG_TO_MODULE[text]) return FLAG_TO_MODULE[text];
  // Free-text backend messages (gateway register path).
  if (text.includes("genai_session_dlp") || text.includes("session dlp")) {
    return "genai_session_dlp";
  }
  if (/\brasp\b/.test(text) || text.includes("asvm_rasp")) {
    return "rasp";
  }
  if (text.includes("gateway")) {
    return "gateway";
  }
  return null;
}

/**
 * Pull a safe, short detail string from an API body without secrets / tenant ids.
 */
export function sanitizeEntitlementDetail(body: unknown): string {
  if (body == null) return "";
  if (typeof body === "string") {
    return _clipSafe(body);
  }
  if (typeof body !== "object") return "";
  const obj = body as Record<string, unknown>;
  const detail = obj.detail;
  if (typeof detail === "string") return _clipSafe(detail);
  if (detail && typeof detail === "object") {
    const d = detail as Record<string, unknown>;
    const msg =
      d.message || d.error || d.flag_key || d.disabled_flag || "";
    return _clipSafe(String(msg));
  }
  if (obj.error != null) return _clipSafe(String(obj.error));
  if (obj.message != null) return _clipSafe(String(obj.message));
  return "";
}

/**
 * Detect which sellable module a 403 / error body is denying.
 */
export function extractMissingModule(body: unknown): EntitlementModule | null {
  if (body == null) return null;
  if (typeof body === "string") {
    return normalizeEntitlementModule(body);
  }
  if (typeof body !== "object") return null;
  const obj = body as Record<string, unknown>;
  const detail = obj.detail;
  if (detail && typeof detail === "object") {
    const d = detail as Record<string, unknown>;
    const fromFlag =
      normalizeEntitlementModule(d.flag_key) ||
      normalizeEntitlementModule(d.disabled_flag);
    if (fromFlag) return fromFlag;
    const nested =
      normalizeEntitlementModule(d.message) ||
      normalizeEntitlementModule(d.error);
    if (nested) return nested;
  }
  if (typeof detail === "string") {
    const fromDetail = normalizeEntitlementModule(detail);
    if (fromDetail) return fromDetail;
  }
  return (
    normalizeEntitlementModule(obj.flag_key) ||
    normalizeEntitlementModule(obj.disabled_flag) ||
    normalizeEntitlementModule(obj.error) ||
    normalizeEntitlementModule(obj.message)
  );
}

/** Human-readable denial for logs / thrown errors (no secrets). */
export function formatMissingModuleMessage(
  module: EntitlementModule,
  action = "request",
): string {
  return `Missing module: ${module} — ${action} denied (fail-closed)`;
}

/**
 * Monitor-only notice when genai_session_dlp `entitled` is false/absent.
 * Enforce stays off; traffic continues in monitor mode.
 */
export function formatMonitorOnlyMessage(): string {
  return "Missing module: genai_session_dlp — entitled=false, monitor-only";
}

/** Build a user-facing error line that names the module when known. */
export function formatEntitlementHttpError(
  status: number,
  action: string,
  body: unknown,
  statusHints: Record<number, string> = {},
): { message: string; missingModule: EntitlementModule | null } {
  const missingModule = extractMissingModule(body);
  const hint =
    statusHints[status] || `${action} failed (${status})`;
  const detail = sanitizeEntitlementDetail(body);
  if (missingModule) {
    const base = formatMissingModuleMessage(missingModule, action);
    return {
      message: detail ? `${base}: ${detail}` : base,
      missingModule,
    };
  }
  return {
    message: detail ? `${hint}: ${detail}` : hint,
    missingModule: null,
  };
}

function _clipSafe(value: string): string {
  let text = value.replace(/\s+/g, " ").trim();
  if (SECRETISH.test(text)) {
    text = text.replace(SECRETISH, "[redacted]");
  }
  // Never echo tenant identifiers from error payloads.
  text = text.replace(/tenant[_-]?id[=:\s]+[a-z0-9\-]+/gi, "tenant_id=[redacted]");
  return text.slice(0, 240);
}

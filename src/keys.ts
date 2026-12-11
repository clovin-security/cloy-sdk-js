/**
 * Client-side credential validation, redaction and key rotation types.
 *
 * Families the platform issues:
 *  - platform API keys: `cloy_live_*`, `cloy_test_*` (also `cloy_sk_*`, `cloy_pub_*`)
 *  - MCP tokens: `cloy_mcp_*` (McpProtocolClient only)
 *  - extension tokens: `cloy_ext_*` (extension WebSocket only)
 *  - session / OAuth bearer tokens (JWT or opaque, never `cloy_`-prefixed)
 *
 * Nothing in this module logs or echoes a credential: errors name the family, never the value.
 */

export type CredentialKind = "apiKey" | "mcpToken" | "extensionToken" | "bearer";

export type CloyKeyErrorCode =
  | "EMPTY"
  | "MALFORMED"
  | "WRONG_CREDENTIAL_TYPE"
  | "UNRECOGNISED_PREFIX"
  | "PROVIDER_FAILED";

/** A credential was missing, malformed or of the wrong family. The message never contains the credential. */
export class CloyKeyError extends Error {
  public readonly code: CloyKeyErrorCode;
  constructor(code: CloyKeyErrorCode, message: string) {
    super(message);
    this.name = "CloyKeyError";
    this.code = code;
  }
}

/**
 * Returns the current credential (a platform API key or a session/OAuth bearer token).
 * Called before every request, so a long-running app can rotate keys without rebuilding the client.
 * Keep it fast: read from memory or a cached secret store.
 */
export type CredentialProvider = () => string | Promise<string>;

const API_KEY_PREFIXES = ["cloy_live_", "cloy_test_", "cloy_sk_", "cloy_pub_live_", "cloy_pub_test_"];
const MIN_KEY_LENGTH = 12;
const MAX_KEY_LENGTH = 4096;

/** Masks a credential for display: keeps the family prefix only. */
export function redactKey(value: string | undefined | null): string {
  if (!value) return "";
  const v = String(value).trim();
  const bearer = /^Bearer\s+/i.exec(v);
  if (bearer) return "Bearer ***";
  const m = /^(cloy_(?:[a-z]+_){1,2})/.exec(v);
  if (m) return `${m[1]}***`;
  return "***";
}

/** Copy of a header map with credential values masked, safe for hooks and debug logs. */
export function redactHeaders(headers: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    const lower = k.toLowerCase();
    if (lower === "x-cloy-api-key") out[k] = redactKey(v) || "***";
    else if (lower === "authorization" || lower === "cookie" || lower.includes("secret") || lower === "x-cloy-signature") out[k] = redactKey(v) || "***";
    else out[k] = v;
  }
  return out;
}

export function classifyCredential(value: string): CredentialKind {
  const v = value.trim();
  if (v.startsWith("cloy_mcp_")) return "mcpToken";
  if (v.startsWith("cloy_ext_")) return "extensionToken";
  if (API_KEY_PREFIXES.some((p) => v.startsWith(p))) return "apiKey";
  return "bearer";
}

/**
 * Validates a credential for REST use and returns it trimmed.
 * `role` "apiKey" demands a platform key; "any" also accepts a session/OAuth bearer token.
 */
export function validateCredential(value: unknown, role: "apiKey" | "any" = "any"): string {
  if (typeof value !== "string" || !value.trim()) {
    throw new CloyKeyError("EMPTY", role === "apiKey" ? "Cloy API key is empty" : "Cloy credential is empty");
  }
  const v = value.trim();
  if (v.length > MAX_KEY_LENGTH || /[\s\u0000-\u001f\u007f]/.test(v)) {
    throw new CloyKeyError("MALFORMED", "Invalid Cloy credential: contains whitespace or control characters, or is too long");
  }
  const kind = classifyCredential(v);
  if (kind === "mcpToken") {
    throw new CloyKeyError("WRONG_CREDENTIAL_TYPE", "A cloy_mcp_* token works only with McpProtocolClient; use a platform API key (cloy_live_* / cloy_test_*) or a session token");
  }
  if (kind === "extensionToken") {
    throw new CloyKeyError("WRONG_CREDENTIAL_TYPE", "A cloy_ext_* extension token works only on the extension WebSocket; use a platform API key (cloy_live_* / cloy_test_*) or a session token");
  }
  if (kind === "bearer") {
    if (v.startsWith("cloy_")) {
      throw new CloyKeyError("UNRECOGNISED_PREFIX", "Invalid Cloy API key: unrecognised cloy_ key family (expected cloy_live_… or cloy_test_…)");
    }
    if (role === "apiKey") {
      throw new CloyKeyError("MALFORMED", "Invalid Cloy API key: must be a platform key (cloy_live_… / cloy_test_… / cloy_sk_…) and at least 12 characters");
    }
    if (v.length < 8) throw new CloyKeyError("MALFORMED", "Invalid Cloy bearer token: too short");
    return v;
  }
  if (v.length < MIN_KEY_LENGTH) {
    throw new CloyKeyError("MALFORMED", "Invalid Cloy API key: must be a platform key (cloy_live_… / cloy_test_… / cloy_sk_…) and at least 12 characters");
  }
  return v;
}


export class CloyApiError extends Error {
  public readonly statusCode: number;
  public readonly response?: unknown;

  constructor(message: string, statusCode: number, response?: unknown) {
    super(message);
    this.name = "CloyApiError";
    this.statusCode = statusCode;
    this.response = response;
  }
}

export type CloyErrorCode =
  | "PIPELINE_LIMIT_EXCEEDED"
  | "SUBSCRIPTION_REQUIRED"
  | "INSUFFICIENT_PERMISSIONS";

export function extractErrorCode(response: unknown): string | undefined {
  if (!response || typeof response !== "object") return undefined;
  const body = response as Record<string, unknown>;
  const detail = body.detail;
  if (detail && typeof detail === "object") {
    const code = (detail as Record<string, unknown>).code;
    if (typeof code === "string") return code;
  }
  if (typeof body.code === "string") return body.code;
  return undefined;
}

export class PipelineLimitExceededError extends CloyApiError {
  public readonly code = "PIPELINE_LIMIT_EXCEEDED" as const;

  constructor(message: string, statusCode: number, response?: unknown) {
    super(message, statusCode, response);
    this.name = "PipelineLimitExceededError";
  }
}

export class SubscriptionRequiredError extends CloyApiError {
  public readonly code = "SUBSCRIPTION_REQUIRED" as const;

  constructor(message: string, statusCode: number, response?: unknown) {
    super(message, statusCode, response);
    this.name = "SubscriptionRequiredError";
  }
}

export class InsufficientPermissionsError extends CloyApiError {
  public readonly code = "INSUFFICIENT_PERMISSIONS" as const;

  constructor(message: string, statusCode: number, response?: unknown) {
    super(message, statusCode, response);
    this.name = "InsufficientPermissionsError";
  }
}

export function resolveCloyError(
  message: string,
  statusCode: number,
  response?: unknown,
): CloyApiError {
  const code = extractErrorCode(response);
  switch (code) {
    case "PIPELINE_LIMIT_EXCEEDED":
      return new PipelineLimitExceededError(message, statusCode, response);
    case "SUBSCRIPTION_REQUIRED":
      return new SubscriptionRequiredError(message, statusCode, response);
    case "INSUFFICIENT_PERMISSIONS":
      return new InsufficientPermissionsError(message, statusCode, response);
    default:
      return new CloyApiError(message, statusCode, response);
  }
}

function stringifyErrorPart(value: unknown): string | undefined {
  if (typeof value === "string" && value.trim()) return value;
  if (value && typeof value === "object") {
    const part = value as Record<string, unknown>;
    const message = typeof part.message === "string" ? part.message : undefined;
    const code = typeof part.code === "string" ? part.code : undefined;
    if (message) return code ? `${code}: ${message}` : message;
  }
  return undefined;
}

/** Human-readable message for an API error body ({detail}, {message}, {error: string | {code, message}}), never "[object Object]". */
export function describeApiError(body: unknown, fallback: string): string {
  if (!body || typeof body !== "object") return fallback;
  const b = body as Record<string, unknown>;
  return stringifyErrorPart(b.detail) ?? stringifyErrorPart(b.message) ?? stringifyErrorPart(b.error) ?? fallback;
}

/** The SDK method has no API-key route on the platform (dashboard sessions only, or not implemented). */
export class CloyNotSupportedError extends Error {
  constructor(method: string) {
    super(`${method} is not available with an API key: the platform has no API-key route for it (dashboard sessions only, or not implemented)`);
    this.name = "CloyNotSupportedError";
  }
}

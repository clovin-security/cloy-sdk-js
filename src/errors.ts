/**
 * @fileoverview Typed error subclasses for common Cloy API error codes.
 *
 * Responsibilities: `CloyApiError` base type plus typed subclasses for known
 * machine codes (`PIPELINE_LIMIT_EXCEEDED`, `SUBSCRIPTION_REQUIRED`,
 * `INSUFFICIENT_PERMISSIONS`) and {@link resolveCloyError} mapping.
 * Boundaries: does not perform HTTP — clients throw these after parsing
 * responses. No silent success paths; unrecognized codes stay as `CloyApiError`.
 *
 * @packageDocumentation
 * @module Errors
 */

/**
 * Error returned by the Cloy Pipeline API.
 *
 * @example
 * ```typescript
 * try {
 *   await client.startRun({ persona: "pentester", target: "https://example.com" });
 * } catch (err) {
 *   if (err instanceof CloyApiError) {
 *     console.error(err.statusCode, err.message);
 *   }
 * }
 * ```
 */
export class CloyApiError extends Error {
  /** HTTP status code of the API response */
  public readonly statusCode: number;
  /** Full response body returned by the API */
  public readonly response?: unknown;

  /**
   * @param message - Human-readable error description
   * @param statusCode - HTTP status code from the API response
   * @param response - Optional full response body for debugging
   */
  constructor(message: string, statusCode: number, response?: unknown) {
    super(message);
    this.name = "CloyApiError";
    this.statusCode = statusCode;
    this.response = response;
  }
}

/** Known machine-readable error codes returned by the Cloy API. */
export type CloyErrorCode =
  | "PIPELINE_LIMIT_EXCEEDED"
  | "SUBSCRIPTION_REQUIRED"
  | "INSUFFICIENT_PERMISSIONS";

/**
 * Extract an error code from a Cloy API response body.
 *
 * @param response - Parsed API error response
 * @returns The error code string, if present
 */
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

/**
 * Raised when a pipeline usage limit has been exceeded.
 *
 * @example
 * ```typescript
 * try {
 *   await client.startRun({ persona: "pentester", target: "https://example.com" });
 * } catch (err) {
 *   if (err instanceof PipelineLimitExceededError) {
 *     console.error("Limit:", err.message);
 *   }
 * }
 * ```
 */
export class PipelineLimitExceededError extends CloyApiError {
  /** Machine-readable error code */
  public readonly code = "PIPELINE_LIMIT_EXCEEDED" as const;

  /**
   * @param message - Human-readable error description
   * @param statusCode - HTTP status code from the API response
   * @param response - Optional full response body for debugging
   */
  constructor(message: string, statusCode: number, response?: unknown) {
    super(message, statusCode, response);
    this.name = "PipelineLimitExceededError";
  }
}

/**
 * Raised when the current subscription tier does not include the requested feature.
 *
 * @example
 * ```typescript
 * try {
 *   await mcpClient.listCatalog();
 * } catch (err) {
 *   if (err instanceof SubscriptionRequiredError) {
 *     console.error("Upgrade required:", err.message);
 *   }
 * }
 * ```
 */
export class SubscriptionRequiredError extends CloyApiError {
  /** Machine-readable error code */
  public readonly code = "SUBSCRIPTION_REQUIRED" as const;

  /**
   * @param message - Human-readable error description
   * @param statusCode - HTTP status code from the API response
   * @param response - Optional full response body for debugging
   */
  constructor(message: string, statusCode: number, response?: unknown) {
    super(message, statusCode, response);
    this.name = "SubscriptionRequiredError";
  }
}

/**
 * Raised when the authenticated principal lacks permission for the requested action.
 *
 * @example
 * ```typescript
 * try {
 *   await apiKeys.createKey({ name: "ci-key" });
 * } catch (err) {
 *   if (err instanceof InsufficientPermissionsError) {
 *     console.error("Missing permission:", err.message);
 *   }
 * }
 * ```
 */
export class InsufficientPermissionsError extends CloyApiError {
  /** Machine-readable error code */
  public readonly code = "INSUFFICIENT_PERMISSIONS" as const;

  /**
   * @param message - Human-readable error description
   * @param statusCode - HTTP status code from the API response
   * @param response - Optional full response body for debugging
   */
  constructor(message: string, statusCode: number, response?: unknown) {
    super(message, statusCode, response);
    this.name = "InsufficientPermissionsError";
  }
}

/**
 * Map a Cloy API error response to a typed error subclass when possible.
 *
 * @param message - Human-readable error description
 * @param statusCode - HTTP status code from the API response
 * @param response - Optional full response body for debugging
 * @returns A typed {@link CloyApiError} subclass when the code is recognized
 *
 * @example
 * ```typescript
 * throw resolveCloyError("Limit exceeded", 429, { detail: { code: "PIPELINE_LIMIT_EXCEEDED" } });
 * ```
 */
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

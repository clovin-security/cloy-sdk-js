/**
 * @fileoverview Express middleware helpers for integration plugins.
 *
 * @packageDocumentation
 * @module Middleware
 */

import crypto from "crypto";
import type { Request, Response, NextFunction } from "express";

/** Default poll interval in milliseconds for long-running operations. */
export const POLL_MS = 15_000;

/** Maximum number of poll iterations before timing out. */
export const MAX_POLLS = 40;

/**
 * Middleware that sets standard security headers.
 *
 * Sets X-Content-Type-Options, X-Frame-Options, Referrer-Policy, and Cache-Control.
 *
 * @param _req - Express request object (unused)
 * @param res - Express response object
 * @param next - Express next function
 *
 * @example
 * app.use(securityHeaders);
 */
export function securityHeaders(
  _req: Request,
  res: Response,
  next: NextFunction,
): void {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store");
  next();
}

/**
 * Middleware that sets security headers compatible with Jira iframes.
 *
 * Uses SAMEORIGIN instead of DENY for X-Frame-Options to allow
 * Atlassian iframe embedding.
 *
 * @param _req - Express request object (unused)
 * @param res - Express response object
 * @param next - Express next function
 *
 * @example
 * app.use("/jira", securityHeadersJira);
 */
export function securityHeadersJira(
  _req: Request,
  res: Response,
  next: NextFunction,
): void {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "SAMEORIGIN");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store");
  next();
}

/**
 * Middleware that sets CORS headers based on allowed origins.
 *
 * Reads allowed origins from the CORS_ALLOWED_ORIGINS environment variable
 * (comma-separated). Handles OPTIONS preflight requests.
 *
 * @param req - Express request object
 * @param res - Express response object
 * @param next - Express next function
 *
 * @example
 * app.use(corsHeaders);
 */
export function corsHeaders(
  req: Request,
  res: Response,
  next: NextFunction,
): void {
  const allowed = process.env.CORS_ALLOWED_ORIGINS;
  const origin = req.headers.origin as string | undefined;
  if (allowed && origin && allowed.split(",").map((s) => s.trim()).includes(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
  }
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  if (req.method === "OPTIONS") { res.status(204).end(); return; }
  next();
}

/**
 * Create a rate limiting middleware function.
 *
 * Uses an in-memory map keyed by IP address (respects X-Forwarded-For).
 * Automatically cleans up stale entries when the map exceeds maxMapSize.
 *
 * @param limit - Maximum requests within the window (default: 60)
 * @param windowMs - Time window in milliseconds (default: 60000)
 * @param maxMapSize - Maximum entries in the rate limit map (default: 5000)
 * @returns An Express middleware function
 *
 * @example
 * const rateLimit = makeRateLimiter(100, 60_000);
 * app.use("/api", rateLimit);
 */
export function makeRateLimiter(
  limit = 60,
  windowMs = 60_000,
  maxMapSize = 5_000,
): (req: Request, res: Response, next: NextFunction) => void {
  const rlMap = new Map<string, { count: number; ts: number }>();

  return function rateLimit(req: Request, res: Response, next: NextFunction): void {
    const ip = ((req.headers["x-forwarded-for"] as string) || req.socket.remoteAddress || "?")
                  .split(",")[0].trim();
    const now = Date.now();
    const e = rlMap.get(ip) ?? { count: 0, ts: now };
    if (now - e.ts > windowMs) { e.count = 0; e.ts = now; }
    e.count++;
    rlMap.set(ip, e);
    if (rlMap.size > maxMapSize) {
      for (const [k, v] of rlMap) if (now - v.ts > windowMs) rlMap.delete(k);
    }
    if (e.count > limit) { res.status(429).json({ error: "Too many requests" }); return; }
    next();
  };
}

/**
 * Middleware that validates Cloy webhook HMAC-SHA256 signatures.
 *
 * Reads the webhook secret from the CLOY_WEBHOOK_SECRET environment variable.
 * Missing secret always fails closed (503) — never skip verification.
 *
 * @param req - Express request object
 * @param res - Express response object
 * @param next - Express next function
 *
 * @example
 * app.post("/webhook", validateCloyWebhook, handler);
 */
export function validateCloyWebhook(
  req: Request,
  res: Response,
  next: NextFunction,
): void {
  const secret = process.env.CLOY_WEBHOOK_SECRET;
  if (!secret) {
    res.status(503).json({ error: "Webhook endpoint unavailable — CLOY_WEBHOOK_SECRET not configured" });
    return;
  }
  const sig = (req.headers["x-cloy-signature"] as string) ?? "";
  const rawBody = (req as Request & { rawBody?: Buffer }).rawBody;
  const raw: Buffer = rawBody ?? Buffer.from(JSON.stringify(req.body ?? {}));
  const expected = crypto.createHmac("sha256", secret).update(raw).digest("hex");
  try {
    const sigBuf = Buffer.from(sig, "hex");
    const expectedBuf = Buffer.from(expected, "hex");
    if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
      res.status(401).json({ error: "Invalid webhook signature" });
      return;
    }
  } catch (err: unknown) {
    if (!(err instanceof TypeError) && !(err instanceof RangeError)) {
      throw err;
    }
    res.status(401).json({ error: "Invalid webhook signature" });
    return;
  }
  next();
}

/**
 * Validate a scan target string.
 *
 * Rejects empty strings, strings over 2048 characters, and strings
 * containing control characters. For URLs, additionally rejects
 * private IP ranges and cloud metadata endpoints.
 *
 * @param t - The value to validate
 * @returns `true` if the target is valid, `false` otherwise
 *
 * @example
 * if (validateTarget(input)) {
 *   await client.startRun({ persona: "pentester", target: input });
 * }
 */
export function validateTarget(t: unknown): t is string {
  if (typeof t !== "string" || t.length === 0 || t.length > 2048) return false;
  if (/[\x00-\x1f\x7f]/.test(t)) return false;
  if (/^https?:\/\//i.test(t)) {
    try {
      const h = new URL(t).hostname.toLowerCase();
      if (/^(localhost|127\.|0\.0\.0\.0|::1$)/.test(h)) return false;
      if (/^10\./.test(h)) return false;
      if (/^172\.(1[6-9]|2\d|3[01])\./.test(h)) return false;
      if (/^192\.168\./.test(h)) return false;
      if (/^169\.254\./.test(h)) return false;
      if (/^(metadata\.google\.internal|metadata\.internal|100\.100\.100\.200)$/.test(h)) return false;
    } catch (urlErr: unknown) {
      if (!(urlErr instanceof TypeError)) throw urlErr;
      return false;
    }
  }
  return true;
}

/**
 * Safely convert an error to a string, sanitizing sensitive information.
 *
 * Strips URLs and long base64-like tokens from error messages and
 * truncates to 200 characters.
 *
 * @param err - The error to convert
 * @returns A sanitized error message string
 *
 * @example
 * try { ... } catch (err) {
 *   console.error(safeErr(err));
 * }
 */
export function safeErr(err: unknown): string {
  const m = err instanceof Error ? err.message : String(err);
  return m.replace(/https?:\/\/\S+/g, "[url]").replace(/[A-Za-z0-9+/]{40,}/g, "[token]").slice(0, 200);
}

/**
 * Retry an async function with exponential backoff.
 *
 * @param fn - The async function to retry
 * @param attempts - Maximum number of attempts (default: 3)
 * @param delayMs - Base delay in milliseconds (default: 1000, doubles each retry)
 * @returns The result of the function on success
 * @throws The last error if all attempts fail
 *
 * @example
 * const data = await retry(() => fetchData(), 3, 1000);
 */
export async function retry<T>(
  fn: () => Promise<T>,
  attempts = 3,
  delayMs = 1_000,
): Promise<T> {
  let lastErr: unknown;
  for (let i = 1; i <= attempts; i++) {
    try {
      return await fn();
    } catch (err: unknown) {
      lastErr = err;
      if (i === attempts) break;
      await new Promise((r) => setTimeout(r, delayMs * 2 ** (i - 1)));
    }
  }
  throw lastErr instanceof Error ? lastErr : new Error(String(lastErr ?? "retry exhausted"));
}

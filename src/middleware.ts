
import crypto from "crypto";
import type { Request, Response, NextFunction } from "express";

export const POLL_MS = 15_000;

export const MAX_POLLS = 40;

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

const WEBHOOK_MAX_AGE_SECONDS = 900;

/**
 * What Cloy signed. A run callback sends `X-Cloy-Signature` over the body; a registered webhook sends
 * `X-Webhook-Signature` over `<X-Webhook-Timestamp>.<body>`. Both are `sha256=<hex>`. Null when neither is usable.
 */
function signedContent(headers: Request["headers"], raw: Buffer): { signature: string; content: Buffer } | null {
  const callback = headers["x-cloy-signature"] as string | undefined;
  if (callback) return { signature: callback.replace(/^sha256=/, ""), content: raw };
  const registered = headers["x-webhook-signature"] as string | undefined;
  const timestamp = headers["x-webhook-timestamp"] as string | undefined;
  if (!registered || !timestamp || !/^\d+$/.test(timestamp)) return null;
  if (Math.abs(Date.now() / 1000 - Number(timestamp)) > WEBHOOK_MAX_AGE_SECONDS) return null;
  return { signature: registered.replace(/^sha256=/, ""), content: Buffer.concat([Buffer.from(`${timestamp}.`), raw]) };
}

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
  const rawBody = (req as Request & { rawBody?: Buffer }).rawBody;
  const raw: Buffer = rawBody ?? Buffer.from(JSON.stringify(req.body ?? {}));
  const signed = signedContent(req.headers, raw);
  if (!signed) {
    res.status(401).json({ error: "Invalid webhook signature" });
    return;
  }
  const sig = signed.signature;
  const expected = crypto.createHmac("sha256", secret).update(signed.content).digest("hex");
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

export { validateTarget } from "./targetValidation";

export function safeErr(err: unknown): string {
  const m = err instanceof Error ? err.message : String(err);
  return m.replace(/https?:\/\/\S+/g, "[url]").replace(/[A-Za-z0-9+/]{40,}/g, "[token]").slice(0, 200);
}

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

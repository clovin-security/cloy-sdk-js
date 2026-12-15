import { describe, it, expect, beforeAll, afterAll } from "vitest";
import crypto from "crypto";
import type { Request } from "express";
import { validateCloyWebhook } from "@cloy-sdk-src/middleware";

// The backend signs registered-webhook deliveries as sha256=HMAC(secret, "<unix-ts>.<body>")
// and sends X-Webhook-Signature + X-Webhook-Timestamp; run callbacks sign the raw body with
// X-Cloy-Signature. These tests produce headers exactly the way the backend does and drive
// them through the express middleware verifier.

const SECRET = "whsec_backend_produced";
let prevSecret: string | undefined;

beforeAll(() => {
  prevSecret = process.env.CLOY_WEBHOOK_SECRET;
  process.env.CLOY_WEBHOOK_SECRET = SECRET;
});

afterAll(() => {
  if (prevSecret === undefined) delete process.env.CLOY_WEBHOOK_SECRET;
  else process.env.CLOY_WEBHOOK_SECRET = prevSecret;
});

function backendRegisteredHeaders(body: Buffer, timestamp?: number): Record<string, string> {
  const ts = timestamp ?? Math.floor(Date.now() / 1000);
  const signature = crypto
    .createHmac("sha256", SECRET)
    .update(Buffer.concat([Buffer.from(`${ts}.`), body]))
    .digest("hex");
  return { "x-webhook-signature": `sha256=${signature}`, "x-webhook-timestamp": String(ts) };
}

function backendCallbackHeaders(body: Buffer): Record<string, string> {
  const signature = crypto.createHmac("sha256", SECRET).update(body).digest("hex");
  return { "x-cloy-signature": `sha256=${signature}` };
}

// The notification webhook delivery serializes once and signs "<ts>.<body>" with both
// headers — the same registered-webhook contract as webhookService.
function notificationDeliveryHeaders(
  payload: Record<string, unknown>,
  timestamp?: number,
): Record<string, string> {
  const ts = timestamp ?? Math.floor(Date.now() / 1000);
  const body = Buffer.from(JSON.stringify(payload));
  const signature = crypto
    .createHmac("sha256", SECRET)
    .update(Buffer.concat([Buffer.from(`${ts}.`), body]))
    .digest("hex");
  return { "x-webhook-signature": `sha256=${signature}`, "x-webhook-timestamp": String(ts) };
}

type Res = {
  statusCode?: number;
  body?: unknown;
  status: (code: number) => { json: (b: unknown) => void };
  setHeader: (k: string, v: string) => void;
  json: (b: unknown) => void;
};

function makeReq(headers: Record<string, string>, rawBody: Buffer): Request {
  const req = { headers } as unknown as Request & { rawBody?: Buffer };
  req.rawBody = rawBody;
  return req as Request;
}

function run(req: Request): { statusCode?: number } {
  const res: Partial<Res> = {};
  res.status = (code: number) => {
    res.statusCode = code;
    return { json: (b: unknown) => { res.body = b; } };
  };
  res.setHeader = () => undefined;
  res.json = () => undefined;
  let nextCalled = false;
  validateCloyWebhook(req, res as Res, () => { nextCalled = true; });
  return nextCalled ? { statusCode: 200 } : { statusCode: res.statusCode };
}

describe("webhook verifier against backend-produced headers", () => {
  it("accepts a registered-webhook delivery signed the way the backend signs it", () => {
    const body = Buffer.from(JSON.stringify({ event: "finding.created", id: "f-1" }));
    expect(run(makeReq(backendRegisteredHeaders(body), body)).statusCode).toBe(200);
  });

  it("accepts a run callback signed over the raw body", () => {
    const body = Buffer.from(JSON.stringify({ runId: "r-1", status: "completed" }));
    expect(run(makeReq(backendCallbackHeaders(body), body)).statusCode).toBe(200);
  });

  it("accepts a notification webhook delivery signed the way the notification service signs it", () => {
    const payload = {
      event: "notification",
      notificationId: "n-1",
      type: "system",
      priority: "medium",
      title: "t",
      message: "m",
      details: "",
      tenant_id: "t-1",
      user_id: "u-1",
    };
    const body = Buffer.from(JSON.stringify(payload));
    expect(run(makeReq(notificationDeliveryHeaders(payload), body)).statusCode).toBe(200);
  });

  it("refuses the legacy notification signing form (body-only signature under a timestamp header)", () => {
    const payload = { event: "notification", notificationId: "n-1", title: "t" };
    const body = Buffer.from(JSON.stringify(payload));
    const legacy = crypto.createHmac("sha256", SECRET).update(body).digest("hex");
    const headers = {
      "x-webhook-signature": `sha256=${legacy}`,
      "x-webhook-timestamp": String(Math.floor(Date.now() / 1000)),
    };
    expect(run(makeReq(headers, body)).statusCode).toBe(401);
  });

  it("refuses a tampered body", () => {
    const body = Buffer.from(JSON.stringify({ event: "finding.created" }));
    const tampered = Buffer.concat([body, Buffer.from(" ")]);
    expect(run(makeReq(backendRegisteredHeaders(body), tampered)).statusCode).toBe(401);
  });

  it("refuses a stale timestamp", () => {
    const body = Buffer.from(JSON.stringify({ event: "finding.created" }));
    const headers = backendRegisteredHeaders(body, Math.floor(Date.now() / 1000) - 3600);
    expect(run(makeReq(headers, body)).statusCode).toBe(401);
  });

  it("fails closed with 503 when no secret is configured", () => {
    delete process.env.CLOY_WEBHOOK_SECRET;
    try {
      const body = Buffer.from("{}");
      expect(run(makeReq(backendCallbackHeaders(body), body)).statusCode).toBe(503);
    } finally {
      process.env.CLOY_WEBHOOK_SECRET = SECRET;
    }
  });
});

/**
 * @fileoverview Shared structured logger for plugin servers (one JSON object per line on stdout/stderr).
 *
 * Replaces ad-hoc `console.*` in the Express plugin servers so every server logs the same fields (`ts`, `level`, `service`, `msg`),
 * honours one level switch (`CLOY_LOG_LEVEL` = debug | info | warn | error | silent, default info) and never writes a secret: values of
 * keys that look like credentials are replaced, and Cloy / bearer / basic tokens inside messages are masked. Errors passed as extra
 * arguments are reduced to their message (no stack, no response bodies). Zero dependencies.
 */

export type LogLevel = "debug" | "info" | "warn" | "error";
export interface Logger {
  debug(msg: string, ...rest: unknown[]): void;
  info(msg: string, ...rest: unknown[]): void;
  warn(msg: string, ...rest: unknown[]): void;
  error(msg: string, ...rest: unknown[]): void;
  child(suffix: string): Logger;
}
export type LogSink = (line: string, level: LogLevel) => void;

const ORDER: Record<LogLevel | "silent", number> = { debug: 10, info: 20, warn: 30, error: 40, silent: 99 };
const SECRET_KEY = /(token|secret|password|passwd|authorization|api[-_]?key|apikey|cookie|signature|credential)/i;
const SECRET_TEXT: Array<[RegExp, string]> = [
  [/\b(cloy_(?:live|test|ext|wst|mcp)_[A-Za-z0-9_-]{6,})/g, "cloy_***"],
  [/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi, "$1 ***"],
  [/\b(xox[abp]-[A-Za-z0-9-]{8,})/g, "xox***"],
  [/\b(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})/g, "jwt***"],
];
const MAX_MSG = 2000;
const MAX_DEPTH = 4;

export function maskSecretText(text: string): string {
  let out = String(text);
  for (const [pattern, replacement] of SECRET_TEXT) out = out.replace(pattern, replacement);
  return out.length > MAX_MSG ? out.slice(0, MAX_MSG) + "..." : out;
}

function scrub(value: unknown, depth = 0): unknown {
  if (value instanceof Error) return maskSecretText(value.message);
  if (typeof value === "string") return maskSecretText(value);
  if (value === null || typeof value !== "object") return value;
  if (depth >= MAX_DEPTH) return "[truncated]";
  if (Array.isArray(value)) return value.slice(0, 20).map((v) => scrub(v, depth + 1));
  const out: Record<string, unknown> = {};
  for (const [key, v] of Object.entries(value as Record<string, unknown>).slice(0, 40)) {
    out[key] = SECRET_KEY.test(key) ? "[redacted]" : scrub(v, depth + 1);
  }
  return out;
}

function defaultSink(line: string, level: LogLevel): void {
  (level === "error" || level === "warn" ? process.stderr : process.stdout).write(line + "\n");
}

export function createLogger(service: string, options: { level?: LogLevel | "silent"; sink?: LogSink; now?: () => Date } = {}): Logger {
  const envLevel = String(process.env.CLOY_LOG_LEVEL || "info").toLowerCase();
  const threshold = ORDER[(options.level ?? (envLevel in ORDER ? envLevel : "info")) as keyof typeof ORDER];
  const sink = options.sink ?? defaultSink;
  const now = options.now ?? (() => new Date());

  const emit = (level: LogLevel, msg: string, rest: unknown[]): void => {
    if (ORDER[level] < threshold) return;
    const record: Record<string, unknown> = { ts: now().toISOString(), level, service, msg: maskSecretText(String(msg)) };
    const details: unknown[] = [];
    for (const item of rest) {
      if (item instanceof Error) record.error = maskSecretText(item.message);
      else if (item && typeof item === "object" && !Array.isArray(item)) Object.assign(record, scrub(item) as Record<string, unknown>, { ts: record.ts, level, service, msg: record.msg });
      else if (item !== undefined) details.push(scrub(item));
    }
    if (details.length) record.detail = details.length === 1 ? details[0] : details;
    try {
      sink(JSON.stringify(record), level);
    } catch {
      /* logging must never throw into a request path */
    }
  };

  return {
    debug: (msg, ...rest) => emit("debug", msg, rest),
    info: (msg, ...rest) => emit("info", msg, rest),
    warn: (msg, ...rest) => emit("warn", msg, rest),
    error: (msg, ...rest) => emit("error", msg, rest),
    child: (suffix) => createLogger(`${service}.${suffix}`, options),
  };
}

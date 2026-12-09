import { describe, it, expect } from "vitest";
import { createLogger, maskSecretText } from "@cloy-sdk-src/logger";

function capture(level?: "debug" | "info" | "warn" | "error" | "silent") {
  const lines: Array<{ line: string; level: string }> = [];
  const log = createLogger("pagerduty", { level, sink: (line, lvl) => lines.push({ line, level: lvl }), now: () => new Date("2027-01-04T00:00:00Z") });
  return { log, lines, last: () => JSON.parse(lines[lines.length - 1].line) };
}

describe("shared plugin logger", () => {
  it("writes one JSON line with ts, level, service and msg", () => {
    const { log, last } = capture();
    log.info("[pagerduty] scan done", { runId: "r1" });
    expect(last()).toEqual({ ts: "2027-01-04T00:00:00.000Z", level: "info", service: "pagerduty", msg: "[pagerduty] scan done", runId: "r1" });
  });

  it("reduces errors to their message and masks tokens in messages and details", () => {
    const { log, last } = capture();
    log.error("call failed Bearer abcdefghijklmnop", new Error("boom cloy_live_abcdef123456"));
    const rec = last();
    expect(rec.msg).toBe("call failed Bearer ***");
    expect(rec.error).toBe("boom cloy_***");
    expect(JSON.stringify(rec)).not.toContain("stack");
  });

  it("redacts credential-looking keys at any depth and cannot override core fields", () => {
    const { log, last } = capture();
    log.warn("x", { apiKey: "k", nested: { Authorization: "a", ok: 1 }, level: "debug", service: "evil" });
    const rec = last();
    expect(rec.apiKey).toBe("[redacted]");
    expect(rec.nested).toEqual({ Authorization: "[redacted]", ok: 1 });
    expect(rec.level).toBe("warn");
    expect(rec.service).toBe("pagerduty");
  });

  it("honours the level threshold and silent, and child() extends the service name", () => {
    const warnOnly = capture("warn");
    warnOnly.log.info("quiet");
    warnOnly.log.warn("loud");
    expect(warnOnly.lines.map((l) => l.level)).toEqual(["warn"]);
    const silent = capture("silent");
    silent.log.error("nothing");
    expect(silent.lines).toHaveLength(0);
    const c = capture();
    c.log.child("poller").info("hi");
    expect(c.last().service).toBe("pagerduty.poller");
  });

  it("never throws when the sink fails and masks free text", () => {
    const log = createLogger("x", { sink: () => { throw new Error("disk full"); } });
    expect(() => log.info("ok")).not.toThrow();
    expect(maskSecretText("token xox" + "b-1234567890abcd")).toContain("xox***");
  });
});

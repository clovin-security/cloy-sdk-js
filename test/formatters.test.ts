import { describe, it, expect } from "vitest";
import {
  toMarkdown, toSlackBlocks, toSarif, sortBySeverity, toJiraDescription, toCsv, toHtml,
} from "@cloy-sdk-src/formatters";
import type { Finding, PipelineRunResult } from "@cloy-sdk-src/types";

const mockFindings: Finding[] = [
  {
    id: "f1", title: "SQL Injection", severity: "critical", type: "injection",
    description: "SQL injection in login form", location: "src/auth.ts:42",
    cweId: "CWE-89", cvssScore: 9.8, remediation: "Use parameterized queries",
  },
  {
    id: "f2", title: "Weak Password Policy", severity: "high", type: "auth",
    description: "Password policy allows weak passwords", location: "src/config.ts:10",
    cweId: "CWE-521", cvssScore: 7.5,
  },
  {
    id: "f3", title: "Debug Mode Enabled", severity: "medium", type: "config",
    description: "Debug mode exposes stack traces", evidence: "Error page with trace",
    remediation: "Set NODE_ENV=production",
  },
  {
    id: "f4", title: "Deprecated TLS Version", severity: "low", type: "crypto",
    description: "TLS 1.0 is enabled",
  },
  {
    id: "f5", title: "Access Log Entry", severity: "info", type: "logging",
    description: "Standard access log entry",
  },
];

const mockResult: PipelineRunResult = {
  runId: "run_123",
  status: "completed",
  persona: "pentester",
  target: "https://example.com",
  findings: mockFindings,
  summary: { total: 5, critical: 1, high: 1, medium: 1, low: 1, info: 1 },
  duration: 45_000,
  completedAt: "2024-01-01T00:00:00Z",
};

describe("toMarkdown", () => {
  it("produces valid markdown", () => {
    const md = toMarkdown(mockResult);
    expect(md).toContain("## ");
    expect(md).toContain("Clovin Security Scan Results");
    expect(md).toContain("| Severity | Title | Type | Location |");
    expect(md).toContain("SQL Injection");
    expect(md).toContain("CRITICAL");
    expect(md).toContain("Powered by");
  });

  it("shows empty state when no findings", () => {
    const empty = { ...mockResult, findings: [], summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 } };
    expect(toMarkdown(empty)).toContain("No security findings detected");
  });

  it("formats duration in seconds", () => {
    const md = toMarkdown(mockResult);
    expect(md).toContain("| **Duration** | 45s |");
  });
});

describe("toSlackBlocks", () => {
  it("produces valid Slack Block Kit", () => {
    const blocks = toSlackBlocks(mockResult);
    expect(blocks).toBeInstanceOf(Array);
    expect(blocks[0]).toHaveProperty("type", "header");
    expect(blocks[0].text).toHaveProperty("text");
    expect(blocks.some(b => b.type === "section")).toBe(true);
    expect(blocks.some(b => b.type === "context")).toBe(true);
  });
});

describe("toSarif", () => {
  it("produces valid SARIF output", () => {
    const sarif = toSarif(mockResult) as Record<string, unknown>;
    expect(sarif).toHaveProperty("$schema");
    expect(sarif).toHaveProperty("version", "2.1.0");
    expect(sarif).toHaveProperty("runs");
    const runs = sarif.runs as Record<string, unknown>[];
    expect(runs).toBeInstanceOf(Array);
    expect(runs[0]).toHaveProperty("tool");
    expect(runs[0]).toHaveProperty("results");
    const results = runs[0].results as Record<string, unknown>[];
    expect(results).toHaveLength(5);
    expect(results[0]).toHaveProperty("ruleId");
    expect(results[0]).toHaveProperty("level");
  });
});

describe("sortBySeverity", () => {
  it("orders findings correctly (critical first)", () => {
    const sorted = sortBySeverity(mockFindings);
    expect(sorted[0].severity).toBe("critical");
    expect(sorted[1].severity).toBe("high");
    expect(sorted[2].severity).toBe("medium");
    expect(sorted[3].severity).toBe("low");
    expect(sorted[4].severity).toBe("info");
  });
});

describe("toJiraDescription", () => {
  it("produces valid Jira wiki markup", () => {
    const finding = mockFindings[0];
    const jira = toJiraDescription(finding);
    expect(jira).toContain("h3.");
    expect(jira).toContain(finding.title);
    expect(jira).toContain("*Severity:*");
    expect(jira).toContain(finding.severity.toUpperCase());
    expect(jira).toContain("*CWE:*");
    expect(jira).toContain(finding.cweId);
    expect(jira).toContain("h4. Remediation");
    expect(jira).toContain("Created by Clovin Security");
  });
});

describe("toCsv", () => {
  it("produces valid CSV", () => {
    const csv = toCsv(mockResult);
    expect(csv).toContain("id,severity,type,title,description,location,cweId,cvssScore,remediation");
    expect(csv).toContain("SQL Injection");
    expect(csv).toContain("CWE-89");
    expect(csv).toContain("9.8");
    const lines = csv.split("\n");
    expect(lines.length).toBe(6); // header + 5 findings
  });
});

describe("toHtml", () => {
  it("produces valid HTML report", () => {
    const html = toHtml(mockResult);
    expect(html).toContain("<!DOCTYPE html>");
    expect(html).toContain("<html");
    expect(html).toContain("Clovin Security Scan Results");
    expect(html).toContain("<table>");
    expect(html).toContain("SQL Injection");
    expect(html).toContain("CRITICAL");
    expect(html).toContain("CWE-89");
    expect(html).toContain("9.8");
  });

  it("shows empty state when no findings", () => {
    const empty = { ...mockResult, findings: [], summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 } };
    const html = toHtml(empty);
    expect(html).toContain("No security findings detected");
    expect(html).not.toContain("<table>");
  });
});

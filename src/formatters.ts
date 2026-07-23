/**
 * @fileoverview Output formatters for scan results (Markdown, SARIF, CSV, etc.).
 *
 * @packageDocumentation
 * @module Formatters
 */

import type { Finding, PipelineRunResult, Severity } from "./types";

// =============================================================================
// SEVERITY HELPERS
// =============================================================================

const SEVERITY_EMOJI: Record<Severity, string> = {
  critical: "\u{1F534}",
  high: "\u{1F7E0}",
  medium: "\u{1F7E1}",
  low: "\u{1F535}",
  info: "\u26AA",
};

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

/**
 * Sort an array of findings by severity (critical → info).
 *
 * @param findings - The findings array to sort (not mutated)
 * @returns A new array sorted by severity in descending order
 *
 * @example
 * const sorted = sortBySeverity(findings);
 */
export function sortBySeverity(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => {
    const aOrder = SEVERITY_ORDER[a.severity];
    const bOrder = SEVERITY_ORDER[b.severity];
    if (aOrder === undefined || bOrder === undefined) {
      throw new Error(`Unknown severity in findings: ${a.severity}, ${b.severity}`);
    }
    return aOrder - bOrder;
  });
}

// =============================================================================
// MARKDOWN (GitHub / GitLab)
// =============================================================================

/**
 * Format scan results as a Markdown report.
 *
 * Suitable for GitHub/GitLab comments, PR descriptions, and READMEs.
 * Includes a summary table, severity breakdown, and details for
 * critical/high findings with collapsible sections.
 *
 * @param result - The pipeline run result to format
 * @returns A Markdown string
 *
 * @example
 * const md = toMarkdown(result);
 * console.log(md);
 */
export function toMarkdown(result: PipelineRunResult): string {
  const { summary, findings, persona, target, duration } = result;
  const sorted = sortBySeverity(findings);

  const lines: string[] = [
    `## \u{1F6E1}\uFE0F Clovin Security Scan Results`,
    "",
    `| Field | Value |`,
    `|-------|-------|`,
    `| **Agent** | ${persona} |`,
    `| **Target** | \`${target}\` |`,
    `| **Duration** | ${Math.round(duration / 1000)}s |`,
    `| **Findings** | ${summary.total} (${summary.critical} critical, ${summary.high} high, ${summary.medium} medium, ${summary.low} low) |`,
    "",
  ];

  if (summary.critical > 0 || summary.high > 0) {
    lines.push(
      `> \u26A0\uFE0F **${summary.critical + summary.high} critical/high severity findings require immediate attention**`,
      "",
    );
  }

  if (sorted.length === 0) {
    lines.push("\u2705 No security findings detected.");
    return lines.join("\n");
  }

  lines.push("### Findings", "");
  lines.push("| Severity | Title | Type | Location |");
  lines.push("|----------|-------|------|----------|");

  for (const f of sorted) {
    const emoji = SEVERITY_EMOJI[f.severity] || "";
    const loc = f.location ? `\`${f.location}\`` : "\u2014";
    lines.push(
      `| ${emoji} ${f.severity.toUpperCase()} | ${f.title} | ${f.type} | ${loc} |`,
    );
  }

  lines.push("");

  // Details for critical/high
  const important = sorted.filter(
    (f) => f.severity === "critical" || f.severity === "high",
  );
  if (important.length > 0) {
    lines.push("### Details", "");
    for (const f of important) {
      lines.push(
        `<details>`,
        `<summary>${SEVERITY_EMOJI[f.severity]} <strong>${f.title}</strong> (${f.severity.toUpperCase()})</summary>`,
        "",
        f.description || "No description provided.",
        "",
      );
      if (f.remediation) {
        lines.push(`**Remediation:** ${f.remediation}`, "");
      }
      if (f.cweId) {
        lines.push(`**CWE:** ${f.cweId}`, "");
      }
      lines.push("</details>", "");
    }
  }

  lines.push(
    "---",
    `*Powered by [Clovin Security](https://www.clovinsec.com) \u2014 AI-powered security agents*`,
  );

  return lines.join("\n");
}

// =============================================================================
// SLACK BLOCKS
// =============================================================================

/**
 * Format scan results as Slack Block Kit blocks.
 *
 * Includes a header, summary section, severity breakdown, and
 * up to 5 top findings. Compatible with Slack's `chat.postMessage`.
 *
 * @param result - The pipeline run result to format
 * @returns An array of Slack Block Kit block objects
 *
 * @example
 * const blocks = toSlackBlocks(result);
 * await slackClient.chat.postMessage({ channel, blocks });
 */
export function toSlackBlocks(result: PipelineRunResult): Record<string, unknown>[] {
  const { summary, findings, persona, target, duration } = result;
  const blocks: Record<string, unknown>[] = [];

  // Header
  blocks.push({
    type: "header",
    text: {
      type: "plain_text",
      text: "\u{1F6E1}\uFE0F Clovin Security Scan Complete",
      emoji: true,
    },
  });

  // Summary section
  const summaryText = [
    `*Agent:* ${persona}`,
    `*Target:* \`${target}\``,
    `*Duration:* ${Math.round(duration / 1000)}s`,
    `*Findings:* ${summary.total} total`,
  ].join("\n");

  blocks.push({
    type: "section",
    text: { type: "mrkdwn", text: summaryText },
  });

  // Severity breakdown
  const severityText = [
    `\u{1F534} Critical: ${summary.critical}`,
    `\u{1F7E0} High: ${summary.high}`,
    `\u{1F7E1} Medium: ${summary.medium}`,
    `\u{1F535} Low: ${summary.low}`,
  ].join("  |  ");

  blocks.push({
    type: "context",
    elements: [{ type: "mrkdwn", text: severityText }],
  });

  blocks.push({ type: "divider" });

  // Top findings (max 5)
  const sorted = sortBySeverity(findings).slice(0, 5);
  for (const f of sorted) {
    const emoji = SEVERITY_EMOJI[f.severity] || "";
    blocks.push({
      type: "section",
      text: {
        type: "mrkdwn",
        text: `${emoji} *${f.title}*\n${f.description?.substring(0, 200) || "No description"}`,
      },
    });
  }

  if (findings.length > 5) {
    blocks.push({
      type: "context",
      elements: [
        {
          type: "mrkdwn",
          text: `_+ ${findings.length - 5} more findings. View full report in Cloy dashboard._`,
        },
      ],
    });
  }

  return blocks;
}

// =============================================================================
// JIRA DESCRIPTION (Wiki markup)
// =============================================================================

/**
 * Format a single finding as a Jira description using Wiki markup.
 *
 * Suitable for creating Jira issues from security findings.
 *
 * @param finding - The finding to format
 * @returns A Jira Wiki markup string
 *
 * @example
 * const description = toJiraDescription(finding);
 * await jira.createIssue({ summary: finding.title, description });
 */
export function toJiraDescription(finding: Finding): string {
  const lines: string[] = [
    `h3. ${finding.title}`,
    "",
    `*Severity:* ${finding.severity.toUpperCase()}`,
    `*Type:* ${finding.type}`,
  ];

  if (finding.location) lines.push(`*Location:* {{${finding.location}}}`);
  if (finding.cweId) lines.push(`*CWE:* ${finding.cweId}`);
  if (finding.cvssScore) lines.push(`*CVSS:* ${finding.cvssScore}`);

  lines.push("", "h4. Description", finding.description || "No description provided.");

  if (finding.evidence) {
    lines.push("", "h4. Evidence", `{code}`, finding.evidence.substring(0, 2000), `{code}`);
  }

  if (finding.remediation) {
    lines.push("", "h4. Remediation", finding.remediation);
  }

  lines.push("", "----", "_Created by Clovin Security_");

  return lines.join("\n");
}

// =============================================================================
// SARIF (Static Analysis Results Interchange Format)
// =============================================================================

/**
 * Format scan results as a SARIF 2.1 report.
 *
 * Compatible with GitHub Advanced Security, Azure DevOps, and
 * other SARIF-aware tooling.
 *
 * @param result - The pipeline run result to format
 * @returns An object conforming to the SARIF 2.1.0 schema
 *
 * @example
 * const sarif = toSarif(result);
 * fs.writeFileSync("results.sarif", JSON.stringify(sarif));
 */
export function toSarif(result: PipelineRunResult): Record<string, unknown> {
  return {
    $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: `cloy-${result.persona}`,
            version: "1.0.0",
            informationUri: "https://www.clovinsec.com",
            rules: result.findings.map((f) => ({
              id: f.type,
              shortDescription: { text: f.title },
              fullDescription: { text: f.description },
              help: f.remediation
                ? { text: f.remediation }
                : undefined,
              properties: {
                severity: f.severity,
                ...(f.cweId ? { cwe: f.cweId } : {}),
              },
            })),
          },
        },
        results: result.findings.map((f) => ({
          ruleId: f.type,
          level: sarifLevel(f.severity),
          message: { text: f.description || f.title },
          locations: f.location
            ? [
                {
                  physicalLocation: {
                    artifactLocation: { uri: f.location },
                  },
                },
              ]
            : [],
        })),
      },
    ],
  };
}

function sarifLevel(severity: Severity): "error" | "warning" | "note" {
  switch (severity) {
    case "critical":
    case "high":
      return "error";
    case "medium":
      return "warning";
    case "low":
    case "info":
      return "note";
    default: {
      const _exhaustive: never = severity;
      throw new Error(`Unknown severity for SARIF level: ${String(_exhaustive)}`);
    }
  }
}

// =============================================================================
// CSV
// =============================================================================

/**
 * Format scan results as CSV.
 *
 * @param result - The pipeline run result to format
 * @returns A CSV string with headers and finding rows
 *
 * @example
 * const csv = toCsv(result);
 * fs.writeFileSync("results.csv", csv);
 */
export function toCsv(result: PipelineRunResult): string {
  const headers = ["id", "severity", "type", "title", "description", "location", "cweId", "cvssScore", "remediation"];
  const rows = result.findings.map(f => [
    f.id, f.severity, f.type, `"${f.title.replace(/"/g, '""')}"`,
    `"${(f.description || "").replace(/"/g, '""')}"`,
    f.location || "", f.cweId || "", f.cvssScore ?? "", `"${(f.remediation || "").replace(/"/g, '""')}"`,
  ].join(","));
  return [headers.join(","), ...rows].join("\n");
}

// =============================================================================
// HTML REPORT
// =============================================================================

function escapeHtml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

/**
 * Format scan results as a standalone HTML report.
 *
 * Includes styled summary cards, a findings table with severity
 * indicators, and responsive layout. Suitable for email or
 * artifact publishing.
 *
 * @param result - The pipeline run result to format
 * @returns A complete HTML document as a string
 *
 * @example
 * const html = toHtml(result);
 * fs.writeFileSync("report.html", html);
 */
export function toHtml(result: PipelineRunResult): string {
  const { summary, findings, persona, target, duration } = result;
  const sorted = sortBySeverity(findings);

  const severityColor: Record<string, string> = {
    critical: "#dc3545", high: "#fd7e14", medium: "#ffc107", low: "#0d6efd", info: "#6c757d",
  };

  const rows = sorted.map(f => `            <tr>
              <td><span style="display:inline-block;width:10px;height:10px;border-radius:50%;background:${severityColor[f.severity] || "#6c757d"};margin-right:6px"></span>${f.severity.toUpperCase()}</td>
              <td>${escapeHtml(f.title)}</td>
              <td>${escapeHtml(f.type)}</td>
              <td>${f.location ? escapeHtml(f.location) : "\u2014"}</td>
              <td>${f.cweId || "\u2014"}</td>
              <td>${f.cvssScore ?? "\u2014"}</td>
            </tr>`).join("\n");

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Clovin Security Scan Results</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; padding: 24px; background: #f8f9fa; color: #212529; }
    .container { max-width: 1200px; margin: 0 auto; background: #fff; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); padding: 24px; }
    h1 { margin: 0 0 24px; font-size: 1.5rem; }
    .summary { display: flex; gap: 16px; margin-bottom: 24px; flex-wrap: wrap; }
    .summary-item { padding: 16px; border-radius: 6px; flex: 1; min-width: 100px; text-align: center; }
    .summary-item .count { font-size: 2rem; font-weight: 700; }
    .summary-item .label { font-size: 0.875rem; opacity: 0.8; }
    table { width: 100%; border-collapse: collapse; }
    th { text-align: left; padding: 8px 12px; border-bottom: 2px solid #dee2e6; font-weight: 600; }
    td { padding: 8px 12px; border-bottom: 1px solid #dee2e6; }
    .footer { margin-top: 24px; font-size: 0.8rem; color: #6c757d; text-align: center; }
  </style>
</head>
<body>
  <div class="container">
    <h1>\u{1F6E1}\uFE0F Clovin Security Scan Results</h1>
    <p><strong>Agent:</strong> ${escapeHtml(persona)} | <strong>Target:</strong> <code>${escapeHtml(target)}</code> | <strong>Duration:</strong> ${Math.round(duration / 1000)}s</p>
    <div class="summary">
      <div class="summary-item" style="background:#f8f9fa"><div class="count">${summary.total}</div><div class="label">Total Findings</div></div>
      <div class="summary-item" style="background:#dc354515"><div class="count" style="color:#dc3545">${summary.critical}</div><div class="label">Critical</div></div>
      <div class="summary-item" style="background:#fd7e1415"><div class="count" style="color:#fd7e14">${summary.high}</div><div class="label">High</div></div>
      <div class="summary-item" style="background:#ffc10715"><div class="count" style="color:#856404">${summary.medium}</div><div class="label">Medium</div></div>
      <div class="summary-item" style="background:#0d6efd15"><div class="count" style="color:#0d6efd">${summary.low}</div><div class="label">Low</div></div>
    </div>
    ${findings.length === 0 ? "<p>\u2705 No security findings detected.</p>" : `
    <table>
      <thead><tr><th>Severity</th><th>Title</th><th>Type</th><th>Location</th><th>CWE</th><th>CVSS</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>`}
    <div class="footer">Powered by Clovin Security \u2014 AI-powered security agents</div>
  </div>
</body>
</html>`;
}

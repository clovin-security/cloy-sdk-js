
import type { PipelineRunRequest, ScanType, PipelineRunType } from "./types";

const SCAN_TYPES = new Set<string>([
  "full_scan", "quick_scan", "targeted", "retest", "recon", "compliance_check",
]);

const PIPELINE_RUN_TYPES = new Set<string>([
  "agent_scan", "tool_ingest", "webhook_trigger",
]);

export function normalizePipelineRunRequest(req: PipelineRunRequest): Record<string, unknown> {
  const {
    runType,
    scanType,
    pipelineRunType,
    metadata,
    config,
    persona,
    target,
    maxIterations,
    timeout,
    callbackUrl,
    vulnerabilityTypes,
    customInstructions,
  } = req;

  if (!persona) {
    throw new Error("normalizePipelineRunRequest: persona is required");
  }
  if (!target || !String(target).trim()) {
    throw new Error("normalizePipelineRunRequest: target is required");
  }

  const meta: Record<string, unknown> = { ...(metadata ?? {}) };

  let effectiveScanType: ScanType | undefined = scanType;
  let effectivePipelineRunType: PipelineRunType | undefined = pipelineRunType;

  if (runType) {
    if (SCAN_TYPES.has(runType)) {
      effectiveScanType = effectiveScanType ?? (runType as ScanType);
    } else if (PIPELINE_RUN_TYPES.has(runType)) {
      effectivePipelineRunType = effectivePipelineRunType ?? (runType as PipelineRunType);
    } else {
      throw new Error(
        `normalizePipelineRunRequest: unknown runType "${runType}" — use scanType (${[...SCAN_TYPES].join(", ")}) or pipelineRunType (${[...PIPELINE_RUN_TYPES].join(", ")})`,
      );
    }
  }

  if (effectiveScanType && meta.scanType === undefined) {
    meta.scanType = effectiveScanType;
  }

  const body: Record<string, unknown> = {
    persona,
    target,
    metadata: meta,
  };

  if (effectivePipelineRunType) {
    body.runType = effectivePipelineRunType;
  }
  if (maxIterations !== undefined) body.maxIterations = maxIterations;
  if (timeout !== undefined) body.timeout = timeout;
  if (config) body.config = config;
  if (callbackUrl) body.callbackUrl = callbackUrl;
  if (vulnerabilityTypes?.length) body.vulnerabilityTypes = vulnerabilityTypes;
  if (customInstructions) body.customInstructions = customInstructions;

  return body;
}

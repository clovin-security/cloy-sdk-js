/**
 * @fileoverview Pipeline request normalization helpers.
 *
 * @packageDocumentation
 * @module Pipeline
 */

import type { PipelineRunRequest, ScanType, PipelineRunType } from "./types";

const SCAN_TYPES = new Set<string>([
  "full_scan", "quick_scan", "targeted", "retest", "recon", "compliance_check",
]);

const PIPELINE_RUN_TYPES = new Set<string>([
  "agent_scan", "tool_ingest", "webhook_trigger",
]);

/**
 * Normalize a pipeline run request for POST /api/v1/pipeline/runs.
 *
 * Translates SDK-level scan depth fields (`scanType`, `runType`) into
 * the correct backend representation. Legacy `runType` values are
 * mapped to `ScanType` or `PipelineRunType` as appropriate.
 *
 * @param req - The raw pipeline run request from the caller
 * @param req.persona - The security agent persona to use
 * @param req.target - The target URL or identifier to scan
 * @param req.scanType - Scan depth profile (stored in metadata.scanType)
 * @param req.pipelineRunType - Backend run kind (agent_scan, tool_ingest, webhook_trigger)
 * @param req.runType - Deprecated — use scanType instead
 * @param req.maxIterations - Maximum agent iterations
 * @param req.timeout - Timeout in milliseconds
 * @param req.callbackUrl - URL to receive async callback on completion
 * @param req.vulnerabilityTypes - Specific vulnerability types to scan for
 * @param req.customInstructions - Custom instructions for the AI agent
 * @param req.config - Additional configuration overrides
 * @param req.metadata - Arbitrary metadata to attach to the run
 * @returns A normalized request body ready for the API
 */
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

  const meta: Record<string, unknown> = { ...(metadata ?? {}) };

  let effectiveScanType: ScanType | undefined = scanType;
  let effectivePipelineRunType: PipelineRunType | undefined = pipelineRunType;

  // Backward compat: callers used runType for scan depth before ScanType existed.
  if (runType) {
    if (SCAN_TYPES.has(runType)) {
      effectiveScanType = effectiveScanType ?? (runType as ScanType);
    } else if (PIPELINE_RUN_TYPES.has(runType)) {
      effectivePipelineRunType = effectivePipelineRunType ?? (runType as PipelineRunType);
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

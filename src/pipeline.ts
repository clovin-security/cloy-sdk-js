/**
 * @fileoverview Pipeline request normalization helpers.
 *
 * Responsibilities: map SDK `PipelineRunRequest` fields onto the backend
 * POST `/api/v1/pipeline/runs` body (`metadata.scanType`, top-level `runType`).
 * Boundaries: pure transform — no HTTP. Callers: `CloyClient` / plugins via
 * `normalizePipelineRunRequest`.
 * System interactions: types from `types.ts` only.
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
 * Translates SDK-level scan depth (`scanType`) and pipeline kind
 * (`pipelineRunType`) into the backend body. Legacy `runType` is accepted
 * when it matches a known `ScanType` or `PipelineRunType`; unknown values
 * throw (fail-closed).
 *
 * @param req - The raw pipeline run request from the caller
 * @param req.persona - The security agent persona to use
 * @param req.target - The target URL or identifier to scan
 * @param req.scanType - Scan depth profile (stored in metadata.scanType)
 * @param req.pipelineRunType - Backend run kind (agent_scan, tool_ingest, webhook_trigger)
 * @param req.runType - Legacy scan depth or pipeline kind (prefer scanType / pipelineRunType)
 * @param req.maxIterations - Maximum agent iterations
 * @param req.timeout - Timeout in milliseconds
 * @param req.callbackUrl - URL to receive async callback on completion
 * @param req.vulnerabilityTypes - Specific vulnerability types to scan for
 * @param req.customInstructions - Custom instructions for the AI agent
 * @param req.config - Additional configuration overrides
 * @param req.metadata - Arbitrary metadata to attach to the run
 * @returns A normalized request body ready for the API
 * @throws {Error} When `runType` is set to an unrecognized value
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

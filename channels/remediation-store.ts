// Remediation persistence: which sentinel alert episodes this agent has already acted on.
//
// A stage-1 `remediable` alert is re-notified by AM-S every hour while its condition holds
// (sentinel catalog/routing.yaml, class `remediable`, repeat_interval 1h), and the agent is
// restarted nightly by pm2. The rule is one Rundeck run per firing episode, whatever came of
// it, so the record of that run has to outlive the process.
//
// Same file discipline as escalation-store.ts: atomic write (temp file + rename), and a
// corrupt or unreadable file is logged and treated as empty rather than stopping the channel.
// Starting empty is safe: the job's own breaker refuses a fingerprint past its limits.

import { mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

/**
 * - `claimed`: recorded before the first Rundeck call; a record left in this state means the
 *   process died mid-attempt, which still counts as the attempt.
 * - `started`: Rundeck created an execution (`executionId`).
 * - `refused`: Rundeck, or the live job definition, said no; never retried.
 * - `failed`: Rundeck could not be asked (timeout, network, 5xx); not retried either, because a
 *   timed-out run may still have started, and stage 2 escalates by persistence.
 */
export type RemediationOutcome = "claimed" | "started" | "refused" | "failed";

/**
 * The second run of a fix alongside: the same action on the plane's own resource, after the first
 * run ended failed at its verify step. Claimed (and persisted) before it is asked of Rundeck, so
 * it happens once per episode whatever a restart does.
 */
export interface PlaneStep {
  target: string;
  outcome: RemediationOutcome;
  executionId: number | undefined;
  executionUrl: string | undefined;
  detail: string | undefined;
  pollUntil?: number;
  report?: string;
  reported?: boolean;
}

export interface RemediationRecord {
  fingerprint: string; // Alertmanager fingerprint
  startsAt: string; // the episode: Alertmanager keeps startsAt across re-notifications
  alertName: string;
  action: string;
  target: string;
  claimedAt: number;
  outcome: RemediationOutcome;
  executionId: number | undefined;
  executionUrl: string | undefined;
  detail: string | undefined; // why it was refused or failed
  // Set only for a fix that runs alongside a ticket (sentinel_fix="alongside"):
  incident?: string; // the SDS issue the outcome is commented on
  pollUntil?: number; // when the agent stops following the execution
  report?: string; // the comment text, once the outcome is known
  reported?: boolean; // the comment is on the issue
  planeTarget?: string; // sentinel_target_plane, once validated: what the plane step would act on
  verifyFailed?: boolean; // the first run ended failed at its verify step, so the plane step is due
  steps?: string[]; // the step names of the job definition the first run started with, such as `4. verify`
  plane?: PlaneStep; // the plane step, present from the moment it is claimed
}

export interface RemediationStoreOptions {
  /** Where the JSON lives. Its directory is created if missing. */
  path: string;
  /** Records older than this are dropped on load. */
  maxAgeMs?: number;
  /** Injectable clock, so staleness is testable without waiting. */
  now?: () => number;
}

export interface RemediationStore {
  load(): Map<string, RemediationRecord>;
  /** @throws Error when the records cannot be written; the caller decides what that means. */
  save(records: Map<string, RemediationRecord>): void;
}

// Far longer than any episode lives: stage 2 takes over 45-60 min after stage 1 fires, and
// stage 2 inhibits stage 1 on the same scope.
const DEFAULT_MAX_AGE_MS = 30 * 24 * 60 * 60 * 1000;

const OUTCOMES: readonly RemediationOutcome[] = ["claimed", "started", "refused", "failed"];

function isOptional(value: unknown, type: "string" | "number" | "boolean"): boolean {
  return value === undefined || typeof value === type;
}

function isPlaneStep(value: unknown): value is PlaneStep {
  if (typeof value !== "object" || value === null) return false;
  const candidate = value as Record<string, unknown>;
  return (
    typeof candidate.target === "string" &&
    OUTCOMES.includes(candidate.outcome as RemediationOutcome) &&
    isOptional(candidate.executionId, "number") &&
    isOptional(candidate.executionUrl, "string") &&
    isOptional(candidate.detail, "string") &&
    isOptional(candidate.pollUntil, "number") &&
    isOptional(candidate.report, "string") &&
    isOptional(candidate.reported, "boolean")
  );
}

function isRemediationRecord(value: unknown): value is RemediationRecord {
  if (typeof value !== "object" || value === null) return false;
  const candidate = value as Record<string, unknown>;

  return (
    typeof candidate.fingerprint === "string" &&
    typeof candidate.startsAt === "string" &&
    typeof candidate.alertName === "string" &&
    typeof candidate.action === "string" &&
    typeof candidate.target === "string" &&
    typeof candidate.claimedAt === "number" &&
    OUTCOMES.includes(candidate.outcome as RemediationOutcome) &&
    isOptional(candidate.executionId, "number") &&
    isOptional(candidate.executionUrl, "string") &&
    isOptional(candidate.detail, "string") &&
    isOptional(candidate.incident, "string") &&
    isOptional(candidate.pollUntil, "number") &&
    isOptional(candidate.report, "string") &&
    isOptional(candidate.reported, "boolean") &&
    isOptional(candidate.planeTarget, "string") &&
    isOptional(candidate.verifyFailed, "boolean") &&
    (candidate.steps === undefined || (Array.isArray(candidate.steps) && candidate.steps.every((step) => typeof step === "string")))
    // `plane` is not judged here: a malformed one must not cost the record (see restorePlane)
  );
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/** Field by field, like the record: JSON drops undefined keys and unknown ones are left behind. */
function restorePlane(plane: unknown, planeTarget: string | undefined): PlaneStep {
  if (!isPlaneStep(plane)) {
    // Whether it ran is not knowable: kept as a claim, which the next start reports as unknown and never re-runs
    console.error(`[remediation-store] a plane step of a record is malformed; it is kept as an unknown outcome and not re-run`);
    return { target: planeTarget ?? "unknown", outcome: "claimed", executionId: undefined, executionUrl: undefined, detail: undefined };
  }
  return {
    target: plane.target,
    outcome: plane.outcome,
    executionId: plane.executionId,
    executionUrl: plane.executionUrl,
    detail: plane.detail,
    ...(plane.pollUntil === undefined ? {} : { pollUntil: plane.pollUntil }),
    ...(plane.report === undefined ? {} : { report: plane.report }),
    ...(plane.reported === undefined ? {} : { reported: plane.reported }),
  };
}

export function createRemediationStore(options: RemediationStoreOptions): RemediationStore {
  const { path, maxAgeMs = DEFAULT_MAX_AGE_MS, now = Date.now } = options;
  const tempPath = `${path}.tmp`;

  return {
    load() {
      const restored = new Map<string, RemediationRecord>();

      let raw: string;
      try {
        raw = readFileSync(path, "utf8");
      } catch (err) {
        // A missing file is the normal first-run case and says nothing worth logging.
        if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
          console.error(`[remediation-store] could not read ${path}, starting with no records: ${errorMessage(err)}`);
        }
        return restored;
      }

      let parsed: unknown;
      try {
        parsed = JSON.parse(raw);
      } catch (err) {
        console.error(`[remediation-store] ${path} is not valid JSON, starting with no records: ${errorMessage(err)}`);
        return restored;
      }

      if (!Array.isArray(parsed)) {
        console.error(`[remediation-store] ${path} is not an array, starting with no records`);
        return restored;
      }

      const cutoff = now() - maxAgeMs;
      let dropped = 0;

      for (const entry of parsed) {
        if (!isRemediationRecord(entry) || entry.claimedAt < cutoff) {
          dropped++;
          continue;
        }
        // Rebuilt field by field: JSON drops undefined keys, and anything the file has that
        // the current shape does not is left behind.
        restored.set(entry.fingerprint, {
          fingerprint: entry.fingerprint,
          startsAt: entry.startsAt,
          alertName: entry.alertName,
          action: entry.action,
          target: entry.target,
          claimedAt: entry.claimedAt,
          outcome: entry.outcome,
          executionId: entry.executionId,
          executionUrl: entry.executionUrl,
          detail: entry.detail,
          // Only the fields a fix alongside sets: a stage-1 record keeps its stage-1 shape
          ...(entry.incident === undefined ? {} : { incident: entry.incident }),
          ...(entry.pollUntil === undefined ? {} : { pollUntil: entry.pollUntil }),
          ...(entry.report === undefined ? {} : { report: entry.report }),
          ...(entry.reported === undefined ? {} : { reported: entry.reported }),
          ...(entry.planeTarget === undefined ? {} : { planeTarget: entry.planeTarget }),
          ...(entry.verifyFailed === undefined ? {} : { verifyFailed: entry.verifyFailed }),
          ...(entry.steps === undefined ? {} : { steps: [...entry.steps] }),
          ...(entry.plane === undefined ? {} : { plane: restorePlane(entry.plane, entry.planeTarget) }),
        });
      }

      if (dropped > 0) {
        console.error(`[remediation-store] dropped ${dropped} stale or malformed record(s) from ${path}`);
      }

      return restored;
    },

    save(records) {
      try {
        mkdirSync(dirname(path), { recursive: true });
        writeFileSync(tempPath, JSON.stringify([...records.values()], null, 2), "utf8");
        renameSync(tempPath, path);
      } catch (err) {
        // Leave no half-written temp file behind to confuse the next write.
        try {
          unlinkSync(tempPath);
        } catch {
          // Nothing to clean up, or the directory itself is unwritable: the error below is
          // the one worth reporting.
        }
        throw new Error(`[remediation-store] failed to persist ${path}: ${errorMessage(err)}`);
      }
    },
  };
}

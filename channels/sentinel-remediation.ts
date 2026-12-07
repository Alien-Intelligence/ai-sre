// Sentinel stage-1 remediation: deterministic, no LLM in the loop.
//
// Sentinel (tooling/sentinel, signoz/README.md D-8) sends a `remediable` hop's stage-1 alert to
// this agent only. The alert names the fix itself: `sentinel_action` is a Rundeck job in group
// `actions`, `sentinel_target` the one allowlisted resource it acts on. The agent's whole job is
// to start that job once, with exactly those values, and let it report its own outcome to
// #alerts-ops. If the job refuses or fails, the condition stays true and sentinel's stage 2
// (`Hop down: <hop>`) escalates to a human by persistence.
//
// So this runs in code, before anything reaches the Claude session, and never chooses an
// action, a target or a node: it validates what the alert says against an allowlist and the
// live job definition, and either runs it or logs why not.
//
// - One run per firing episode of a fingerprint. Alertmanager re-notifies every hour while the
//   alert fires and keeps its startsAt, so (fingerprint, startsAt) is the episode. A fingerprint
//   is a hash of the labels and comes back when the same node or cluster breaks again later;
//   that new episode gets its own run, and the job's breaker caps runs per fingerprint.
// - Whatever came of the attempt (started, refused, or Rundeck unreachable) is final for the
//   episode. A timed-out run may have started, so it is never retried either.
// - Resolved notifications for this class are ignored.
//
// Fix ALONGSIDE a ticket (sentinel_fix="alongside", a hop alert that is also a ticket kind) is the
// same run with one difference: the job is given the SDS issue this channel filed for the alert's
// group (alert-ticket.ts) as `incident`, and the agent then follows the execution to its end and
// comments the outcome on that issue. Without an issue key the fix does not run. The run is still
// once per (fingerprint, startsAt), and the outcome survives a restart (resume()).
//
// The plane step (sentinel catalog/hops.yaml, skupper_link): such an alert may also name
// `sentinel_target_plane`, the same action's resource on the plane the alert is for. The platform's
// resource is run first; only when that run ended FAILED AT ITS VERIFY STEP is the plane's run
// started, once, with the same incident and fingerprint, followed and commented the same way. A
// success, a refusal (preconditions, breaker, definition), a failure at any other step, an
// unreachable Rundeck or an execution not seen to its end never start it. The claim is persisted
// before Rundeck is asked, so a restart resumes the step without ever running it twice.

import { readFileSync } from "node:fs";
import { z } from "zod";
import type { TicketOutcome } from "./alert-ticket.js";
import { describeNotRun, describeOutcome, watchExecution, withCommentRetries, type ReportSubject } from "./execution-report.js";
import type { PlaneStep, RemediationOutcome, RemediationRecord } from "./remediation-store.js";
import { jobTimeoutMs, RundeckError, type RundeckClient, type RundeckJobOption } from "./rundeck-client.js";

/** The class label sentinel puts on a stage-1 alert of a hop with `remediation`. */
export const REMEDIABLE_CLASS = "remediable";
/** The `sentinel_fix` label value of an alert that asks for its fix alongside its ticket. */
export const FIX_ALONGSIDE = "alongside";

// The target is `<context>/<namespace>/<name>` in today's catalog. Conservative on purpose:
// each segment is a DNS-label-like run of lowercase letters, digits and inner hyphens, so
// nothing in it can be read as an option, a relative path or a shell token by any step
// downstream. Rundeck still enforces the job's own value list on top of this.
const TARGET_SEGMENT = "[a-z0-9]([a-z0-9-]*[a-z0-9])?";
const TARGET_PATTERN = new RegExp(`^${TARGET_SEGMENT}(/${TARGET_SEGMENT})*$`);
const TARGET_MAX_CHARS = 253;
// The `fingerprint` option's regex in every generated sentinel job (generated/rundeck/jobs/*.yaml)
const FINGERPRINT_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;
// Stage 1 runs before any ticket exists, so the job takes `none` (D-8)
const STAGE_ONE_INCIDENT = "none";
// The `incident` option's regex for a real issue, in every generated sentinel job
const INCIDENT_PATTERN = /^SDS-[1-9][0-9]{0,8}$/;
// How long a fix alongside is followed beyond its job's own timeout, for Rundeck to kill it and say so
const WATCH_GRACE_MS = 2 * 60 * 1000;
// The longest an execution is followed, whatever its job declares (and when it declares nothing)
const DEFAULT_MAX_WATCH_MS = 60 * 60 * 1000;
// The options this path sends; the job must declare every one of them, because Rundeck OSS
// accepts an undeclared option silently and the step would never see it.
// The job's own name for its verify step, such as `4. verify`: the step identity the plane step keys on
const VERIFY_STEP_NAME = /^\d+\.\s*verify$/;
// Opens the comment of the plane step, so it reads as the second step of one fix
const PLANE_STEP_PREFIX = "Plane step (the platform controller's run failed at verify): ";
const SENT_OPTIONS = ["target", "fingerprint", "incident"] as const;

// -- Allowlist configuration --------------------------------------------------

const RemediationConfigSchema = z
  .object({
    rundeckProject: z.string().regex(/^[a-z0-9-]+$/),
    jobGroup: z.string().regex(/^[a-z0-9_-]+(\/[a-z0-9_-]+)*$/),
    actions: z
      .array(z.string().regex(/^[a-z0-9_]+$/))
      .min(1)
      .refine((actions) => new Set(actions).size === actions.length, "actions must not repeat"),
  })
  .strict();

export type RemediationConfig = z.infer<typeof RemediationConfigSchema>;

/** The allowlist shipped with the code; a change to it is a reviewed MR, never a VM edit. */
export const DEFAULT_REMEDIATION_CONFIG_PATH = new URL("./sentinel-remediation.json", import.meta.url);

/** @throws Error when the file is missing, not JSON, or not a valid allowlist. */
export function readRemediationConfig(path: string | URL): RemediationConfig {
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, "utf8"));
  } catch (err) {
    throw new Error(`cannot read the remediation allowlist ${String(path)}: ${errorMessage(err)}`);
  }
  const parsed = RemediationConfigSchema.safeParse(raw);
  if (!parsed.success) {
    throw new Error(`the remediation allowlist ${String(path)} is invalid: ${parsed.error.message}`);
  }
  return parsed.data;
}

// -- Alert validation ---------------------------------------------------------

/** The parts of an Alertmanager webhook alert this path reads. */
export interface IncomingAlert {
  status?: unknown;
  labels?: unknown;
  startsAt?: unknown;
  fingerprint?: unknown;
}

export interface RemediationRequest {
  fingerprint: string;
  startsAt: string;
  alertName: string;
  action: string;
  target: string;
  /** `none` at stage 1, the SDS issue key for a fix alongside. */
  incident: string;
  /** A well-formed `sentinel_target_plane` of a fix alongside; the live job still has to list it. */
  planeTarget?: string;
}

const AlertShape = z.object({
  status: z.enum(["firing", "resolved"]),
  labels: z.record(z.string()),
  startsAt: z.string().min(1),
  fingerprint: z.string(),
});

/** Whether an entry of a webhook's `alerts` array asks for its fix alongside its ticket. Safe on any JSON value. */
export function isFixAlongside(alert: unknown): alert is IncomingAlert {
  if (typeof alert !== "object" || alert === null || !("labels" in alert)) return false;
  const { labels } = alert;
  return typeof labels === "object" && labels !== null && "sentinel_fix" in labels && labels.sentinel_fix === FIX_ALONGSIDE;
}

/** Whether an entry of a webhook's `alerts` array is a sentinel stage-1 alert. Safe on any JSON value. */
export function isRemediable(alert: unknown): alert is IncomingAlert {
  if (typeof alert !== "object" || alert === null || !("labels" in alert)) return false;
  const { labels } = alert;
  return typeof labels === "object" && labels !== null && "sentinel_class" in labels && labels.sentinel_class === REMEDIABLE_CLASS;
}

type Validation =
  | { kind: "resolved" }
  | { kind: "invalid"; reason: string }
  /** `planeIgnored`: why a `sentinel_target_plane` the alert carries will not be used. */
  | { kind: "valid"; request: RemediationRequest; planeIgnored?: string };

function targetProblem(label: string, target: string): string | undefined {
  if (target.length > TARGET_MAX_CHARS || !TARGET_PATTERN.test(target)) {
    return `${label} ${JSON.stringify(target)} does not match ${TARGET_PATTERN}`;
  }
  return undefined;
}

export function validateRemediation(alert: IncomingAlert, config: RemediationConfig, incident: string = STAGE_ONE_INCIDENT): Validation {
  const shape = AlertShape.safeParse(alert);
  if (!shape.success) return { kind: "invalid", reason: `malformed alert: ${shape.error.issues.map((i) => `${i.path.join(".")} ${i.message}`).join("; ")}` };
  const { status, labels, startsAt, fingerprint } = shape.data;

  if (status === "resolved") return { kind: "resolved" };

  if (!FINGERPRINT_PATTERN.test(fingerprint)) return { kind: "invalid", reason: `fingerprint ${JSON.stringify(fingerprint)} is not a valid Alertmanager fingerprint` };
  if (Number.isNaN(Date.parse(startsAt))) return { kind: "invalid", reason: `startsAt ${JSON.stringify(startsAt)} is not a timestamp` };

  const action = labels.sentinel_action;
  if (action === undefined) return { kind: "invalid", reason: "sentinel_action label is missing" };
  if (!config.actions.includes(action)) {
    return { kind: "invalid", reason: `sentinel_action ${JSON.stringify(action)} is not in the allowlist (${config.actions.join(", ")})` };
  }

  const target = labels.sentinel_target;
  if (target === undefined) return { kind: "invalid", reason: "sentinel_target label is missing" };
  const targetIssue = targetProblem("sentinel_target", target);
  if (targetIssue !== undefined) return { kind: "invalid", reason: targetIssue };

  if (incident !== STAGE_ONE_INCIDENT && !INCIDENT_PATTERN.test(incident)) {
    return { kind: "invalid", reason: `incident ${JSON.stringify(incident)} is not an SDS issue key` };
  }

  const request: RemediationRequest = { fingerprint, startsAt, alertName: labels.alertname ?? "unknown", action, target, incident };

  // Only a fix alongside follows its run to the end, so only it can see a verify failure
  const plane = labels.sentinel_target_plane;
  if (incident === STAGE_ONE_INCIDENT || plane === undefined) return { kind: "valid", request };
  const planeIssue = targetProblem("sentinel_target_plane", plane);
  if (planeIssue !== undefined) return { kind: "valid", request, planeIgnored: planeIssue };
  if (plane === target) return { kind: "valid", request, planeIgnored: "sentinel_target_plane is the same as sentinel_target" };
  return { kind: "valid", request: { ...request, planeTarget: plane } };
}

// -- The remediator -----------------------------------------------------------

export type RemediationResult =
  | { status: "ignored_resolved" }
  | { status: "invalid"; reason: string }
  | { status: "duplicate"; record: RemediationRecord }
  | { status: "not_persisted"; reason: string }
  | { status: "no_incident"; reason: string }
  | { status: "started"; executionId: number }
  | { status: "refused"; reason: string }
  | { status: "failed"; reason: string };

export interface RemediatorDeps {
  config: RemediationConfig;
  rundeck: RundeckClient;
  /** fingerprint → the latest episode's record; the caller loads it from the store. */
  records: Map<string, RemediationRecord>;
  /** Writes `records` to disk. @throws when it cannot. */
  persist: () => void;
  /** What a fix alongside a ticket needs once it has started a run. */
  alongside: {
    /** Posts a comment on an SDS issue; bounded by its own timeout. @throws when it cannot. */
    comment: (issueKey: string, text: string) => Promise<void>;
    sleep: (ms: number) => Promise<void>;
    /** The longest an execution is followed. */
    maxWatchMs?: number;
  };
  now?: () => number;
  log?: (line: string) => void;
}

export interface Remediator {
  /** Handles one `remediable` alert. Never throws: every failure is logged and returned. */
  handle(alert: IncomingAlert): Promise<RemediationResult>;
  /**
   * Handles one alert asking for its fix alongside its ticket, given what the channel did about the
   * ticket. Runs only with an issue key. Never throws. The execution is followed in the background.
   */
  handleAlongside(alert: IncomingAlert, ticket: TicketOutcome | undefined): Promise<RemediationResult>;
  /** Picks up the fixes a restart interrupted: follows runs still going, posts comments not yet posted. */
  resume(): void;
  /** Settles when every execution being followed has ended and its comment is posted (or failed loudly). */
  idle(): Promise<void>;
}

/** A job definition that does not match the contract; the run is refused before it is asked for. */
class DefinitionMismatch extends Error {}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function checkDefinition(options: RundeckJobOption[], target: string): void {
  const declared = new Map(options.map((option) => [option.name, option]));
  const undeclared = SENT_OPTIONS.filter((name) => !declared.has(name));
  if (undeclared.length > 0) throw new DefinitionMismatch(`the job does not declare option(s) ${undeclared.join(", ")}`);

  const targetOption = declared.get("target");
  if (!targetOption?.enforced || targetOption.values.length === 0) {
    throw new DefinitionMismatch("the job's target option is not an enforced value list");
  }
  if (!targetOption.values.includes(target)) {
    throw new DefinitionMismatch(`target ${target} is not one of the job's values (${targetOption.values.join(", ")})`);
  }
}

/** Refused: Rundeck or the definition said no. Failed: Rundeck could not be asked, or answered nonsense. */
function classify(err: unknown): { outcome: Extract<RemediationOutcome, "refused" | "failed">; reason: string } {
  if (err instanceof DefinitionMismatch) return { outcome: "refused", reason: err.message };
  if (err instanceof RundeckError && err.status >= 400 && err.status < 500) {
    return { outcome: "refused", reason: err.errorCode ? `${err.message} (${err.errorCode})` : err.message };
  }
  return { outcome: "failed", reason: errorMessage(err) };
}

/** What a run's state holds, shared by a record's own (first) run and its plane step. */
type Leg = Pick<PlaneStep, "outcome" | "executionId" | "executionUrl" | "detail" | "pollUntil" | "report" | "reported">;

export function createRemediator(deps: RemediatorDeps): Remediator {
  const { config, rundeck, records, persist, alongside, now = Date.now, log = (line: string) => console.error(line) } = deps;
  const maxWatchMs = alongside.maxWatchMs ?? DEFAULT_MAX_WATCH_MS;
  /** The background work of fixes alongside: following an execution, posting its comment. */
  const inflight = new Set<Promise<void>>();
  /** Runs whose comment is being posted, so it is never posted twice at once. */
  const posting = new WeakSet<Leg>();

  function describe(request: Pick<RemediationRequest, "action" | "target" | "fingerprint" | "alertName" | "startsAt">): string {
    return `${config.jobGroup}/${request.action} target=${request.target} fingerprint=${request.fingerprint} (${request.alertName}, firing since ${request.startsAt})`;
  }

  /** Records the outcome; a failed write is logged, since the run itself already happened. */
  function settle(record: RemediationRecord): void {
    try {
      persist();
    } catch (err) {
      log(
        `[sentinel-remediation] ${record.outcome} ${record.action} for ${record.fingerprint} but could not persist it; ` +
          `after a restart a repeat of this alert may run again (the job's breaker still limits it): ${errorMessage(err)}`
      );
    }
  }

  function background(work: () => Promise<void>, what: string): void {
    const task = work()
      .catch((err: unknown) => log(`[sentinel-remediation] ${what} failed unexpectedly: ${errorMessage(err)}`))
      .finally(() => inflight.delete(task));
    inflight.add(task);
  }

  function subject(record: RemediationRecord, leg: Leg, target: string): ReportSubject {
    return { action: record.action, target, executionId: leg.executionId, executionUrl: leg.executionUrl };
  }

  /** The request a run of `record` is described and made by; the plane step differs in the target alone. */
  function requestOf(record: RemediationRecord, target: string): RemediationRequest {
    return {
      fingerprint: record.fingerprint,
      startsAt: record.startsAt,
      alertName: record.alertName,
      action: record.action,
      target,
      incident: record.incident ?? STAGE_ONE_INCIDENT,
    };
  }

  /** The job's own name for a step, such as `2. breaker`; undefined when it cannot be read. */
  async function stepName(record: RemediationRecord, number: number): Promise<string | undefined> {
    try {
      const job = await rundeck.findJob(config.rundeckProject, config.jobGroup, record.action);
      return (await rundeck.jobDefinition(job.id)).steps[number - 1] || undefined;
    } catch (err) {
      log(`[sentinel-remediation] could not read the step names of ${record.action}: ${errorMessage(err)}`);
      return undefined;
    }
  }

  /** Posts a run's report on the record's issue. Left unreported (and retried by resume()) when it cannot. */
  async function postReport(record: RemediationRecord, leg: Leg, target: string): Promise<void> {
    if (record.incident === undefined || leg.report === undefined || leg.reported === true || posting.has(leg)) return;
    const { incident } = record;
    const report = leg === record ? leg.report : `${PLANE_STEP_PREFIX}${leg.report}`;
    posting.add(leg);
    try {
      await withCommentRetries(() => alongside.comment(incident, report), alongside.sleep);
    } catch (err) {
      log(
        `[sentinel-remediation] could not comment the outcome of ${describe(requestOf(record, target))} on ${incident}; ` +
          `it is retried at the next start of the channel: ${errorMessage(err)}. Outcome: ${report}`
      );
      return;
    } finally {
      posting.delete(leg);
    }
    leg.reported = true;
    settle(record);
    log(`[sentinel-remediation] commented the outcome of ${describe(requestOf(record, target))} on ${incident}`);
  }

  /** Follows the run until it ends or its window closes, then reports; the first run may then start the plane step. */
  async function follow(record: RemediationRecord, leg: Leg, target: string): Promise<void> {
    if (leg.executionId === undefined || leg.pollUntil === undefined) return;
    const outcome = await watchExecution({
      rundeck,
      executionId: leg.executionId,
      deadline: leg.pollUntil,
      sleep: alongside.sleep,
      now,
      log,
    });
    const name = outcome.kind === "failed" && outcome.step !== undefined ? await stepName(record, outcome.step.number) : undefined;
    leg.report = describeOutcome(subject(record, leg, target), outcome, name);
    const isFirstRun = leg === record;
    // Written together with the report, so a restart between the two cannot lose the plane step
    if (isFirstRun && record.planeTarget !== undefined && outcome.kind === "failed" && failedAtVerify(record, outcome.step?.number)) {
      record.verifyFailed = true;
    }
    settle(record);
    log(`[sentinel-remediation] outcome of ${describe(requestOf(record, target))}: ${leg.report}`);
    await postReport(record, leg, target);
    if (isFirstRun) await runPlane(record);
  }

  /**
   * Whether the step that failed is the verify step of the definition the execution RAN, which is the
   * copy stored when it started, not whatever the job says now. Without a stored copy (a record from
   * before the plane step existed) it is not known, and the plane step does not run.
   */
  function failedAtVerify(record: RemediationRecord, stepNumber: number | undefined): boolean {
    if (stepNumber === undefined || record.steps === undefined) return false;
    const name = record.steps[stepNumber - 1];
    return name !== undefined && VERIFY_STEP_NAME.test(name) && Number(name.split(".")[0]) === stepNumber;
  }

  /** The window an execution is followed for: its job's own timeout and a grace, never past the ceiling. */
  function watchWindow(jobTimeoutMs: number | undefined): number {
    return jobTimeoutMs === undefined ? maxWatchMs : Math.min(jobTimeoutMs + WATCH_GRACE_MS, maxWatchMs);
  }

  /**
   * Asks Rundeck for one run and records what came of it on `leg`. `followed` runs (fixes alongside)
   * need a timeout the agent can bound, and are followed to their end.
   */
  async function remediate(request: RemediationRequest, record: RemediationRecord, leg: Leg): Promise<RemediationResult> {
    const followed = record.incident !== undefined;
    try {
      const job = await rundeck.findJob(config.rundeckProject, config.jobGroup, request.action);
      const definition = await rundeck.jobDefinition(job.id);
      checkDefinition(definition.options, request.target);
      // Read only for a run that will be followed: a timeout the agent cannot bound is a refusal there
      let jobTimeout: number | undefined;
      if (followed) {
        try {
          jobTimeout = jobTimeoutMs(definition.timeout);
        } catch (err) {
          throw new DefinitionMismatch(`the job's timeout cannot be read, so the run could not be followed: ${errorMessage(err)}`);
        }
      }
      if (leg === record) record.steps = [...definition.steps];
      const execution = await rundeck.runJob(job.id, {
        target: request.target,
        fingerprint: request.fingerprint,
        incident: request.incident,
      });

      leg.outcome = "started";
      leg.executionId = execution.id;
      leg.executionUrl = execution.permalink;
      if (followed) leg.pollUntil = now() + watchWindow(jobTimeout);
      settle(record);
      log(`[sentinel-remediation] started ${describe(request)}: execution ${execution.id}${execution.permalink ? ` ${execution.permalink}` : ""}`);
      if (followed) background(() => follow(record, leg, request.target), `following execution ${execution.id}`);
      return { status: "started", executionId: execution.id };
    } catch (err) {
      const { outcome, reason } = classify(err);
      leg.outcome = outcome;
      leg.detail = reason;
      if (followed) leg.report = describeNotRun(subject(record, leg, request.target), outcome, reason);
      settle(record);
      log(`[sentinel-remediation] ${outcome} ${describe(request)}, not retried for this episode: ${reason}`);
      if (followed) background(() => postReport(record, leg, request.target), `commenting on ${record.incident}`);
      return { status: outcome, reason };
    }
  }

  /**
   * The plane step, once the first run is over: due only when it ended failed at its verify step and
   * the alert named a plane target. The claim is persisted before Rundeck is asked.
   */
  async function runPlane(record: RemediationRecord): Promise<void> {
    if (record.verifyFailed !== true || record.planeTarget === undefined || record.plane !== undefined) return;
    const target = record.planeTarget;
    if (records.get(record.fingerprint) !== record) {
      // A newer episode took the fingerprint's place while this run was followed: its alert is the one that decides
      const text = `Plane step not run: a newer episode of this alert started while the platform controller's run was followed.`;
      log(`[sentinel-remediation] ${text} (${describe(requestOf(record, target))})`);
      if (record.incident !== undefined) {
        const { incident } = record;
        try {
          await withCommentRetries(() => alongside.comment(incident, text), alongside.sleep);
        } catch (err) {
          log(`[sentinel-remediation] could not comment on ${incident} that the plane step was not run: ${errorMessage(err)}`);
        }
      }
      return;
    }
    const plane: PlaneStep = { target, outcome: "claimed", executionId: undefined, executionUrl: undefined, detail: undefined };
    record.plane = plane;
    try {
      persist();
    } catch (err) {
      // Nothing was asked of Rundeck, so the plane step is simply not run
      record.plane = undefined;
      log(`[sentinel-remediation] ERROR: plane step ${describe(requestOf(record, target))} not run, the claim could not be persisted: ${errorMessage(err)}`);
      return;
    }
    log(`[sentinel-remediation] ${record.action} on ${record.target} failed at its verify step: running it on the plane's ${target}`);
    await remediate(requestOf(record, target), record, plane);
  }

  /** The claim-then-run path both kinds of alert share. `incident` is `none` at stage 1. */
  async function attempt(alert: IncomingAlert, incident: string): Promise<RemediationResult> {
    try {
      const validation = validateRemediation(alert, config, incident);
      if (validation.kind === "resolved") return { status: "ignored_resolved" };
      if (validation.kind === "invalid") {
        log(`[sentinel-remediation] skipped a ${incident === STAGE_ONE_INCIDENT ? "remediable" : "fix-alongside"} alert: ${validation.reason}`);
        return { status: "invalid", reason: validation.reason };
      }

      const { request } = validation;
      const previous = records.get(request.fingerprint);
      if (previous && previous.startsAt === request.startsAt) return { status: "duplicate", record: previous };
      if (validation.planeIgnored !== undefined) {
        log(`[sentinel-remediation] no plane step for ${describe(request)}: ${validation.planeIgnored}`);
      }

      // Claimed and written before the first call to Rundeck, and synchronously, so neither a
      // concurrent delivery nor a restart mid-call can start a second run for this episode.
      const record: RemediationRecord = {
        fingerprint: request.fingerprint,
        startsAt: request.startsAt,
        alertName: request.alertName,
        action: request.action,
        target: request.target,
        claimedAt: now(),
        outcome: "claimed",
        executionId: undefined,
        executionUrl: undefined,
        detail: undefined,
        ...(incident === STAGE_ONE_INCIDENT ? {} : { incident }),
        ...(request.planeTarget === undefined ? {} : { planeTarget: request.planeTarget }),
      };
      records.set(request.fingerprint, record);
      try {
        persist();
      } catch (err) {
        // Nothing was asked of Rundeck, so the next re-notification may try again
        if (previous) records.set(request.fingerprint, previous);
        else records.delete(request.fingerprint);
        const reason = `could not persist the claim, so nothing was run: ${errorMessage(err)}`;
        log(`[sentinel-remediation] skipped ${describe(request)}: ${reason}`);
        return { status: "not_persisted", reason };
      }

      // The map keeps one record per fingerprint: a new episode must not take with it the comment an
      // earlier one still owes its issue
      if (previous?.incident !== undefined) {
        for (const [leg, target] of legsOf(previous)) {
          if (leg.report !== undefined && leg.reported !== true) {
            background(() => postReport(previous, leg, target), `commenting on ${previous.incident}`);
          }
        }
      }

      return await remediate(request, record, record);
    } catch (err) {
      // The last line of defence: an alert must never take the webhook channel down
      const reason = `unexpected error: ${errorMessage(err)}`;
      log(`[sentinel-remediation] ${reason}`);
      return { status: "failed", reason };
    }
  }

  /** The runs of a record, first run first, each with the target it acted on. */
  function legsOf(record: RemediationRecord): Array<[Leg, string]> {
    return record.plane === undefined ? [[record, record.target]] : [[record, record.target], [record.plane, record.plane.target]];
  }

  function alertIdentity(alert: IncomingAlert): string {
    const quote = (value: unknown) => JSON.stringify(value ?? null);
    return `fingerprint=${quote(alert.fingerprint)} startsAt=${quote(alert.startsAt)}`;
  }

  return {
    handle: (alert) => attempt(alert, STAGE_ONE_INCIDENT),

    async handleAlongside(alert, ticket) {
      if (alert.status === "resolved") return { status: "ignored_resolved" };
      if (ticket === undefined) {
        const reason = "the alert is not of a ticket kind, so no SDS issue was filed for it";
        log(`[sentinel-remediation] ERROR: fix alongside not run for ${alertIdentity(alert)}: ${reason}`);
        return { status: "no_incident", reason };
      }
      if (ticket.status === "failed") {
        log(`[sentinel-remediation] ERROR: fix alongside not run for ${alertIdentity(alert)}: no SDS issue: ${ticket.reason}`);
        return { status: "no_incident", reason: ticket.reason };
      }
      return attempt(alert, ticket.issueKey);
    },

    resume() {
      for (const record of records.values()) {
        if (record.incident === undefined) continue;
        for (const [leg, target] of legsOf(record)) {
          if (leg.reported === true) continue;
          if (leg.report !== undefined) {
            background(() => postReport(record, leg, target), `commenting on ${record.incident}`);
          } else if (leg.outcome === "started" && leg.pollUntil !== undefined) {
            log(`[sentinel-remediation] resuming the follow of execution ${leg.executionId} for ${describe(requestOf(record, target))}`);
            background(() => follow(record, leg, target), `following execution ${leg.executionId}`);
          } else if (leg.outcome === "claimed") {
            leg.report =
              `Sentinel fix ${record.action} on ${target}: OUTCOME UNKNOWN. The agent restarted before it recorded whether Rundeck started a run; ` +
              "it was not retried. Check the Rundeck execution list for this fingerprint " +
              record.fingerprint +
              ".";
            settle(record);
            background(() => postReport(record, leg, target), `commenting on ${record.incident}`);
          }
        }
        // The first run is over and failed at verify, but the restart came before the plane step was claimed
        if (record.verifyFailed === true && record.plane === undefined && record.report !== undefined) {
          background(() => runPlane(record), `running the plane step of ${record.fingerprint}`);
        }
      }
    },

    async idle() {
      while (inflight.size > 0) await Promise.allSettled([...inflight]);
    },
  };
}

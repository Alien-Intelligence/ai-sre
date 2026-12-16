// The escalate tool: one top-level thread per unacknowledged alert, and a page whenever the
// operators need one.
//
// The agent can call `escalate` twice for one fingerprint: the second Alertmanager's copy of
// an alert that slipped past the channel's dedupe (a restart in between), or a re-notification
// it decided to escalate again. Posting a second top-level message every time would bury the
// channel, so while an escalation for the fingerprint is still waiting (in the map, not
// acknowledged, not superseded), escalate joins that thread instead. An acknowledged one can be
// escalated afresh.
//
// Joining is not always right. On 2026-10-30 prod Postgres went read-only for 1 h 40 and
// nobody was paged: "Postgres Disk Above 85%" joined a 27-hour-old thread opened as a warning,
// so without a mention, and nagged 20 times in-thread unanswered. So a waiting thread is
// re-paged, with a NEW top-level message, when:
// - the request is more severe than the thread (a warning thread, now critical), or
// - the thread is older than the staleness window for the request's severity.
// The new message links the earlier thread and replaces its record: the nag loop follows the
// new thread, the old one stops nagging, and a reply in either thread acknowledges
// (earlierThreadTs).
//
// A prod critical that does join a fresh waiting thread still pages: its message goes into the
// thread with the operators mentioned and broadcast to the channel, so it is seen.
//
// A post that timed out may still have landed (slack-poster.ts). If the agent then escalates
// the same fingerprint again, posting blindly could put two threads in the channel. So the
// escalation text carries its fingerprint, and the next escalate after an uncertain post
// first looks for it in the channel's recent history: found, it adopts that thread; not
// found, it posts; history unreadable, it refuses rather than guess. Broadcast pages never
// carry the fingerprint line, so that lookup cannot mistake one for an escalation.
//
// The severity is the session's to choose above the alert's label, never below it unseen. On
// 2026-12-15 a critical-labelled alert was escalated as a warning: no mention, no nag, the page
// lost. So below critical, escalate reads the alert's label severity and environment from its
// retained payload (the `labelsOf` dependency) and enforces:
// - below the label needs lowered_from (the label's severity) and lower_reason, shown in the post;
// - a critical alert that is prod, or whose environment label cannot rule prod out, is never
//   lowered: the session's own `environment` argument can only make this stricter;
// - the label unreadable (an I/O error) refuses, like the history lookup: no guess;
// - no retained payload, or a severity label that is not critical/warning/info, cannot be
//   checked: that is an escalation with no firing alert behind it (an operator's question, an
//   issue found by hand), so it stands at the session's severity and the post says the label
//   is not verified, so the operators see it. A critical request never reads the label: it
//   cannot lower anything, and a page must not wait on a disk read.

import { z } from "zod";
import { labelSeverity, type AlertLabels, type LabelsOf } from "./alert-labels.js";
import { compareSeverity, SEVERITIES, type Escalation, type Severity } from "./escalation-store.js";
import { describePostFailure, SlackPostRejected, type SlackPoster } from "./slack-poster.js";
import { escapeSlackText } from "./slack-text.js";

export const ENVIRONMENTS = ["dev", "staging", "prod"] as const;
export type Environment = (typeof ENVIRONMENTS)[number];

export interface EscalateRequest {
  alertFingerprint: string;
  alertName: string;
  severity: Severity;
  environment: Environment;
  message: string;
  /**
   * The alert's own label severity, when the agent raised it: a prod warning that is
   * user-facing impact ("disk at 98%, cause of the read-only outage") is escalated as critical.
   */
  raisedFrom: { severity: Severity; reason: string } | undefined;
  /** The alert's label severity, when the agent escalated below it. `severity` is then the lowered one. */
  loweredFrom: { severity: Severity; reason: string } | undefined;
  /** Set by the escalator when the alert's label could not be checked: what the post says about it. */
  labelNote?: string;
}

/** The escalation was refused: the reason is worded for the agent, and nothing was posted. */
export interface EscalateRefusal {
  kind: "refused";
  reason: string;
}

/** What joining a waiting thread did about paging. */
export type ThreadPage =
  | { status: "not_needed" }
  | { status: "sent" }
  | { status: "failed"; reason: string };

export type EscalateOutcome =
  /** A new top-level message, which pages on critical. */
  | {
      kind: "posted";
      channel: string;
      ts: string;
      /** The waiting or retired thread this one replaced, and why. */
      superseded: { ts: string; reason: string } | undefined;
      /** True when an earlier attempt whose outcome was unknown turned out to have landed. */
      recovered: boolean;
    }
  /** No new top-level message: the alert already has a fresh waiting thread. */
  | { kind: "deduplicated"; channel: string; ts: string; page: ThreadPage };

/** How old a waiting thread may be before an escalation of that severity re-pages. */
export interface StalenessWindows {
  /** For a critical request. 2 h in prod: one quiet thread must not hide a new outage. */
  criticalMs: number;
  /** For a warning or info request. */
  otherMs: number;
}

export interface EscalatorDeps {
  /** The team channel escalations are posted to. */
  channel: string;
  /** The @-mentions that page every operator, used for critical alerts only. */
  operatorMentions: string;
  /** fingerprint → escalation, shared with the nag loop and the acknowledgement handler. */
  escalations: Map<string, Escalation>;
  persist: () => void;
  /** Bounded, single-attempt Slack posting. */
  poster: SlackPoster;
  /** The alert's labels from its retained payload, to hold an escalation below critical to its label. */
  labelsOf: LabelsOf;
  /** One line to the channel log, e.g. when an escalation could not be checked against its label. Never carries the message. */
  log: (line: string) => void;
  /** The bot's own user id, whose messages the history lookup matches. */
  botUserId: () => string;
  /** Marks a thread as the agent's, so replies in it reach the session. */
  rememberThread: (ts: string) => void;
  /** A permalink to a top-level message, for the re-page to link the thread it replaces. */
  threadLink: (channel: string, ts: string) => string;
  staleAfter: StalenessWindows;
  now?: () => number;
}

export interface Escalator {
  /**
   * Rejects when Slack could not be posted to, or when an earlier post's outcome is unknown
   * and cannot be checked; the tool handler turns that into an error result. A failed page
   * into a waiting thread does not reject: the thread stands, and the outcome says so.
   * Resolves `refused` when the request breaks the label rule above: nothing was posted.
   */
  escalate(request: EscalateRequest): Promise<EscalateOutcome | EscalateRefusal>;
}

/** The line that identifies an escalation's thread in the channel history. */
export function fingerprintMarker(alertFingerprint: string): string {
  return `Alert fingerprint: \`${escapeSlackText(alertFingerprint)}\``;
}

/** How long before an uncertain post the history lookup starts, for clock skew with Slack. */
const LOOKUP_SKEW_MS = 60 * 1000;

// Unknown keys are dropped, not refused: an escalation must not fail over an extra argument.
const ARGS = z.object({
  alert_fingerprint: z.string().trim().min(1),
  alert_name: z.string().trim().min(1),
  severity: z.enum(SEVERITIES),
  environment: z.enum(ENVIRONMENTS),
  message: z.string().trim().min(1),
  raised_from: z.enum(SEVERITIES).optional(),
  raise_reason: z.string().trim().min(1).optional(),
  lowered_from: z.enum(SEVERITIES).optional(),
  lower_reason: z.string().trim().min(1).optional(),
});

/**
 * The escalate tool's arguments as a request, or why they are refused, worded for the agent.
 * A raised severity must say what it was raised from and why, and must actually be higher; a
 * lowered one the same, below the label it was lowered from. Whether those claims match the
 * alert's real label is checked in `escalate`, which can read it.
 */
export function parseEscalateArgs(args: unknown): { request: EscalateRequest } | { error: string } {
  const parsed = ARGS.safeParse(args);
  if (!parsed.success) {
    const problems = parsed.error.issues.map((i) => `${i.path.join(".") || "arguments"}: ${i.message}`).join("; ");
    return { error: `escalate refused, nothing was posted: ${problems}` };
  }
  const { alert_fingerprint, alert_name, severity, environment, message, raised_from, raise_reason, lowered_from, lower_reason } = parsed.data;

  if ((raised_from === undefined) !== (raise_reason === undefined)) {
    return {
      error:
        "escalate refused, nothing was posted: raised_from and raise_reason go together. Pass both when you escalate " +
        "above the alert's label severity (raise_reason says what the impact is), or neither.",
    };
  }
  if (raised_from !== undefined && compareSeverity(severity, raised_from) <= 0) {
    return {
      error: `escalate refused, nothing was posted: severity ${severity} is not above raised_from ${raised_from}. Omit both raise fields when you keep the alert's severity.`,
    };
  }

  if ((lowered_from === undefined) !== (lower_reason === undefined)) {
    return {
      error:
        "escalate refused, nothing was posted: lowered_from and lower_reason go together. Pass both when you escalate " +
        "below the alert's label severity (lowered_from is that label, lower_reason says why it deserves less), or neither.",
    };
  }
  if (lowered_from !== undefined && raised_from !== undefined) {
    return { error: "escalate refused, nothing was posted: a request is either raise or lower: pass the raise fields or the lower fields, not both." };
  }
  if (lowered_from !== undefined && compareSeverity(lowered_from, severity) <= 0) {
    return {
      error: `escalate refused, nothing was posted: lowered_from ${lowered_from} is not above severity ${severity}. Omit both lower fields when you keep the alert's severity.`,
    };
  }

  return {
    request: {
      alertFingerprint: alert_fingerprint,
      alertName: alert_name,
      severity,
      environment,
      message,
      raisedFrom: raised_from === undefined || raise_reason === undefined ? undefined : { severity: raised_from, reason: raise_reason },
      loweredFrom: lowered_from === undefined || lower_reason === undefined ? undefined : { severity: lowered_from, reason: lower_reason },
    },
  };
}

const PROD_ENVIRONMENTS = new Set(["prod", "production"]);
const NON_PROD_ENVIRONMENTS = new Set(["dev", "staging"]);
/**
 * The k8s_cluster_name values known to be non-prod, matched exactly (never by substring: the prod
 * planes are data-cluster-alien-hosted and data-cluster-biorxiv, with no "prod" in their names).
 * Only names that are real cluster names: platform-dev (k8s-charts environments/dev/infrastructure/
 * config.yaml clusterName) and data-cluster-dev (sentinel catalog/planes.yaml, the dev plane). Staging
 * runs inside the prod clusters, so it has no cluster name of its own to list.
 */
const NON_PROD_CLUSTERS = new Set(["platform-dev", "data-cluster-dev"]);

/**
 * Whether an alert is provably not prod, failing closed. Every signal it carries must say non-prod
 * (an `environment` label of dev or staging, a `k8s_cluster_name` on the non-prod list) and there
 * must be one at least; an alert with neither, an unknown value, or two that disagree is not. The
 * session's own environment argument can only add prod, never remove it.
 */
function provablyNotProd(labels: AlertLabels, requestedEnvironment: Environment): boolean {
  if (requestedEnvironment === "prod") return false;
  const environment = labels.environment?.trim().toLowerCase();
  const cluster = labels.cluster?.trim();
  if (environment === undefined && cluster === undefined) return false;
  if (environment !== undefined && (PROD_ENVIRONMENTS.has(environment) || !NON_PROD_ENVIRONMENTS.has(environment))) return false;
  if (cluster !== undefined && !NON_PROD_CLUSTERS.has(cluster)) return false;
  return true;
}

function formatAge(ms: number): string {
  const minutes = Math.round(ms / (60 * 1000));
  return minutes < 120 ? `${minutes} min` : `${Math.round(minutes / 60)} h`;
}

function severityEmoji(severity: Severity): string {
  return severity === "critical" ? ":rotating_light:" : severity === "warning" ? ":warning:" : ":information_source:";
}

type ThreadedEscalation = Escalation & { slackChannel: string; slackThreadTs: string };

interface Replacing {
  record: ThreadedEscalation;
  reason: string;
}

/** The severity line(s) beyond the plain one: a raise, a lower, or the note that the label was not checked. */
function severityNotes(request: EscalateRequest): string {
  const { raisedFrom, loweredFrom, labelNote } = request;
  return (
    (raisedFrom ? `*Severity raised from ${raisedFrom.severity}:* ${raisedFrom.reason}\n` : "") +
    (loweredFrom ? `*Severity lowered from ${loweredFrom.severity}:* ${loweredFrom.reason}\n` : "") +
    (labelNote ? `*Label severity:* not verified (${labelNote})\n` : "")
  );
}

function escalationText(request: EscalateRequest, operatorMentions: string, repage: { reason: string; link: string } | undefined): string {
  const { alertName, severity, environment, message } = request;
  // Only critical alerts page the whole team — warnings and info post quietly.
  const page = severity === "critical" ? `${operatorMentions}\n` : "";
  const repaged = repage
    ? `*Re-paged:* ${repage.reason}. Earlier thread: <${repage.link}|here>; a reply in either thread acknowledges.\n`
    : "";

  return (
    `${severityEmoji(severity)} *SRE Alert Escalation* [${environment.toUpperCase()}]\n` +
    page +
    `\n*Alert:* ${alertName}\n` +
    `*Severity:* ${severity}\n` +
    severityNotes(request) +
    `*Environment:* ${environment}\n` +
    repaged +
    `\n${message}\n\n` +
    `_Reply in this thread to talk to the SRE agent._\n` +
    `_${fingerprintMarker(request.alertFingerprint)}_`
  );
}

/** The page a prod critical posts into the waiting thread it joins. No fingerprint line. */
function threadPageText(request: EscalateRequest, operatorMentions: string): string {
  const notes = severityNotes(request);
  return (
    `${operatorMentions} :rotating_light: *Still critical* [${request.environment.toUpperCase()}] — *${request.alertName}*${notes === "" ? "" : `\n${notes.trimEnd()}`}\n\n` +
    `${request.message}\n\n` +
    `_Reply in this thread to acknowledge._`
  );
}

/** Whether escalations of this request page the operators even inside an existing thread. */
function pagesInThread(request: EscalateRequest): boolean {
  return request.severity === "critical" && request.environment === "prod";
}

function hasThread(record: Escalation): record is ThreadedEscalation {
  return record.slackChannel !== undefined && record.slackThreadTs !== undefined;
}

export function createEscalator(deps: EscalatorDeps): Escalator {
  const { channel, operatorMentions, escalations, persist, poster, labelsOf, log, botUserId, rememberThread, threadLink, staleAfter, now = Date.now } = deps;
  // fingerprint → the escalation in flight, so two concurrent calls cannot both post
  const inFlight = new Map<string, Promise<EscalateOutcome>>();
  // fingerprint → when a post whose outcome is unknown was attempted
  const uncertain = new Map<string, number>();

  /** Why a waiting thread must be re-paged for this request, or undefined to join it. */
  function repageReason(waiting: Escalation, request: EscalateRequest, at: number): string | undefined {
    if (compareSeverity(request.severity, waiting.severity) > 0) {
      return `severity raised from ${waiting.severity} to ${request.severity}`;
    }
    const age = at - waiting.escalatedAt;
    const window = request.severity === "critical" ? staleAfter.criticalMs : staleAfter.otherMs;
    if (age > window) return `the earlier thread has waited ${formatAge(age)} unacknowledged`;
    return undefined;
  }

  /**
   * The record a new top-level post replaces, when it should link it and inherit its thread
   * for acknowledgement: one still waiting, or one retired unanswered. An acknowledged one
   * is history, not a page to carry on.
   */
  function replaceable(fingerprint: string): ThreadedEscalation | undefined {
    const existing = escalations.get(fingerprint);
    if (!existing || existing.acknowledged || !hasThread(existing) || existing.slackChannel !== channel) return undefined;
    return existing;
  }

  function record(request: EscalateRequest, ts: string, at: number, replacing: ThreadedEscalation | undefined): void {
    rememberThread(ts);
    const earlier = replacing === undefined ? [] : [...replacing.earlierThreadTs, replacing.slackThreadTs];
    escalations.set(request.alertFingerprint, {
      alertFingerprint: request.alertFingerprint,
      alertName: request.alertName,
      severity: request.severity,
      environment: request.environment,
      slackThreadTs: ts,
      slackChannel: channel,
      escalatedAt: at,
      lastNagAt: at,
      acknowledged: false,
      acknowledgedBy: undefined,
      nagCount: 0,
      superseded: false,
      earlierThreadTs: earlier,
      lastRequestedAt: now(),
    });
    persist();
  }

  async function postNew(request: EscalateRequest, replacing: Replacing | undefined): Promise<EscalateOutcome> {
    const startedAt = now();
    const repage = replacing && { reason: replacing.reason, link: threadLink(channel, replacing.record.slackThreadTs) };
    let ts: string;
    try {
      ts = await poster.post({ channel, text: escalationText(request, operatorMentions, repage) });
    } catch (err) {
      if (!(err instanceof SlackPostRejected)) uncertain.set(request.alertFingerprint, startedAt);
      throw err;
    }
    record(request, ts, startedAt, replacing?.record);
    const superseded = replacing && { ts: replacing.record.slackThreadTs, reason: replacing.reason };
    return { kind: "posted", channel, ts, superseded, recovered: false };
  }

  async function join(waiting: ThreadedEscalation, request: EscalateRequest): Promise<EscalateOutcome> {
    waiting.lastRequestedAt = now();
    persist();
    const joined = { kind: "deduplicated" as const, channel: waiting.slackChannel, ts: waiting.slackThreadTs };
    if (!pagesInThread(request)) return { ...joined, page: { status: "not_needed" } };

    try {
      await poster.post({
        channel: waiting.slackChannel,
        thread_ts: waiting.slackThreadTs,
        text: threadPageText(request, operatorMentions),
        reply_broadcast: true,
      });
      return { ...joined, page: { status: "sent" } };
    } catch (err) {
      return { ...joined, page: { status: "failed", reason: describePostFailure(err) } };
    }
  }

  async function settle(request: EscalateRequest): Promise<EscalateOutcome> {
    const fingerprint = request.alertFingerprint;
    const previous = replaceable(fingerprint);

    const attemptedAt = uncertain.get(fingerprint);
    if (attemptedAt !== undefined) {
      let found: string | undefined;
      try {
        found = await poster.findRecent(channel, botUserId(), fingerprintMarker(fingerprint), attemptedAt - LOOKUP_SKEW_MS);
      } catch (err) {
        throw new Error(
          `an earlier escalation of ${fingerprint} timed out and may be visible, and the channel history could not be checked ` +
            `(${err instanceof Error ? err.message : String(err)}); not posting again, try later`
        );
      }
      uncertain.delete(fingerprint);
      // The thread it would replace carries the same marker and can be young enough to match:
      // finding that one means the uncertain post did not land.
      if (found !== undefined && found !== previous?.slackThreadTs) {
        record(request, found, attemptedAt, previous);
        const superseded = previous && { ts: previous.slackThreadTs, reason: "replaced by the earlier attempt that landed" };
        return { kind: "posted", channel, ts: found, superseded, recovered: true };
      }
    }

    if (previous === undefined) return postNew(request, undefined);
    if (previous.superseded) return postNew(request, { record: previous, reason: "the earlier thread was retired unanswered" });

    const reason = repageReason(previous, request, now());
    if (reason === undefined) return join(previous, request);
    return postNew(request, { record: previous, reason });
  }

  /** The request as it stands, noted as unchecked in the post, and logged: the session's severity is then unchecked. */
  function unverified(request: EscalateRequest, note: string): { request: EscalateRequest } {
    log(`[escalator] label severity not verified for ${request.alertFingerprint}: session severity ${request.severity}; ${note}`);
    // The note is also posted to Slack, where the sender's text must be escaped; the log takes it as written
    return { request: { ...request, labelNote: escapeSlackText(note) } };
  }

  /** Holds an escalation below critical to its alert's label; the request to post, or why it is refused. */
  async function checkAgainstLabel(request: EscalateRequest): Promise<{ request: EscalateRequest } | EscalateRefusal> {
    // A critical request cannot be a lowering, and must never wait on the label read
    if (request.severity === "critical") return { request };
    const refuse = (reason: string): EscalateRefusal => ({ kind: "refused", reason: `escalate refused, nothing was posted: ${reason}` });

    let labels: AlertLabels | undefined;
    try {
      labels = await labelsOf(request.alertFingerprint);
    } catch (err) {
      return refuse(
        `the label severity of ${request.alertFingerprint} could not be read (${err instanceof Error ? err.message : String(err)}), ` +
          `so an escalation below critical cannot be checked against it. Retry, or escalate as critical if the impact is critical.`
      );
    }
    if (labels === undefined) return unverified(request, "no firing alert is recorded for this fingerprint");
    const label = labelSeverity(labels.severity);
    if (label === undefined) {
      return unverified(request, labels.severity === undefined ? "the alert has no severity label" : `the alert's severity label ${JSON.stringify(labels.severity.slice(0, 40))} is not one this tool compares`);
    }

    if (request.loweredFrom && request.loweredFrom.severity !== label) {
      return refuse(`lowered_from is ${request.loweredFrom.severity} but the alert's label severity is ${label}. Pass lowered_from ${label}.`);
    }
    if (request.raisedFrom && request.raisedFrom.severity !== label) {
      return refuse(`raised_from is ${request.raisedFrom.severity} but the alert's label severity is ${label}. Pass raised_from ${label}.`);
    }
    if (compareSeverity(request.severity, label) >= 0) return { request };

    if (label === "critical" && !provablyNotProd(labels, request.environment)) {
      return refuse(
        `${request.alertFingerprint} is a critical (label severity ${JSON.stringify(labels.severity)}) that is prod or cannot be shown not to be ` +
          `(environment label ${JSON.stringify(labels.environment ?? null)}, k8s_cluster_name ${JSON.stringify(labels.cluster ?? null)}): ` +
          `a prod critical is never escalated below critical. Escalate it as critical; if you believe it is not an outage, ` +
          `say so in the message and let the operators decide.`
      );
    }
    if (request.loweredFrom === undefined) {
      return refuse(
        `the alert's label severity is ${label}, and you escalated it as ${request.severity}. To lower an alert, pass lowered_from ${label} ` +
          `and lower_reason (why it deserves less than its label). Otherwise escalate it as ${label}.`
      );
    }
    return { request };
  }

  return {
    async escalate(asked) {
      const checked = await checkAgainstLabel(asked);
      if ("kind" in checked) return checked;
      const { request } = checked;
      const pending = inFlight.get(request.alertFingerprint);
      if (pending) {
        // The call in flight posts, or pages, for both
        const first = await pending;
        return { kind: "deduplicated", channel: first.channel, ts: first.ts, page: { status: "not_needed" } };
      }

      const settling = settle(request);
      inFlight.set(request.alertFingerprint, settling);
      try {
        return await settling;
      } finally {
        inFlight.delete(request.alertFingerprint);
      }
    },
  };
}

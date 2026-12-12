// The daily digest of unacknowledged escalations.
//
// Warnings and info are no longer nagged in their threads (escalation-nag.ts). They are
// listed here once a day instead: one top-level message, no mention, every live escalation
// still waiting for an answer, critical first, oldest first, each linking its thread. Nothing
// waiting, nothing posted.
//
// When it last went out is persisted, so the nightly restart neither skips nor repeats it.

import { mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { RESOLVED_QUIET_MS, type AlertState, type FiringLookup } from "./alert-firing-state.js";
import type { UnrecordedAlert } from "./unrecorded-alerts.js";
import { isTrivyEscalation } from "./escalation-policy.js";
import { compareSeverity, type Escalation } from "./escalation-store.js";
import { escapeSlackText } from "./slack-text.js";

/** At most this many escalations are listed; the rest are counted. */
const DIGEST_LISTED = 20;

export interface WaitingOptions {
  firing?: FiringLookup;
  now: number;
}

/**
 * Unacknowledged escalations, in the order the digest lists them: the live ones, and the retired
 * ones whose alert still fires (a retirement says nothing about the alert; 2026-12-07).
 *
 * A resolve is not trusted at once: the relay's can be spurious (bug 193), and a firing it ended
 * is re-sent within RESOLVED_QUIET_MS. So a live escalation whose alert is held as resolved stays
 * listed, marked resolved, until the resolve is older than that AND came after the escalation;
 * only then is it taken as real and the escalation left out. A retired one that resolved is out
 * at once: nothing was asked of anyone about it. An alert not known at all is not "resolved": a
 * live escalation is listed as before and a retired one is not.
 */
export function waitingEscalations(escalations: Iterable<Escalation>, options?: WaitingOptions): Escalation[] {
  return [...escalations]
    .filter((e) => {
      if (e.acknowledged || isTrivyEscalation(e.alertFingerprint)) return false;
      const state = options?.firing?.(e.alertFingerprint);
      if (state?.status === "resolved") {
        if (e.superseded) return false;
        return !confirmedResolved(state, e, options?.now);
      }
      return !e.superseded || state?.status === "firing";
    })
    .sort((a, b) => compareSeverity(b.severity, a.severity) || a.escalatedAt - b.escalatedAt);
}

/** The resolve came after the escalation and has held for RESOLVED_QUIET_MS. */
function confirmedResolved(state: AlertState, escalation: Escalation, now: number | undefined): boolean {
  if (state.resolvedAt === undefined || now === undefined) return false;
  return state.resolvedAt > escalation.escalatedAt && now - state.resolvedAt >= RESOLVED_QUIET_MS;
}

function age(ms: number): string {
  const hours = Math.floor(ms / (60 * 60 * 1000));
  return hours < 48 ? `${hours} h` : `${Math.floor(hours / 24)} d`;
}

const EMOJI = { critical: ":rotating_light:", warning: ":warning:", info: ":information_source:" } as const;

/** What the sweep for pushed-but-never-logged alerts found, or why it could not tell. */
export type UnrecordedReport = { alerts: UnrecordedAlert[]; problems?: string[] } | { error: string };

export interface DigestOptions {
  /** What signoz-webhook.ts last heard of each alert: escalations of an alert that still fires stay listed. */
  firing?: FiringLookup;
  /** Alerts the channel pushed and no incident row followed (unrecorded-alerts.ts). */
  unrecorded?: UnrecordedReport;
}

/**
 * The digest's text, or undefined when nothing is waiting and nothing went unrecorded. Alert
 * names come from the agent, which read them from alerts: escaped, so the digest can never
 * mention anyone.
 */
export function buildEscalationDigest(
  escalations: Iterable<Escalation>,
  now: number,
  threadLink: (channel: string, ts: string) => string,
  options: DigestOptions = {}
): string | undefined {
  const { firing, unrecorded } = options;
  const waiting = waitingEscalations(escalations, { firing, now });
  const missed = unrecorded !== undefined && "alerts" in unrecorded ? groupUnrecorded(unrecorded.alerts, firing, now) : { listed: [], quiet: 0 };
  const problems = unrecorded !== undefined && "alerts" in unrecorded ? (unrecorded.problems ?? []) : [];
  const failed = unrecorded !== undefined && "error" in unrecorded;
  if (waiting.length === 0 && missed.listed.length === 0 && problems.length === 0 && !failed) return undefined;

  const lines = [`:clipboard: *Unacknowledged escalations* — ${new Date(now).toISOString().slice(0, 10)}`];
  if (waiting.length > 0) {
    lines.push(
      `${waiting.length} waiting for an answer. A reply in a thread acknowledges it. Posted once a day, pages no one; ` +
        `warnings are not reminded in their threads.`,
      ""
    );
    for (const e of waiting.slice(0, DIGEST_LISTED)) {
      const thread = e.slackChannel !== undefined && e.slackThreadTs !== undefined ? ` <${threadLink(e.slackChannel, e.slackThreadTs)}|thread>` : "";
      const state = firing?.(e.alertFingerprint);
      const heard =
        state?.status === "firing"
          ? `, *STILL FIRING* (last heard ${age(now - state.lastSeenAt)} ago)`
          : state?.status === "resolved"
            ? `, resolved ${age(now - (state.resolvedAt ?? state.lastSeenAt))} ago (not yet confirmed: a resolve can be spurious)`
            : "";
      const retired = e.superseded ? ", retired from reminders unanswered" : "";
      lines.push(
        `• ${EMOJI[e.severity]} *${escapeSlackText(e.alertName)}* [${escapeSlackText(e.environment.toUpperCase())}] ${e.severity}, ` +
          `waiting ${age(now - e.escalatedAt)}${heard}${retired}${thread}`
      );
    }
    if (waiting.length > DIGEST_LISTED) lines.push(`• … and ${waiting.length - DIGEST_LISTED} more`);
  }

  if (failed) {
    if (waiting.length > 0) lines.push("");
    lines.push(`:warning: Could not check whether every pushed alert was logged as an incident: ${escapeSlackText(unrecorded.error)}`);
  }
  if (missed.listed.length > 0) {
    if (lines.length > 1) lines.push("");
    lines.push(
      `*Pushed to the agent and never logged as an incident* — ${missed.listed.length} alert${missed.listed.length === 1 ? "" : "s"}. ` +
        `The agent received them and no incident row, escalation or ticket of theirs exists: nobody has triaged them.`,
      ""
    );
    for (const group of missed.listed.slice(0, DIGEST_LISTED)) {
      const state = firing?.(group.fingerprint);
      const status = state?.status === "firing" ? ", *STILL FIRING*" : state?.status === "resolved" ? `, resolved ${age(now - (state.resolvedAt ?? state.lastSeenAt))} ago` : "";
      const when =
        group.count === 1
          ? `pushed ${age(now - group.lastPushedAt)} ago`
          : `pushed ${group.count} times, first ${age(now - group.firstPushedAt)} ago, last ${age(now - group.lastPushedAt)} ago`;
      lines.push(`• *${escapeSlackText(group.alertName === "" ? group.fingerprint : group.alertName)}* ${when}${status}`);
    }
    if (missed.listed.length > DIGEST_LISTED) lines.push(`• … and ${missed.listed.length - DIGEST_LISTED} more`);
  }
  if (missed.quiet > 0) {
    lines.push(`_${missed.quiet} more resolved over ${Math.round(RESOLVED_QUIET_MS / (60 * 60 * 1000))} h ago, not listed: nothing is left to do about them._`);
  }
  if (problems.length > 0) {
    lines.push(`:warning: ${problems.length} retained payload file(s) could not be read, so their alerts may be missing above: ${problems.slice(0, 3).map(escapeSlackText).join("; ")}${problems.length > 3 ? "; …" : ""}`);
  }
  return lines.join("\n");
}

interface UnrecordedGroup {
  fingerprint: string;
  alertName: string;
  count: number;
  firstPushedAt: number;
  lastPushedAt: number;
}

/**
 * One entry per alert, not per push: on real data 7 of 14 lines were one noisy fingerprint. Still
 * firing first, then oldest. An alert resolved for RESOLVED_QUIET_MS needs nothing from anyone any
 * more, so it is counted, not listed: the list stays about what a human can still act on.
 */
function groupUnrecorded(alerts: UnrecordedAlert[], firing: FiringLookup | undefined, now: number): { listed: UnrecordedGroup[]; quiet: number } {
  const groups = new Map<string, UnrecordedGroup>();
  for (const alert of alerts) {
    const group = groups.get(alert.fingerprint);
    groups.set(alert.fingerprint, {
      fingerprint: alert.fingerprint,
      alertName: alert.alertName,
      count: (group?.count ?? 0) + 1,
      firstPushedAt: Math.min(group?.firstPushedAt ?? alert.pushedAt, alert.pushedAt),
      lastPushedAt: Math.max(group?.lastPushedAt ?? alert.pushedAt, alert.pushedAt),
    });
  }
  const listed: UnrecordedGroup[] = [];
  let quiet = 0;
  for (const group of groups.values()) {
    const state = firing?.(group.fingerprint);
    if (state?.status === "resolved" && now - (state.resolvedAt ?? state.lastSeenAt) >= RESOLVED_QUIET_MS) quiet++;
    else listed.push(group);
  }
  const stillFiring = (g: UnrecordedGroup) => Number(firing?.(g.fingerprint)?.status === "firing");
  listed.sort((a, b) => stillFiring(b) - stillFiring(a) || a.firstPushedAt - b.firstPushedAt);
  return { listed, quiet };
}

export interface DigestClock {
  /** When the digest last went out (ms), 0 when it never has. */
  lastPostedAt(): number;
  /** Marks the digest posted, and resets the failure count. */
  markPosted(at: number): void;
  /** Consecutive failed attempts to build the digest since it last went out; survives a restart. */
  failures(): number;
  setFailures(count: number): void;
}

/**
 * The digest's clock, persisted at `path`. Unreadable or malformed, it says so and counts as
 * never posted: one extra digest is better than a channel that will not start.
 */
export function createDigestClock(path: string, label = "escalation-digest"): DigestClock {
  let last = 0;
  let failed = 0;
  try {
    const parsed: unknown = JSON.parse(readFileSync(path, "utf8"));
    if (typeof parsed === "object" && parsed !== null && "lastPostedAt" in parsed && typeof parsed.lastPostedAt === "number") {
      last = parsed.lastPostedAt;
      // Files written before the failure count existed have none: that is zero failures.
      if ("failures" in parsed && typeof parsed.failures === "number" && Number.isInteger(parsed.failures) && parsed.failures >= 0) {
        failed = parsed.failures;
      }
    } else {
      console.error(`[${label}] ${path} has no numeric lastPostedAt; treating the digest as never posted`);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      console.error(
        `[${label}] could not read ${path}; treating the digest as never posted:`,
        err instanceof Error ? err.message : String(err)
      );
    }
  }

  const persist = (): void => {
    const temp = `${path}.tmp`;
    try {
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(temp, JSON.stringify({ lastPostedAt: last, failures: failed }), "utf8");
      renameSync(temp, path);
    } catch (err) {
      // In memory it is still recorded, so this process will not repeat it; a restart might.
      console.error(`[${label}] failed to persist ${path}:`, err instanceof Error ? err.message : String(err));
      try {
        unlinkSync(temp);
      } catch {
        // Nothing to clean up, or the directory is unwritable: the error above says which.
      }
    }
  };

  return {
    lastPostedAt: () => last,
    markPosted(at) {
      last = at;
      failed = 0;
      persist();
    },
    failures: () => failed,
    setFailures(count) {
      failed = count;
      persist();
    },
  };
}

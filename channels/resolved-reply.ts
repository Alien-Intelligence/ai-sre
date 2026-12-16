// A resolved alert, answered in code.
//
// The session used to receive every resolve, and the runbook told it to drop it: one LLM turn
// per resolve for nothing. A resolve now never reaches the session. The one place it matters is
// a thread the team is already watching: when the alert has a live escalation, this posts
// "resolved" in that thread itself, with no model in the loop.
//
// The escalations belong to slack-sre.ts, a separate process: it holds them in memory and writes
// data/slack-escalations.json (escalation-store.ts). This channel only reads that file, one
// read per resolve, and never writes it, because a write here would be overwritten by the
// next one from slack-sre. It does not stop the nag timer itself for the same reason: the
// resolve is recorded in data/alert-firing.json (alert-firing-state.ts, which this channel
// writes before it answers), and slack-sre's nag loop reads that file and stops nagging an
// escalation whose alert resolved (escalation-nag.ts).
//
// Posting uses the same bot as slack-sre.ts, through the same bounded, single-attempt poster
// (slack-poster.ts).

import type { AlertmanagerAlert } from "./alert-delivery.js";
import type { Escalation, Severity } from "./escalation-store.js";
import type { SlackPoster } from "./slack-poster.js";
import { escapeSlackText } from "./slack-text.js";

/** The Slack thread of a live escalation. */
export interface LiveThread {
  channel: string;
  threadTs: string;
  alertName: string;
  environment: string;
  severity: Severity;
}

export interface ResolvedReplier {
  /** The live escalation thread of this fingerprint, or undefined when there is none. */
  find(fingerprint: string): LiveThread | undefined;
  /** Posts the resolution in the thread. Rejects when it could not be posted. */
  reply(thread: LiveThread, alert: AlertmanagerAlert): Promise<void>;
}

/**
 * A live thread: one that was posted (it has a channel and a ts) and was not superseded by a
 * newer escalation or retired for age. An acknowledged one is still live: the operators who
 * answered are following it, and it is where they expect to read the resolution.
 */
export function findLiveThread(escalations: Map<string, Escalation>, fingerprint: string): LiveThread | undefined {
  const escalation = escalations.get(fingerprint);
  if (escalation === undefined || escalation.superseded) return undefined;
  if (escalation.slackChannel === undefined || escalation.slackThreadTs === undefined) return undefined;
  return {
    channel: escalation.slackChannel,
    threadTs: escalation.slackThreadTs,
    alertName: escalation.alertName,
    environment: escalation.environment,
    severity: escalation.severity,
  };
}

/**
 * When the alert resolved: its endsAt, or the time this resolve was received when the sender gave
 * none (a zero endsAt) or one that is not a date. Always an ISO time in UTC, so nothing the
 * sender wrote reaches the message.
 */
function resolvedAtIso(alert: AlertmanagerAlert, receivedAt: number): string {
  const ended = alert.endsAt && !alert.endsAt.startsWith("0001-") ? Date.parse(alert.endsAt) : Number.NaN;
  return new Date(Number.isFinite(ended) ? ended : receivedAt).toISOString().replace(/\.\d{3}Z$/, "Z");
}

/** The in-thread message: the last post of a resolved escalation's thread, with the time it resolved. */
export function resolvedText(thread: LiveThread, alert: AlertmanagerAlert, receivedAt: number): string {
  return `:white_check_mark: *Resolved*: alert *${escapeSlackText(thread.alertName)}* [${escapeSlackText(thread.environment.toUpperCase())}] resolved at ${resolvedAtIso(alert, receivedAt)} (UTC). ${thread.severity === "critical" ? "Reminders stop while it stays resolved. " : ""}Posted by the alert channel, no investigation was run.`;
}

export interface ResolvedReplierOptions {
  /** Reads the escalations slack-sre.ts persisted. Called once per resolve. */
  loadEscalations: () => Map<string, Escalation>;
  poster: SlackPoster;
  /** Injectable clock: the time a resolve without a usable endsAt is taken to have happened. */
  now?: () => number;
}

export function createResolvedReplier(options: ResolvedReplierOptions): ResolvedReplier {
  const { loadEscalations, poster, now = Date.now } = options;
  return {
    find: (fingerprint) => findLiveThread(loadEscalations(), fingerprint),
    async reply(thread, alert) {
      await poster.post({ channel: thread.channel, thread_ts: thread.threadTs, text: resolvedText(thread, alert, now()) });
    },
  };
}

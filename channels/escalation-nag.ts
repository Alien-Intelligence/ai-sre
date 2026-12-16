// Which escalations the nag loop pokes, and how.
//
// By 2026-10-30 the channel held 42 unanswered escalations, several nagged 17-26 times
// in-thread. An in-thread reply notifies nobody who is not following the thread, so those
// nags were noise only the agent's own context paid for, and they trained everyone to ignore
// the channel the morning prod Postgres went read-only. So:
// - a warning or info escalation is never nagged in its thread; it is listed in the daily
//   digest instead (escalation-digest.ts);
// - a critical one keeps nagging in its thread, and in prod every `broadcastEvery`-th nag is
//   also sent to the channel, so it shows up for people who are not in the thread;
// - a superseded or acknowledged one, a Trivy finding, and one whose alert has resolved, is never
//   nagged.
//
// "Resolved" is known to signoz-webhook.ts, a separate process, not to the nag loop that runs here
// in slack-sre.ts. The webhook never writes the escalation file (slack-sre's next save would
// overwrite it); it records every firing and resolve in data/alert-firing.json
// (alert-firing-state.ts), which it alone writes and this loop only reads. The loop asks that
// state, so the resolve is durable, survives a restart, and cannot be clobbered by either side.

import type { AlertState, FiringLookup } from "./alert-firing-state.js";
import { isTrivyEscalation } from "./escalation-policy.js";
import type { Escalation } from "./escalation-store.js";

export interface NagSettings {
  /** Between nags of a critical prod escalation. */
  prodIntervalMs: number;
  /** Between nags of a critical dev or staging escalation. */
  nonProdIntervalMs: number;
  /** Between nags once the agent has been told `maxAgentNags` times. */
  slackOnlyIntervalMs: number;
  /** After this many nags the agent is no longer told; Slack nags go on at the slower cadence. */
  maxAgentNags: number;
  /** Every this-many-th nag of a critical prod escalation is broadcast to the channel. */
  broadcastEvery: number;
  /** The @-mentions that page every operator. */
  operatorMentions: string;
}

export interface Nag {
  /** The escalation's nag count once this nag is sent. */
  nagCount: number;
  minutesWaiting: number;
  /** The in-thread reminder. */
  text: string;
  /** Also show it in the channel. */
  broadcast: boolean;
  /** Tell the agent (type="escalation_timeout"). */
  notifyAgent: boolean;
  /** The last nag the agent is told about. */
  finalAgentNag: boolean;
}

/** Whether the nag loop follows this escalation at all, whatever its timers say. */
export function isNagged(escalation: Escalation): boolean {
  return (
    escalation.severity === "critical" &&
    !escalation.acknowledged &&
    !escalation.superseded &&
    !isTrivyEscalation(escalation.alertFingerprint)
  );
}

/**
 * The alert state that ended this escalation's firing, or undefined when it did not end.
 *
 * Decided on the run, not on times: the alert's latest delivery is a resolve, and the run that
 * resolve ended began no later than the escalation was last requested (`runBeganAt`, or the run's `startsAt` when the first delivery heard was the resolve), so no newer
 * run exists that the escalation could be about. That holds when the alert resolved while the
 * agent was still triaging, before the escalation was requested. A firing after the resolve
 * starts a new run and the state is "firing" again: the escalation nags as before. So does a
 * spurious resolve (bug 193) once the firing is re-sent (alert-firing-state.ts). A resolve of an
 * older run, heard after a newer one began, is ignored by the state itself. Not known (the
 * fingerprint is absent from the state) is never "resolved": the escalation keeps nagging.
 *
 * An entry written before the resolve time was recorded has no `resolvedAt`; it is read as
 * `lastSeenAt`, as the digest does.
 */
export function resolvedAlertState(escalation: Escalation, firing: FiringLookup): (AlertState & { resolvedAt: number }) | undefined {
  const state = firing(escalation.alertFingerprint);
  if (state === undefined || state.status !== "resolved") return undefined;
  if (Math.min(state.runBeganAt, state.runStartsAtMs) > escalation.lastRequestedAt) return undefined;
  return { ...state, resolvedAt: state.resolvedAt ?? state.lastSeenAt };
}

/** The nag due for `escalation` at `now`, or undefined when none is. Changes nothing. */
export function dueNag(escalation: Escalation, now: number, settings: NagSettings, firing: FiringLookup): Nag | undefined {
  if (!isNagged(escalation)) return undefined;
  if (resolvedAlertState(escalation, firing) !== undefined) return undefined;

  // Once maxAgentNags is reached, only Slack-nag at a slower cadence: the agent's context
  // window is not spent on a team that is offline.
  const agentExhausted = escalation.nagCount >= settings.maxAgentNags;
  const prod = escalation.environment === "prod";
  const interval = agentExhausted ? settings.slackOnlyIntervalMs : prod ? settings.prodIntervalMs : settings.nonProdIntervalMs;
  if (now - escalation.lastNagAt < interval) return undefined;

  const nagCount = escalation.nagCount + 1;
  const minutesWaiting = Math.round((now - escalation.escalatedAt) / (60 * 1000));
  const urgency = prod
    ? `:rotating_light: *STILL WAITING* (${minutesWaiting} min) ${settings.operatorMentions}`
    : `:bell: Reminder (${minutesWaiting} min)`;
  const slackOnlyNote = agentExhausted ? " _(Slack-only nag — agent standing by silently)_" : "";

  return {
    nagCount,
    minutesWaiting,
    text: `${urgency} — alert *${escalation.alertName}* [${escalation.environment.toUpperCase()}] is still unacknowledged. Nag #${nagCount}.${slackOnlyNote}`,
    broadcast: prod && nagCount % settings.broadcastEvery === 0,
    notifyAgent: !agentExhausted,
    finalAgentNag: nagCount === settings.maxAgentNags,
  };
}

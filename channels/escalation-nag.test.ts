// Tests for which escalations the nag loop pokes, and how. Run with: npm test
//
// On 2026-10-30 42 escalations were waiting, several nagged 17-26 times in threads nobody
// followed. Warnings and info are no longer nagged in-thread (the daily digest lists them);
// critical ones still are, and in prod every Nth nag is broadcast to the channel.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createFiringState, loadFiringSnapshot, type FiringLookup } from "./alert-firing-state.js";
import * as firingState from "./alert-firing-state.js";
import { dueNag, isNagged, type NagSettings } from "./escalation-nag.js";
import * as nag from "./escalation-nag.js";
import { createEscalationStore, type Escalation } from "./escalation-store.js";
import { createResolvedReplier } from "./resolved-reply.js";
import type { SlackMessage, SlackPoster } from "./slack-poster.js";

/** The firing state knows nothing of any alert: today's behaviour, nothing resolved. */
const UNKNOWN: FiringLookup = () => undefined;

const MINUTE = 60 * 1000;
const T0 = Date.parse("2026-10-30T08:00:00Z");

const SETTINGS: NagSettings = {
  prodIntervalMs: 10 * MINUTE,
  nonProdIntervalMs: 60 * MINUTE,
  slackOnlyIntervalMs: 120 * MINUTE,
  maxAgentNags: 6,
  broadcastEvery: 3,
  operatorMentions: "<@U1> <@U2>",
};

function escalation(overrides: Partial<Escalation> = {}): Escalation {
  return {
    alertFingerprint: "50dcce6c3a7704e6",
    alertName: "Database Errors",
    severity: "critical",
    environment: "prod",
    slackThreadTs: "1790000001.000100",
    slackChannel: "C0TEAM",
    escalatedAt: T0,
    lastNagAt: T0,
    acknowledged: false,
    acknowledgedBy: undefined,
    nagCount: 0,
    superseded: false,
    earlierThreadTs: [],
    lastRequestedAt: T0,
    ...overrides,
  };
}

test("a critical prod escalation is nagged with mentions once its interval has passed", () => {
  assert.equal(dueNag(escalation(), T0 + 10 * MINUTE - 1, SETTINGS, UNKNOWN), undefined);

  const nag = dueNag(escalation(), T0 + 10 * MINUTE, SETTINGS, UNKNOWN);

  assert.ok(nag);
  assert.equal(nag.nagCount, 1);
  assert.equal(nag.minutesWaiting, 10);
  assert.match(nag.text, /STILL WAITING\* \(10 min\) <@U1> <@U2>/);
  assert.match(nag.text, /Nag #1\./);
  assert.equal(nag.broadcast, false);
  assert.equal(nag.notifyAgent, true);
  assert.equal(nag.finalAgentNag, false);
});

test("every third nag of a critical prod escalation is broadcast to the channel", () => {
  const broadcasts = [0, 1, 2, 3, 4, 5, 6, 7, 8].map(
    (nagCount) => dueNag(escalation({ nagCount, lastNagAt: T0 - 1000 * MINUTE }), T0, SETTINGS, UNKNOWN)?.broadcast
  );
  assert.deepEqual(broadcasts, [false, false, true, false, false, true, false, false, true]);
});

test("warning and info escalations are never nagged in their thread", () => {
  for (const severity of ["warning", "info"] as const) {
    const waiting = escalation({ severity, lastNagAt: T0 - 48 * 60 * MINUTE });
    assert.equal(isNagged(waiting), false, severity);
    assert.equal(dueNag(waiting, T0, SETTINGS, UNKNOWN), undefined, severity);
  }
});

test("superseded, acknowledged and Trivy escalations are never nagged", () => {
  const overdue = { lastNagAt: T0 - 48 * 60 * MINUTE };
  for (const overrides of [{ superseded: true }, { acknowledged: true }, { alertFingerprint: "trivy-secret-abc" }]) {
    assert.equal(dueNag(escalation({ ...overrides, ...overdue }), T0, SETTINGS, UNKNOWN), undefined, JSON.stringify(overrides));
  }
});

test("dev and staging critical escalations nag hourly, without mentions or broadcasts", () => {
  for (const environment of ["dev", "staging"]) {
    assert.equal(dueNag(escalation({ environment }), T0 + 59 * MINUTE, SETTINGS, UNKNOWN), undefined, environment);
    const nag = dueNag(escalation({ environment, nagCount: 2 }), T0 + 60 * MINUTE, SETTINGS, UNKNOWN);
    assert.ok(nag, environment);
    assert.doesNotMatch(nag.text, /<@U1>/);
    assert.equal(nag.broadcast, false);
  }
});

test("past the agent's nag budget the agent is no longer told, and Slack nags slow down", () => {
  const atBudget = dueNag(escalation({ nagCount: 5 }), T0 + 10 * MINUTE, SETTINGS, UNKNOWN);
  assert.equal(atBudget?.finalAgentNag, true);
  assert.equal(atBudget?.notifyAgent, true);

  const exhausted = escalation({ nagCount: 6 });
  assert.equal(dueNag(exhausted, T0 + 119 * MINUTE, SETTINGS, UNKNOWN), undefined);
  const slow = dueNag(exhausted, T0 + 120 * MINUTE, SETTINGS, UNKNOWN);
  assert.equal(slow?.notifyAgent, false);
  assert.match(slow?.text ?? "", /Slack-only nag/);
});

test("dueNag changes nothing on the escalation", () => {
  const waiting = escalation();
  const before = structuredClone(waiting);
  dueNag(waiting, T0 + 60 * MINUTE, SETTINGS, UNKNOWN);
  assert.deepEqual(waiting, before);
});

// Bug 207: SLI burning (worker_job, prod, critical) escalated 2026-12-15 20:49Z, its resolve was
// answered in the thread at 21:13Z, and the escalation kept nagging (broadcast included) until a
// human replied: the resolve was handled in signoz-webhook.ts, the nag loop lives in slack-sre.ts,
// and the webhook cannot write the escalation file without being overwritten by slack-sre's next save.
// The resolve is in data/alert-firing.json, which the webhook alone writes and the nag loop reads.

const FINGERPRINT = "6ad6e5306db39760";
const FIRED_AT = Date.parse("2026-12-15T20:49:00Z");
// Past its nag budget (14 nags), the escalation is Slack-nagged every 2 h: this is past one interval
const SLACK_ONLY_DUE = 121 * MINUTE;
const RESOLVED_AT = Date.parse("2026-12-15T21:13:15Z");

function sandbox(): { escalationsPath: string; firingPath: string } {
  const dir = mkdtempSync(join(tmpdir(), "sre-nag-"));
  return { escalationsPath: join(dir, "slack-escalations.json"), firingPath: join(dir, "alert-firing.json") };
}

/** What signoz-webhook.ts does with every delivery (alert-delivery.ts): observe, then flush at once. */
function webhookHears(firingPath: string, status: "firing" | "resolved", startsAt: string, at: number): void {
  const state = createFiringState({ path: firingPath, now: () => at, log: () => {} });
  state.observe({ fingerprint: FINGERPRINT, status, startsAt });
  state.flush();
}

const critical = (): Escalation =>
  escalation({ alertFingerprint: FINGERPRINT, alertName: "SLI burning: worker_job", escalatedAt: FIRED_AT, lastRequestedAt: FIRED_AT, lastNagAt: FIRED_AT, nagCount: 14 });

/** What slack-sre.ts's nag sweep does: read the firing state afresh, ask dueNag. */
function nagDueAt(path: string, esc: Escalation, now: number) {
  return dueNag(esc, now, SETTINGS, loadFiringSnapshot({ path, now: () => now, log: () => {} }));
}

test("a resolve the webhook heard stops the nags, the broadcast one included", () => {
  const { firingPath } = sandbox();
  const esc = critical();
  webhookHears(firingPath, "firing", "2026-12-15T20:48:00Z", FIRED_AT);
  const dueAt = esc.lastNagAt + SLACK_ONLY_DUE;
  assert.ok(nagDueAt(firingPath, esc, dueAt), "still firing: nagged");

  webhookHears(firingPath, "resolved", "2026-12-15T20:48:00Z", RESOLVED_AT);

  assert.equal(nagDueAt(firingPath, { ...esc, nagCount: 14 }, RESOLVED_AT + SLACK_ONLY_DUE), undefined);
  assert.equal(nagDueAt(firingPath, { ...esc, nagCount: 14 }, RESOLVED_AT + 3 * 24 * 60 * MINUTE), undefined);
  assert.equal(nagDueAt(firingPath, { ...esc, nagCount: 14, lastNagAt: 0 }, RESOLVED_AT + 60 * MINUTE), undefined);
});

test("cross-process: the webhook's resolve survives slack-sre's own saves of the escalation file", () => {
  const { escalationsPath, firingPath } = sandbox();
  const slackSre = createEscalationStore({ path: escalationsPath, now: () => RESOLVED_AT });
  const inMemory = new Map([[FINGERPRINT, critical()]]);
  slackSre.save(inMemory);
  webhookHears(firingPath, "firing", "2026-12-15T20:48:00Z", FIRED_AT);

  webhookHears(firingPath, "resolved", "2026-12-15T20:48:00Z", RESOLVED_AT);
  // slack-sre nags other things and saves its map, then restarts and reloads it
  slackSre.save(inMemory);
  const restarted = createEscalationStore({ path: escalationsPath, now: () => RESOLVED_AT }).load();

  const reloaded = restarted.get(FINGERPRINT);
  assert.ok(reloaded);
  assert.equal(reloaded.acknowledged, false);
  assert.equal(reloaded.superseded, false);
  assert.equal(nagDueAt(firingPath, reloaded, RESOLVED_AT + 24 * 60 * MINUTE), undefined);
  assert.equal(nag.resolvedAlertState(reloaded, loadFiringSnapshot({ path: firingPath, now: () => RESOLVED_AT, log: () => {} }))?.resolvedAt, RESOLVED_AT);
});

test("a re-fire after the resolve is a new firing: the escalation nags again", () => {
  const { firingPath } = sandbox();
  const esc = critical();
  webhookHears(firingPath, "firing", "2026-12-15T20:48:00Z", FIRED_AT);
  webhookHears(firingPath, "resolved", "2026-12-15T20:48:00Z", RESOLVED_AT);
  const refiredAt = RESOLVED_AT + 2 * 60 * MINUTE;
  assert.equal(nagDueAt(firingPath, esc, refiredAt - 1), undefined);

  webhookHears(firingPath, "firing", "2026-12-15T23:14:00Z", refiredAt);

  assert.ok(nagDueAt(firingPath, esc, refiredAt + SLACK_ONLY_DUE));
});

test("an alert that resolved while the agent was still triaging does not nag once escalated", () => {
  const { firingPath } = sandbox();
  webhookHears(firingPath, "firing", "2026-12-15T20:48:00Z", FIRED_AT);
  webhookHears(firingPath, "resolved", "2026-12-15T20:48:00Z", FIRED_AT + 5 * MINUTE);
  const escalatedAfter = { ...critical(), escalatedAt: FIRED_AT + 12 * MINUTE, lastRequestedAt: FIRED_AT + 12 * MINUTE, lastNagAt: FIRED_AT + 12 * MINUTE };

  assert.equal(nagDueAt(firingPath, escalatedAfter, FIRED_AT + 12 * MINUTE + SLACK_ONLY_DUE), undefined);
});

test("the live case: 6ad6e530 (requested 20:49:21Z, run began 20:43Z, resolved 21:13:15Z) stops", () => {
  const live: FiringLookup = () => ({
    fingerprint: FINGERPRINT,
    status: "resolved",
    startsAtMs: 1797367380000,
    runStartsAtMs: 1797367380000,
    runBeganAt: 1797367395359,
    accepted: true,
    lastSeenAt: 1797369195134,
    resolvedAt: 1797369195134,
  });
  const esc = { ...critical(), lastRequestedAt: 1797367761694, lastNagAt: Date.parse("2026-12-16T13:50:00Z"), nagCount: 14 };

  assert.equal(dueNag(esc, Date.parse("2026-12-16T15:50:00Z"), SETTINGS, live), undefined);
});

test("a resolve re-sent after a spurious resolve keeps the escalation nagging", () => {
  const { firingPath } = sandbox();
  const esc = critical();
  webhookHears(firingPath, "firing", "2026-12-15T20:48:00Z", FIRED_AT);
  webhookHears(firingPath, "resolved", "2026-12-15T20:48:00Z", RESOLVED_AT);
  assert.equal(nagDueAt(firingPath, esc, RESOLVED_AT + SLACK_ONLY_DUE), undefined);

  webhookHears(firingPath, "firing", "2026-12-15T20:48:00Z", RESOLVED_AT + 60 * MINUTE);

  assert.ok(nagDueAt(firingPath, esc, RESOLVED_AT + 60 * MINUTE + SLACK_ONLY_DUE));
});

test("a resolve heard with no firing before it stops the nags, and an entry without resolvedAt reads as lastSeenAt", () => {
  const { firingPath } = sandbox();
  webhookHears(firingPath, "resolved", "2026-12-15T20:48:00Z", RESOLVED_AT);
  assert.equal(nagDueAt(firingPath, critical(), RESOLVED_AT + SLACK_ONLY_DUE), undefined);

  const legacy: FiringLookup = () => ({ fingerprint: FINGERPRINT, status: "resolved", startsAtMs: FIRED_AT, runStartsAtMs: FIRED_AT, runBeganAt: FIRED_AT, accepted: true, lastSeenAt: RESOLVED_AT });
  assert.equal(dueNag(critical(), RESOLVED_AT + SLACK_ONLY_DUE, SETTINGS, legacy), undefined);
  assert.equal(nag.resolvedAlertState(critical(), legacy)?.resolvedAt, RESOLVED_AT);
});

test("a corrupt alert-firing.json is logged once, not every sweep, and the nags go on", () => {
  const { firingPath } = sandbox();
  writeFileSync(firingPath, "{not json");
  const logs: string[] = [];
  const read = firingState.createFiringReader({ path: firingPath, now: () => FIRED_AT, log: (line) => logs.push(line) });

  for (let sweep = 0; sweep < 5; sweep++) {
    assert.ok(dueNag(critical(), FIRED_AT + SLACK_ONLY_DUE, SETTINGS, read()), "still nagged");
  }
  assert.equal(logs.length, 1);

  writeFileSync(firingPath, '{"other": 1}');
  read();
  read();
  assert.equal(logs.length, 2, "a different failure is logged once more");
});

test("a fingerprint the firing state does not know keeps nagging, and a missing file is not a resolve", () => {
  const { firingPath } = sandbox();
  assert.ok(nagDueAt(firingPath, critical(), FIRED_AT + SLACK_ONLY_DUE));
  webhookHears(firingPath, "firing", "2026-12-15T20:48:00Z", FIRED_AT);
  assert.ok(nagDueAt(firingPath, { ...critical(), alertFingerprint: "other" }, FIRED_AT + SLACK_ONLY_DUE));
});

test("acknowledged and superseded escalations stay un-nagged whatever the firing state says", () => {
  const { firingPath } = sandbox();
  webhookHears(firingPath, "firing", "2026-12-15T20:48:00Z", FIRED_AT);
  for (const overrides of [{ acknowledged: true }, { superseded: true }]) {
    assert.equal(nagDueAt(firingPath, { ...critical(), ...overrides }, FIRED_AT + SLACK_ONLY_DUE), undefined);
  }
});

test("a record persisted by 0.18.0 (hand-written, no new field) loads unchanged", () => {
  const { escalationsPath } = sandbox();
  writeFileSync(
    escalationsPath,
    JSON.stringify([
      {
        alertFingerprint: "6ad6e5306db39760",
        alertName: "SLI burning: worker_job",
        severity: "critical",
        environment: "prod",
        slackThreadTs: "1797367761.000100",
        slackChannel: "C0SRE",
        escalatedAt: 1797367761694,
        lastNagAt: 1797429000000,
        acknowledged: false,
        nagCount: 14,
        superseded: false,
        earlierThreadTs: [],
        lastRequestedAt: 1797367761694,
      },
    ])
  );

  const loaded = createEscalationStore({ path: escalationsPath, now: () => 1797429000000 }).load().get("6ad6e5306db39760");

  assert.deepEqual(loaded, {
    alertFingerprint: "6ad6e5306db39760",
    alertName: "SLI burning: worker_job",
    severity: "critical",
    environment: "prod",
    slackThreadTs: "1797367761.000100",
    slackChannel: "C0SRE",
    escalatedAt: 1797367761694,
    lastNagAt: 1797429000000,
    acknowledged: false,
    acknowledgedBy: undefined,
    nagCount: 14,
    superseded: false,
    earlierThreadTs: [],
    lastRequestedAt: 1797367761694,
  });
});

test("an escalation resolved before the deploy stops nagging from the firing state already on disk", () => {
  const { firingPath } = sandbox();
  webhookHears(firingPath, "firing", "2026-12-15T20:48:00Z", FIRED_AT);
  webhookHears(firingPath, "resolved", "2026-12-15T20:48:00Z", RESOLVED_AT);
  const lastNag = Date.parse("2026-12-16T13:50:00Z");
  const esc = { ...critical(), lastNagAt: lastNag };

  assert.equal(nagDueAt(firingPath, esc, lastNag + SLACK_ONLY_DUE), undefined);
});

test("the resolved reply says when the alert resolved", async () => {
  const posted: SlackMessage[] = [];
  const poster: SlackPoster = { post: async (m) => (posted.push(m), "1"), findRecent: async () => undefined };
  const replier = createResolvedReplier({ loadEscalations: () => new Map([[FINGERPRINT, critical()]]), poster, now: () => RESOLVED_AT });
  const thread = replier.find(FINGERPRINT);
  assert.ok(thread);

  await replier.reply(thread, { status: "resolved", labels: {}, annotations: {}, startsAt: "2026-12-15T20:48:00Z", endsAt: "2026-12-15T21:10:00Z", fingerprint: FINGERPRINT });
  await replier.reply(thread, { status: "resolved", labels: {}, annotations: {}, startsAt: "2026-12-15T20:48:00Z", endsAt: "0001-01-01T00:00:00Z", fingerprint: FINGERPRINT });

  assert.match(posted[0].text, /resolved at 2026-12-15T21:10:00Z/);
  assert.match(posted[1].text, /resolved at 2026-12-15T21:13:15Z/, "no endsAt: the time the resolve was received");
});

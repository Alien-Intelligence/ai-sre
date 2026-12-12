// Tests for the daily digest of unacknowledged escalations. Run with: npm test
//
// Warnings are no longer nagged in their threads; this digest is their reminder. It must
// list only what is still waiting, never mention anyone, and go out once a day across the
// nightly restart.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { isDailySlotDue, parseHourUtc } from "./daily-slot.js";
import { buildEscalationDigest, createDigestClock, waitingEscalations } from "./escalation-digest.js";
import { RESOLVED_QUIET_MS, type AlertState, type FiringLookup } from "./alert-firing-state.js";
import type { Escalation } from "./escalation-store.js";

const HOUR = 60 * 60 * 1000;
const NOW = Date.parse("2026-10-31T07:00:00Z");
const link = (channel: string, ts: string) => `https://alien.slack.com/archives/${channel}/p${ts.replace(".", "")}`;

function escalation(overrides: Partial<Escalation> = {}): Escalation {
  return {
    alertFingerprint: "7f100f271c9afa3b",
    alertName: "Postgres Disk Above 85%",
    severity: "warning",
    environment: "prod",
    slackThreadTs: "1790000001.000100",
    slackChannel: "C0TEAM",
    escalatedAt: NOW - 27 * HOUR,
    lastNagAt: NOW - 27 * HOUR,
    acknowledged: false,
    acknowledgedBy: undefined,
    nagCount: 0,
    superseded: false,
    earlierThreadTs: [],
    lastRequestedAt: NOW - 27 * HOUR,
    ...overrides,
  };
}

test("the digest lists what is waiting, critical first then oldest first, each with its thread", () => {
  const text = buildEscalationDigest(
    [
      escalation({ alertFingerprint: "w-young", alertName: "Slow DB Queries", escalatedAt: NOW - 3 * HOUR }),
      escalation({ alertFingerprint: "w-old", alertName: "ArgoCD App Degraded", escalatedAt: NOW - 72 * HOUR }),
      escalation({ alertFingerprint: "c", alertName: "Database Errors", severity: "critical", escalatedAt: NOW - 2 * HOUR, slackThreadTs: "1790000009.000100" }),
    ],
    NOW,
    link
  );

  assert.ok(text);
  const lines = text.split("\n");
  assert.match(lines[0], /Unacknowledged escalations\* — 2026-10-31/);
  assert.match(lines[1], /^3 waiting/);
  const items = lines.filter((l) => l.startsWith("•"));
  assert.match(items[0], /Database Errors.*critical, waiting 2 h <https:\/\/alien\.slack\.com\/archives\/C0TEAM\/p1790000009000100\|thread>/);
  assert.match(items[1], /ArgoCD App Degraded.*warning, waiting 3 d/);
  assert.match(items[2], /Slow DB Queries.*waiting 3 h/);
});

test("acknowledged, superseded and Trivy escalations are left out, and nothing waiting posts nothing", () => {
  const done = [
    escalation({ alertFingerprint: "a", acknowledged: true }),
    escalation({ alertFingerprint: "b", superseded: true }),
    escalation({ alertFingerprint: "trivy-secret-1" }),
  ];
  assert.deepEqual(waitingEscalations(done, { now: NOW }), []);
  assert.equal(buildEscalationDigest(done, NOW, link), undefined);
});

test("the digest never mentions anyone, whatever the alert names say", () => {
  const text = buildEscalationDigest([escalation({ alertName: "<!channel> <@U054PDMV69X> pwn" })], NOW, link);
  assert.ok(text);
  assert.doesNotMatch(text, /<!channel>|<@U/);
  assert.match(text, /&lt;!channel&gt;/);
});

test("a long list is capped and the rest counted", () => {
  const many = Array.from({ length: 25 }, (_, i) => escalation({ alertFingerprint: `fp-${i}`, escalatedAt: NOW - (i + 1) * HOUR }));
  const text = buildEscalationDigest(many, NOW, link) ?? "";
  assert.equal(text.split("\n").filter((l) => l.startsWith("• ") && !l.includes("more")).length, 20);
  assert.match(text, /… and 5 more/);
});

test("the daily slot is due once its hour has come and nothing went out since", () => {
  const slot = Date.parse("2026-10-31T07:00:00Z");
  assert.equal(isDailySlotDue(0, slot - 1, 7), false, "before the hour");
  assert.equal(isDailySlotDue(0, slot, 7), true);
  assert.equal(isDailySlotDue(slot - 1, slot + HOUR, 7), true, "yesterday's run");
  assert.equal(isDailySlotDue(slot, slot + HOUR, 7), false, "already out today");
});

test("the digest hour must be an integer from 0 to 23", () => {
  assert.equal(parseHourUtc("ESCALATION_DIGEST_HOUR_UTC", "0"), 0);
  assert.equal(parseHourUtc("ESCALATION_DIGEST_HOUR_UTC", "23"), 23);
  for (const raw of ["", " ", "24", "-1", "7.5", "7am"]) {
    assert.throws(() => parseHourUtc("ESCALATION_DIGEST_HOUR_UTC", raw), /ESCALATION_DIGEST_HOUR_UTC must be an integer hour/, raw);
  }
});

test("the digest clock survives a restart, and a missing or corrupt file counts as never posted", () => {
  const dir = mkdtempSync(join(tmpdir(), "sre-digest-"));
  const path = join(dir, "slack-escalation-digest.json");

  assert.equal(createDigestClock(path).lastPostedAt(), 0);
  createDigestClock(path).markPosted(NOW);
  assert.equal(createDigestClock(path).lastPostedAt(), NOW);
  assert.deepEqual(JSON.parse(readFileSync(path, "utf8")), { lastPostedAt: NOW, failures: 0 });

  writeFileSync(path, "{ not json", "utf8");
  assert.equal(createDigestClock(path).lastPostedAt(), 0);
  writeFileSync(path, '{"lastPostedAt":"yesterday"}', "utf8");
  assert.equal(createDigestClock(path).lastPostedAt(), 0);
});

test("a digest clock names its digest in what it logs, so two clocks can be told apart", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "sre-digest-"));
  const path = join(dir, "slack-kedb-digest.json");
  writeFileSync(path, "{ not json", "utf8");
  const logged = t.mock.method(console, "error", () => undefined);

  createDigestClock(path, "kedb-digest").lastPostedAt();
  createDigestClock(path).lastPostedAt();

  const lines = logged.mock.calls.map((call) => String(call.arguments[0]));
  assert.match(lines[0] ?? "", /^\[kedb-digest\] /);
  assert.match(lines[1] ?? "", /^\[escalation-digest\] /);
});

test("the failure count is kept with the clock across a restart, reset by a post, and absent in an older file means zero", () => {
  const dir = mkdtempSync(join(tmpdir(), "sre-digest-"));
  const path = join(dir, "slack-kedb-digest.json");
  const clock = createDigestClock(path, "kedb-digest");
  clock.setFailures(2);
  assert.equal(createDigestClock(path, "kedb-digest").failures(), 2);
  assert.equal(createDigestClock(path, "kedb-digest").lastPostedAt(), 0);
  clock.markPosted(NOW);
  assert.equal(createDigestClock(path, "kedb-digest").failures(), 0);

  writeFileSync(path, JSON.stringify({ lastPostedAt: NOW }), "utf8");
  assert.equal(createDigestClock(path).failures(), 0);
  assert.equal(createDigestClock(path).lastPostedAt(), NOW);
});

// -- Bug 192: a retired escalation whose alert still fires stays in front of a human ----------

const firingAt = (lastSeenAt: number): AlertState => ({ fingerprint: "ed37c0a3bfd736d3", status: "firing", startsAtMs: NOW - 5 * 24 * HOUR, runStartsAtMs: NOW - 5 * 24 * HOUR, runBeganAt: NOW - 5 * 24 * HOUR, accepted: true, lastSeenAt });
const resolvedAgo = (ms: number): AlertState => ({ fingerprint: "ed37c0a3bfd736d3", status: "resolved", startsAtMs: NOW - 5 * 24 * HOUR, runStartsAtMs: NOW - 5 * 24 * HOUR, runBeganAt: NOW - 5 * 24 * HOUR, accepted: true, lastSeenAt: NOW - ms, resolvedAt: NOW - ms });
const resolvedState = resolvedAgo(HOUR);
const lookupOf =
  (state: AlertState | undefined): FiringLookup =>
  () =>
    state;

/** The 2026-12-07 shape: an info escalation of a journey alert, retired by the 12-11 restart. */
const JOURNEY = { alertFingerprint: "ed37c0a3bfd736d3", alertName: "Journey failing: contract.backend.account", severity: "info" as const, escalatedAt: NOW - 2 * 24 * HOUR, superseded: true };

test("a retired escalation whose alert still fires is listed, flagged as still firing, with its age", () => {
  const text = buildEscalationDigest([escalation(JOURNEY)], NOW, link, { firing: lookupOf(firingAt(NOW - 3 * HOUR)) });

  assert.ok(text);
  const item = text.split("\n").find((l) => l.startsWith("• ")) ?? "";
  assert.match(item, /Journey failing: contract\.backend\.account/);
  assert.match(item, /waiting 2 d/);
  assert.match(item, /STILL FIRING\* \(last heard 3 h ago\)/);
  assert.match(item, /retired from reminders/);
});

test("a retired escalation whose alert resolved, or is not known, is not listed", () => {
  assert.equal(buildEscalationDigest([escalation(JOURNEY)], NOW, link, { firing: lookupOf(resolvedState) }), undefined);
  assert.equal(buildEscalationDigest([escalation(JOURNEY)], NOW, link, { firing: lookupOf(undefined) }), undefined);
  assert.equal(buildEscalationDigest([escalation(JOURNEY)], NOW, link), undefined);
});

test("an acknowledged escalation is not listed, still firing or not", () => {
  const acked = escalation({ ...JOURNEY, acknowledged: true });
  assert.equal(buildEscalationDigest([acked], NOW, link, { firing: lookupOf(firingAt(NOW - HOUR)) }), undefined);
  assert.equal(buildEscalationDigest([escalation({ ...JOURNEY, superseded: false, acknowledged: true })], NOW, link, { firing: lookupOf(firingAt(NOW - HOUR)) }), undefined);
});

test("a live escalation is flagged when its alert fires, and listed as resolved-not-confirmed right after a resolve", () => {
  const live = escalation({ ...JOURNEY, superseded: false });
  const firing = buildEscalationDigest([live], NOW, link, { firing: lookupOf(firingAt(NOW - HOUR)) }) ?? "";
  assert.match(firing, /STILL FIRING\* \(last heard 1 h ago\)/);
  assert.doesNotMatch(firing, /retired from reminders/);

  const spurious = buildEscalationDigest([live], NOW, link, { firing: lookupOf(resolvedAgo(HOUR)) }) ?? "";
  assert.match(spurious, /resolved 1 h ago \(not yet confirmed: a resolve can be spurious\)/, "a spurious resolve must not hide an answer nobody gave");
  assert.match(buildEscalationDigest([live], NOW, link, { firing: lookupOf(undefined) }) ?? "", /waiting 2 d/, "unknown is not resolved: listed as before");
});

test("a live escalation leaves the digest once its resolve came after it and held for the quiet period, not before", () => {
  const live = escalation({ ...JOURNEY, superseded: false, escalatedAt: NOW - 3 * 24 * HOUR });

  assert.equal(buildEscalationDigest([live], NOW, link, { firing: lookupOf(resolvedAgo(RESOLVED_QUIET_MS - 1)) })?.includes("resolved"), true, "just inside the quiet period");
  assert.equal(buildEscalationDigest([live], NOW, link, { firing: lookupOf(resolvedAgo(RESOLVED_QUIET_MS)) }), undefined, "the resolve held, so it was real");
  // A resolve that predates the escalation says nothing about the alert the escalation is about
  const older = escalation({ ...JOURNEY, superseded: false, escalatedAt: NOW - HOUR });
  assert.ok(buildEscalationDigest([older], NOW, link, { firing: lookupOf(resolvedAgo(2 * RESOLVED_QUIET_MS)) }));
});

test("a Trivy escalation stays out even when its fingerprint fires", () => {
  const trivy = escalation({ ...JOURNEY, alertFingerprint: "trivy-secret-1" });
  assert.deepEqual(waitingEscalations([trivy], { firing: lookupOf(firingAt(NOW - HOUR)), now: NOW }), []);
});

// -- Bug 192 (c): pushed to the agent, never logged ---------------------------------------------

const MISSED = { fingerprint: "ed37c0a3bfd736d3", alertName: "Journey failing: contract.backend.account", pushedAt: NOW - 4 * 24 * HOUR };

test("pushed-but-never-logged alerts are listed with their age, still-firing ones flagged, even with no escalation waiting", () => {
  const text = buildEscalationDigest([], NOW, link, { firing: lookupOf(firingAt(NOW - HOUR)), unrecorded: { alerts: [MISSED] } });

  assert.ok(text);
  assert.match(text, /Pushed to the agent and never logged as an incident\* — 1/);
  assert.match(text, /• \*Journey failing: contract\.backend\.account\* pushed 4 d ago, \*STILL FIRING\*/);
  assert.doesNotMatch(text, /waiting for an answer/);
});

test("a resolved one says so, and nothing unrecorded plus nothing waiting posts nothing", () => {
  assert.match(buildEscalationDigest([], NOW, link, { firing: lookupOf(resolvedState), unrecorded: { alerts: [MISSED] } }) ?? "", /pushed 4 d ago, resolved 1 h ago/);
  assert.equal(buildEscalationDigest([], NOW, link, { unrecorded: { alerts: [] } }), undefined);
});

test("a sweep that could not run is said in the digest, never taken for a clean one", () => {
  const text = buildEscalationDigest([], NOW, link, { unrecorded: { error: "could not check which pushed alerts were logged: boom <!channel>" } });

  assert.ok(text);
  assert.match(text, /Could not check whether every pushed alert was logged/);
  assert.doesNotMatch(text, /<!channel>/);
});

test("one noisy alert is one line with its count, first and last push, so it cannot push others past the cap", () => {
  const noisy = Array.from({ length: 7 }, (_, i) => ({ fingerprint: "pod-oom", alertName: "Pod OOM Risk", pushedAt: NOW - (7 - i) * 6 * HOUR }));
  const others = Array.from({ length: 19 }, (_, i) => ({ fingerprint: `fp-${i}`, alertName: `Alert ${i}`, pushedAt: NOW - (i + 1) * HOUR }));

  const text = buildEscalationDigest([], NOW, link, { unrecorded: { alerts: [...noisy, ...others] } }) ?? "";

  assert.match(text, /— 20 alerts\./);
  assert.equal(text.split("\n").filter((l) => l.includes("Pod OOM Risk")).length, 1);
  assert.match(text, /\*Pod OOM Risk\* pushed 7 times, first 42 h ago, last 6 h ago/);
  assert.equal(text.split("\n").filter((l) => l.startsWith("• ")).length, 20, "all 20 alerts fit");
});

test("an unlogged alert resolved over the quiet period ago is counted, not listed; a recent resolve is listed", () => {
  const text = buildEscalationDigest([], NOW, link, { firing: lookupOf(resolvedAgo(RESOLVED_QUIET_MS)), unrecorded: { alerts: [MISSED] } });
  assert.equal(text, undefined, "nothing a human can still act on");

  const both = buildEscalationDigest([], NOW, link, {
    firing: (fp) => (fp === MISSED.fingerprint ? resolvedAgo(RESOLVED_QUIET_MS) : undefined),
    unrecorded: { alerts: [MISSED, { fingerprint: "recent", alertName: "Recent", pushedAt: NOW - 3 * HOUR }] },
  }) ?? "";
  assert.match(both, /Recent\* pushed 3 h ago/);
  assert.match(both, /1 more resolved over 26 h ago, not listed/);
  assert.doesNotMatch(both, /Journey failing/);
});

test("unreadable payload files are reported beside the real results, named and escaped", () => {
  const text = buildEscalationDigest([], NOW, link, { unrecorded: { alerts: [MISSED], problems: ["broken-fp/1796666296597-000-firing.json: Unexpected token <!channel>"] } }) ?? "";

  assert.match(text, /Journey failing/);
  assert.match(text, /1 retained payload file\(s\) could not be read/);
  assert.doesNotMatch(text, /<!channel>/);
});

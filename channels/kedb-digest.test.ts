// Tests for the weekly KEDB digest (plan §6, "Weekly digest"). Run with: npm test
//
// The numbers come from `incidents.sh kedb-stats --json`; this module turns them into one
// message, runs it in a weekly slot that survives the nightly restart, and fails loudly when the
// numbers cannot be had. Nothing in the message may mention anyone.

import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { isWeeklySlotDue } from "./daily-slot.js";
import { createDigestClock, type DigestClock } from "./escalation-digest.js";
import {
  buildKedbDigest,
  createKedbDigest,
  fetchKedbStats,
  KEDB_DIGEST_MAX_STATS_FAILURES,
  kedbDigestPaths,
  parseKedbStats,
  type KedbStats,
} from "./kedb-digest.js";
import { startGuardedInterval } from "./guarded-interval.js";
import { SlackPostRejected } from "./slack-poster.js";

const HOUR = 60 * 60 * 1000;
const DAY = 24 * HOUR;
// Monday 2026-12-14 08:00 UTC
const MONDAY_SLOT = Date.parse("2026-12-14T08:00:00Z");

function stats(overrides: Partial<KedbStats> = {}): KedbStats {
  return {
    window_days: 7,
    since: "2026-12-07T08:00:00Z",
    alerts: 42,
    exact: 31,
    family: 4,
    none: 7,
    lookup_unavailable: 0,
    unreported: 0,
    match_rate: 0.7381,
    predictions: { checked: 31, right: 29, precision: 0.9355, refired_real: 1 },
    escalations_avoided: {
      entries: [
        { entry_id: "tenant-inactive/test", matched_fires: 12, actual_escalations: 0, baseline_fires: 12, baseline_escalations: 5, expected: 5, avoided: 5 },
        { entry_id: "falco/delete-or-rename-shell-history", matched_fires: 4, actual_escalations: 0, baseline_fires: 4, baseline_escalations: 4, expected: 4, avoided: 4 },
      ],
      skipped: [],
      total: 9,
    },
    wrong: [{ entry_id: "scaleway-redis/_family", kedb_rev: "abc1234", mispredictions: 2, incident_ids: [11, 12], open_proposal: "KB-7" }],
    stale: [],
    stale_days: 30,
    uncovered_min_fires: 3,
    loop: { proposed: 3, applied: 2, rejected: 0, expired: 0, pending: [{ id: "KB-8", entry_id: "x/y", age_days: 2 }], median_hours_to_approval: 3.5 },
    uncovered: [{ alert_name: "Slow DB Queries", location: "data-cluster-biorxiv", fires: 5 }],
    unavailable: { kedb: null, avoided: null, stale: null, loop: null },
    ...overrides,
  };
}

test("the digest says what the plan's example says: alerts, matched, predictions, avoided, wrong, loop, no entry yet", () => {
  const text = buildKedbDigest(stats(), MONDAY_SLOT);
  assert.ok(text !== undefined);
  const lines = text.split("\n");
  assert.equal(lines[0], ":books: *KEDB weekly* — 2026-12-14: 42 alerts, 31 matched (74%), predictions right 29/31 (94%)");
  assert.ok(lines.includes("Escalations avoided ≈ 9 (tenant-inactive/test 5, falco/delete-or-rename-shell-history 4)"), text);
  assert.ok(lines.includes("Wrong: scaleway-redis/_family ×2 → review proposed (KB-7)"), text);
  assert.ok(lines.includes("Loop: 3 proposed, 2 applied, 1 pending (KB-8, 2d)"), text);
  assert.ok(lines.includes('No entry yet (fired ≥3×): "Slow DB Queries" on data-cluster-biorxiv (5×)'), text);
});

test("a quiet week with nothing wrong is short: no wrong, stale or uncovered lines", () => {
  const text = buildKedbDigest(stats({ wrong: [], uncovered: [], stale: [], loop: { proposed: 0, applied: 0, rejected: 0, expired: 0, pending: [], median_hours_to_approval: null } }), MONDAY_SLOT);
  assert.ok(text !== undefined);
  assert.doesNotMatch(text, /Wrong|Stale|No entry yet/);
  assert.match(text, /Loop: 0 proposed/);
});

test("an empty window posts nothing: no rate to report", () => {
  assert.equal(buildKedbDigest(stats({ alerts: 0, exact: 0, family: 0, none: 0, match_rate: null, predictions: { checked: 0, right: 0, precision: null, refired_real: 0 } }), MONDAY_SLOT), undefined);
});

test("alerts logged without KEDB fields are said, since they cannot count as matched", () => {
  const text = buildKedbDigest(stats({ unreported: 3 }), MONDAY_SLOT);
  assert.match(text ?? "", /3 logged without KEDB fields, counted as unmatched/);
});

test("alerts that arrived while the KEDB could not be consulted are said too", () => {
  const text = buildKedbDigest(stats({ lookup_unavailable: 2 }), MONDAY_SLOT);
  assert.match(text ?? "", /2 arrived while the KEDB could not be consulted, counted as unmatched/);
  assert.doesNotMatch(buildKedbDigest(stats(), MONDAY_SLOT) ?? "", /could not be consulted/);
});

test("no predictions to judge shows n/a, not 0%", () => {
  const text = buildKedbDigest(stats({ exact: 0, match_rate: 0, predictions: { checked: 0, right: 0, precision: null, refired_real: 0 } }), MONDAY_SLOT);
  assert.match(text ?? "", /predictions right n\/a/);
});

test("a regression is shown with its sign, and metrics that could not be computed are said", () => {
  const text = buildKedbDigest(
    stats({
      escalations_avoided: { entries: [{ entry_id: "a/b", matched_fires: 8, actual_escalations: 5, baseline_fires: 4, baseline_escalations: 2, expected: 4, avoided: -1 }], skipped: [], total: -1 },
      stale: ["old/unused"],
    }),
    MONDAY_SLOT,
  );
  assert.match(text ?? "", /Escalations avoided ≈ -1 \(a\/b -1\)/);
  assert.match(text ?? "", /Stale \(no match in 30 days\): old\/unused/);

  const degraded = buildKedbDigest(stats({ escalations_avoided: null, stale: null, loop: null, unavailable: { kedb: "no KEDB checkout at /x (SRE_KEDB_DIR)", avoided: "no KEDB checkout at /x (SRE_KEDB_DIR)", stale: "no KEDB checkout at /x (SRE_KEDB_DIR)", loop: "cannot read kedb-proposals.json: bad" } }), MONDAY_SLOT);
  assert.match(degraded ?? "", /:warning: Escalations avoided and stale entries unavailable: no KEDB checkout at \/x/);
  assert.match(degraded ?? "", /:warning: Loop numbers unavailable: cannot read kedb-proposals\.json: bad/);
});

test("when only one git metric failed, only that one is said unavailable", () => {
  const text = buildKedbDigest(
    stats({ stale: null, unavailable: { kedb: null, avoided: null, stale: "stale entries could not be computed: boom", loop: null } }),
    MONDAY_SLOT,
  );
  assert.match(text ?? "", /Escalations avoided ≈ 9/);
  assert.match(text ?? "", /:warning: Stale entries unavailable: stale entries could not be computed: boom/);
  assert.doesNotMatch(text ?? "", /Escalations avoided and stale/);
});

test("nothing from the database can mention anyone or break the layout", () => {
  const text = buildKedbDigest(
    stats({
      wrong: [{ entry_id: "<!channel>/x", kedb_rev: null, mispredictions: 2, incident_ids: [], open_proposal: null }],
      uncovered: [{ alert_name: "<@U123> & co", location: "<!here>", fires: 3 }],
    }),
    MONDAY_SLOT,
  );
  assert.ok(text !== undefined);
  assert.doesNotMatch(text, /<[@!]/);
  assert.match(text, /&lt;!channel&gt;\/x/);
  assert.match(text, /&lt;@U123&gt; &amp; co/);
});

test("the stats JSON is validated: a missing or mistyped field is an error naming it", () => {
  assert.deepEqual(parseKedbStats(JSON.stringify(stats())), stats());
  const broken = JSON.parse(JSON.stringify(stats()));
  delete broken.predictions;
  assert.throws(() => parseKedbStats(JSON.stringify(broken)), /predictions/);
  assert.throws(() => parseKedbStats("not json"), /not JSON/);
  assert.throws(() => parseKedbStats(JSON.stringify({ ...stats(), alerts: "42" })), /alerts/);
});

// -- the weekly slot --

test("the weekly slot is Monday 08:00 UTC and is due once, however late it is picked up", () => {
  assert.equal(isWeeklySlotDue(0, MONDAY_SLOT - 1, 1, 8), true, "never posted: due at once, as the other digests");
  assert.equal(isWeeklySlotDue(MONDAY_SLOT - 7 * DAY, MONDAY_SLOT - 1, 1, 8), false, "last Monday's slot already used, this one not yet");
  assert.equal(isWeeklySlotDue(MONDAY_SLOT - 7 * DAY, MONDAY_SLOT, 1, 8), true);
  assert.equal(isWeeklySlotDue(MONDAY_SLOT - 7 * DAY, MONDAY_SLOT + 3 * DAY, 1, 8), true, "restarted on Thursday: still owed");
  assert.equal(isWeeklySlotDue(MONDAY_SLOT, MONDAY_SLOT + 6 * DAY + 23 * HOUR, 1, 8), false, "posted this week");
  assert.equal(isWeeklySlotDue(MONDAY_SLOT, MONDAY_SLOT + 7 * DAY, 1, 8), true, "next Monday");
  // Across a month and year boundary: Monday 2027-01-04 08:00
  assert.equal(isWeeklySlotDue(Date.parse("2026-12-28T08:00:00Z"), Date.parse("2027-01-04T08:00:00Z"), 1, 8), true);
  assert.equal(isWeeklySlotDue(Date.parse("2026-12-28T08:00:00Z"), Date.parse("2027-01-04T07:59:59Z"), 1, 8), false);
});

// -- the poster --

function fakeClock(initial = 0): DigestClock & { marks: number[] } {
  let last = initial;
  let failed = 0;
  const marks: number[] = [];
  return {
    marks,
    lastPostedAt: () => last,
    markPosted(at) {
      last = at;
      failed = 0;
      marks.push(at);
    },
    failures: () => failed,
    setFailures(count) {
      failed = count;
    },
  };
}

function harness(opts: { fetch?: () => Promise<KedbStats>; post?: (text: string) => Promise<void>; last?: number } = {}) {
  const posts: string[] = [];
  const logs: string[] = [];
  const clock = fakeClock(opts.last ?? 0);
  const digest = createKedbDigest({
    clock,
    hourUtc: 8,
    fetchStats: opts.fetch ?? (async () => stats()),
    post:
      opts.post ??
      (async (text) => {
        posts.push(text);
      }),
    log: (line) => logs.push(line),
  });
  return { digest, posts, logs, clock };
}

test("when due it posts once and marks the slot used; a second tick the same week does nothing", async () => {
  const { digest, posts, clock } = harness({ last: MONDAY_SLOT - 7 * DAY });
  assert.equal(await digest.tick(MONDAY_SLOT - HOUR), "not-due");
  assert.equal(await digest.tick(MONDAY_SLOT + 60_000), "posted");
  assert.equal(await digest.tick(MONDAY_SLOT + 120_000), "not-due");
  assert.equal(posts.length, 1);
  assert.deepEqual(clock.marks, [MONDAY_SLOT + 60_000]);
});

test("an empty week marks the slot used and says so in the log, without posting", async () => {
  const empty = stats({ alerts: 0, exact: 0, family: 0, none: 0, match_rate: null, predictions: { checked: 0, right: 0, precision: null, refired_real: 0 } });
  const { digest, posts, logs, clock } = harness({ fetch: async () => empty, last: MONDAY_SLOT - 7 * DAY });
  assert.equal(await digest.tick(MONDAY_SLOT), "empty");
  assert.equal(posts.length, 0);
  assert.equal(clock.marks.length, 1);
  assert.match(logs.join("\n"), /no alerts/i);
});

test("a stats failure is logged and retried with backoff, and the slot stays open", async () => {
  let calls = 0;
  const { digest, posts, logs, clock } = harness({
    last: MONDAY_SLOT - 7 * DAY,
    fetch: async () => {
      calls++;
      if (calls === 1) throw new Error("incidents.db is locked");
      return stats();
    },
  });
  assert.equal(await digest.tick(MONDAY_SLOT), "stats-failed");
  assert.match(logs.join("\n"), /incidents\.db is locked/);
  assert.equal(clock.marks.length, 0);
  assert.equal(await digest.tick(MONDAY_SLOT + 30_000), "waiting", "inside the backoff");
  assert.equal(calls, 1);
  assert.equal(await digest.tick(MONDAY_SLOT + 61_000), "posted");
  assert.equal(posts.length, 1);
});

test("after repeated stats failures it posts a short failure notice instead of staying silent", async () => {
  const { digest, posts, clock } = harness({
    last: MONDAY_SLOT - 7 * DAY,
    fetch: async () => {
      throw new Error("sqlite3 exited 1: no such table: incidents");
    },
  });
  let now = MONDAY_SLOT;
  let outcome = "";
  for (let i = 0; i < KEDB_DIGEST_MAX_STATS_FAILURES; i++) {
    outcome = await digest.tick(now);
    now += 2 * HOUR;
  }
  assert.equal(outcome, "gave-up");
  assert.equal(posts.length, 1);
  assert.match(posts[0] ?? "", /KEDB weekly digest could not be computed.*no such table: incidents/);
  assert.equal(clock.marks.length, 1, "this week's slot is closed, next Monday tries again");
});

test("the failure count survives a restart: failures on either side of it add up to the notice", async () => {
  const dir = mkdtempSync(join(tmpdir(), "sre-kedb-digest-"));
  const path = join(dir, "slack-kedb-digest.json");
  const posts: string[] = [];
  const build = () =>
    createKedbDigest({
      clock: createDigestClock(path, "kedb-digest"),
      hourUtc: 8,
      fetchStats: async () => {
        throw new Error("sqlite3 exited 1");
      },
      post: async (text) => {
        posts.push(text);
      },
      log: () => undefined,
    });

  assert.equal(await build().tick(MONDAY_SLOT), "stats-failed");
  assert.equal(await build().tick(MONDAY_SLOT + 2 * HOUR), "stats-failed", "restarted: the second failure, not the first");
  assert.equal(await build().tick(MONDAY_SLOT + 4 * HOUR), "gave-up");
  assert.equal(posts.length, 1);
  assert.equal(createDigestClock(path, "kedb-digest").failures(), 0, "the slot is closed and the count reset");
});

test("a post Slack refused is retried; one whose outcome is unknown counts as posted", async () => {
  let attempts = 0;
  const refused = harness({
    last: MONDAY_SLOT - 7 * DAY,
    post: async () => {
      attempts++;
      if (attempts === 1) throw new SlackPostRejected("ratelimited");
    },
  });
  assert.equal(await refused.digest.tick(MONDAY_SLOT), "post-refused");
  assert.equal(refused.clock.marks.length, 0);
  assert.equal(await refused.digest.tick(MONDAY_SLOT + 61_000), "posted");

  const unknown = harness({
    last: MONDAY_SLOT - 7 * DAY,
    post: async () => {
      throw new Error("socket hang up");
    },
  });
  assert.equal(await unknown.digest.tick(MONDAY_SLOT), "posted-unconfirmed");
  assert.equal(unknown.clock.marks.length, 1);
  assert.match(unknown.logs.join("\n"), /socket hang up/);
});

// -- fetching the stats --

function stubScript(body: string): string {
  const dir = mkdtempSync(join(tmpdir(), "sre-kedb-digest-"));
  const path = join(dir, "incidents.sh");
  writeFileSync(path, `#!/usr/bin/env bash\n${body}\n`);
  chmodSync(path, 0o755);
  return path;
}

test("fetchKedbStats runs kedb-stats --json for the window and parses the answer", async () => {
  const script = stubScript(
    `printf '%s' "$@" > "$(dirname "$0")/args"; printf '%s|%s' "$INCIDENTS_DB" "$SRE_KEDB_DIR" > "$(dirname "$0")/env"; cat <<'EOF'\n${JSON.stringify(stats())}\nEOF`,
  );
  const result = await fetchKedbStats({ scriptPath: script, dbPath: "/data/incidents.db", kedbDir: "/home/sre-agent/kedb", days: 7, timeoutMs: 5_000 });
  assert.deepEqual(result, stats());
  assert.equal(readFileSync(join(script, "..", "args"), "utf8"), "kedb-stats--days7--json");
  assert.equal(readFileSync(join(script, "..", "env"), "utf8"), "/data/incidents.db|/home/sre-agent/kedb");
});

test("fetchKedbStats fails with the script's own message when it exits non-zero", async () => {
  const script = stubScript(`echo "No incidents database at /x" >&2; exit 1`);
  await assert.rejects(fetchKedbStats({ scriptPath: script, dbPath: "/x", kedbDir: "/k", days: 7, timeoutMs: 5_000 }), /No incidents database at \/x/);
});

test("fetchKedbStats is bounded: a hung script is killed and reported", async () => {
  const script = stubScript("sleep 30");
  const started = Date.now();
  await assert.rejects(fetchKedbStats({ scriptPath: script, dbPath: "/x", kedbDir: "/k", days: 7, timeoutMs: 300 }), /timed out/);
  assert.ok(Date.now() - started < 5_000);
});

function alive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

test("a timed-out stats run takes its children with it: no sqlite3 or git left behind", async () => {
  const script = stubScript(`sleep 30 &\necho $! > "$(dirname "$0")/child.pid"\nwait`);
  await assert.rejects(fetchKedbStats({ scriptPath: script, dbPath: "/x", kedbDir: "/k", days: 7, timeoutMs: 500 }), /timed out/);
  const pid = Number(readFileSync(join(script, "..", "child.pid"), "utf8"));
  assert.ok(Number.isInteger(pid) && pid > 1);
  for (let i = 0; i < 20 && alive(pid); i++) await new Promise((r) => setTimeout(r, 50));
  assert.equal(alive(pid), false, "the child of the killed script is still running");
});

test("fetchKedbStats against the real script and an empty database reports an empty window", async () => {
  const dir = mkdtempSync(join(tmpdir(), "sre-kedb-digest-"));
  const db = join(dir, "incidents.db");
  const made = spawnSync("bash", ["scripts/incidents.sh", "help"], { env: { ...process.env, INCIDENTS_DB: db }, encoding: "utf8" });
  assert.equal(made.status, 0, made.stderr);
  const result = await fetchKedbStats({ scriptPath: resolve("scripts/incidents.sh"), dbPath: db, kedbDir: "/k", days: 7, timeoutMs: 10_000 });
  assert.equal(result.alerts, 0);
  assert.equal(result.match_rate, null);
});

// -- wiring --

test("the digest reads incidents.db and writes its clock under the data directory, and runs the script of this repo", () => {
  assert.deepEqual(kedbDigestPaths("/opt/sre-agent", "/var/lib/sre"), {
    scriptPath: "/opt/sre-agent/scripts/incidents.sh",
    dbPath: "/var/lib/sre/incidents.db",
    clockPath: "/var/lib/sre/slack-kedb-digest.json",
  });
});

test("a guarded interval never overlaps its own runs, logs a failure and keeps going", async () => {
  let running = 0;
  let peak = 0;
  let runs = 0;
  const errors: string[] = [];
  const timer = startGuardedInterval(
    async () => {
      runs++;
      running++;
      peak = Math.max(peak, running);
      await new Promise((r) => setTimeout(r, 60));
      running--;
      if (runs === 1) throw new Error("first run fails");
    },
    10,
    (err) => errors.push(err instanceof Error ? err.message : String(err)),
  );
  await new Promise((r) => setTimeout(r, 300));
  timer.stop();
  assert.equal(peak, 1);
  assert.ok(runs >= 2, `ran ${runs} times`);
  assert.deepEqual(errors, ["first run fails"]);
});

test("a slow digest run on its own timer does not delay the nag timer beside it", async () => {
  const nagGaps: number[] = [];
  let lastNag = Date.now();
  const nag = setInterval(() => {
    nagGaps.push(Date.now() - lastNag);
    lastNag = Date.now();
  }, 20);
  const digestTimer = startGuardedInterval(() => new Promise<void>((r) => setTimeout(r, 400)), 10, () => undefined);
  await new Promise((r) => setTimeout(r, 450));
  digestTimer.stop();
  clearInterval(nag);
  assert.ok(nagGaps.length >= 15, `${nagGaps.length} nags in 450 ms`);
  assert.ok(Math.max(...nagGaps) < 150, `longest gap between nags ${Math.max(...nagGaps)} ms`);
});

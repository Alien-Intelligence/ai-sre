// Tests for `incidents.sh kedb-stats` (KEDB plan §6, "Metrics"). Run with: npm test
//
// The command reads incidents.db and the sre-kedb checkout and prints the numbers the plan
// defines: match rate, precision, escalations avoided, wrong and stale entries, loop health.
// The fixture is one database whose rows cover a matched alert that was right, one an operator
// corrected, one that re-fired as real, an unmatched alert, a family match, an alert logged
// without KEDB fields, and rows outside the window.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sampleProposal } from "../channels/kedb-test-fixtures.js";

function query(db: string, sql: string): string {
  return spawnSync("sqlite3", [db, sql], { encoding: "utf8" }).stdout.trim();
}

const SCRIPT = "scripts/incidents.sh";
const DAY_MS = 24 * 60 * 60 * 1000;
const HOUR_MS = 60 * 60 * 1000;

function iso(msAgo: number): string {
  return new Date(Date.now() - msAgo).toISOString().replace(/\.\d{3}Z$/, "Z");
}

interface Row {
  at: number; // ms ago
  alert: string;
  fp?: string;
  cluster?: string;
  service?: string;
  verdict: string;
  action?: string;
  status?: string;
  match?: "exact" | "family" | "none" | null;
  id?: string;
  rev?: string;
  predicted?: string;
  operator?: string;
}

function insert(db: string, rows: Row[]): void {
  const lit = (v: string | undefined | null) => (v === undefined || v === null ? "NULL" : `'${v.replace(/'/g, "''")}'`);
  const sql = rows
    .map(
      (r) =>
        `INSERT INTO incidents (created_at, alert_name, fingerprint, severity, status, cluster, service, verdict, action, kedb_id, kedb_rev, kedb_match, kedb_predicted_verdict, operator_verdict) VALUES (${lit(iso(r.at))}, ${lit(r.alert)}, ${lit(r.fp ?? "")}, 'warning', ${lit(r.status ?? "firing")}, ${lit(r.cluster ?? "platform-prod")}, ${lit(r.service ?? "svc")}, ${lit(r.verdict)}, ${lit(r.action ?? "ignored")}, ${lit(r.id)}, ${lit(r.rev)}, ${lit(r.match)}, ${lit(r.predicted)}, ${lit(r.operator)});`,
    )
    .join("\n");
  const result = spawnSync("sqlite3", ["-bail", db], { input: sql, encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
}

interface Env {
  db: string;
  dir: string; // the scratch directory holding the database and the proposals file
  kedb: string;
}

function scratch(): Env {
  const dir = mkdtempSync(join(tmpdir(), "sre-kedb-stats-"));
  const db = join(dir, "incidents.db");
  // Any command creates and migrates the database; help is the cheapest.
  const made = spawnSync("bash", [SCRIPT, "help"], { env: { ...process.env, INCIDENTS_DB: db }, encoding: "utf8" });
  assert.equal(made.status, 0, made.stderr);
  return { db, dir, kedb: join(dir, "kedb") };
}

function git(cwd: string, at: number, ...args: string[]) {
  const date = new Date(Date.now() - at).toISOString();
  const result = spawnSync("git", args, {
    cwd,
    encoding: "utf8",
    env: { ...process.env, GIT_AUTHOR_DATE: date, GIT_COMMITTER_DATE: date, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_SYSTEM: "/dev/null" },
  });
  assert.equal(result.status, 0, `git ${args.join(" ")}: ${result.stderr}`);
}

/** A sre-kedb checkout whose entries were each added `daysAgo` days ago. */
function makeKedb(dir: string, entries: Record<string, number>): void {
  mkdirSync(dir, { recursive: true });
  git(dir, 0, "init", "-q", "-b", "main");
  git(dir, 0, "config", "user.email", "t@example.invalid");
  git(dir, 0, "config", "user.name", "t");
  for (const [id, daysAgo] of Object.entries(entries)) {
    const file = join(dir, "entries", `${id}.md`);
    mkdirSync(join(file, ".."), { recursive: true });
    writeFileSync(file, `---\nid: ${id}\n---\nbody\n`);
    git(dir, daysAgo * DAY_MS, "add", ".");
    git(dir, daysAgo * DAY_MS, "-c", "commit.gpgsign=false", "commit", "-q", "-m", `add ${id}`);
  }
}

function stats(env: Env, ...args: string[]) {
  return spawnSync("bash", [SCRIPT, "kedb-stats", ...args], {
    env: { ...process.env, INCIDENTS_DB: env.db, SRE_KEDB_DIR: env.kedb },
    encoding: "utf8",
  });
}

function statsJson(env: Env, ...args: string[]) {
  const result = stats(env, "--json", ...args);
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout) as Record<string, any>;
}

const FALCO = "falco/delete-or-rename-shell-history";
const TENANT = "tenant-inactive/test";
const REDIS = "scaleway-redis/_family";

function fixture(): Env {
  const env = scratch();
  makeKedb(env.kedb, { [TENANT]: 40, [FALCO]: 20, [REDIS]: 20, "old/unused": 60, "new/fresh": 3 });
  insert(env.db, [
    // Baselines, in the 30 days before each entry's first commit: Tenant Inactive 2 of 4 escalated, Falco 2 of 2
    ...[69, 65, 60, 50].map((d, i): Row => ({ at: d * DAY_MS, alert: "Tenant Inactive", verdict: "real", action: i < 2 ? "escalated" : "ignored" })),
    ...[45, 30].map((d): Row => ({ at: d * DAY_MS, alert: "Falco Shell History", verdict: "real", action: "escalated" })),
    // In the 7 day window
    { at: 2 * DAY_MS, alert: "Falco Shell History", fp: "fa", verdict: "real", action: "escalated", match: "exact", id: FALCO, predicted: "real" },
    { at: 2 * DAY_MS, alert: "Tenant Inactive", fp: "ta", verdict: "noise", match: "exact", id: TENANT, predicted: "noise" },
    // Corrected: the agent said noise like the entry, Leo said it was real
    { at: 3 * DAY_MS, alert: "Tenant Inactive", fp: "tb", verdict: "noise", match: "exact", id: TENANT, predicted: "noise", operator: "real" },
    // Re-fired as real 3 h after a benign verdict, same fingerprint
    { at: 4 * DAY_MS, alert: "Tenant Inactive", fp: "tc", verdict: "noise", match: "exact", id: TENANT, predicted: "noise" },
    { at: 4 * DAY_MS - 3 * HOUR_MS, alert: "Tenant Inactive", fp: "tc", verdict: "real", action: "escalated", match: "none" },
    // Family match, no baseline
    { at: 1 * DAY_MS, alert: "Redis Down", fp: "ra", verdict: "real", match: "family", id: REDIS },
    // Unmatched, three times: a candidate for a new entry
    ...[1, 2, 3].map((d): Row => ({ at: d * DAY_MS + HOUR_MS, alert: "Slow DB Queries", service: "data-cluster-biorxiv", cluster: "client-biorxiv", verdict: "noise", match: "none" })),
    // Logged without KEDB fields (a sub-agent that did not copy them)
    { at: 5 * DAY_MS, alert: "Disk Full", verdict: "real", match: null },
    // Not alerts of this window: a resolved record, and a firing one 10 days old
    { at: 1 * DAY_MS, alert: "Tenant Inactive", verdict: "noise", status: "resolved", match: "exact", id: TENANT, predicted: "noise" },
    { at: 10 * DAY_MS, alert: "Tenant Inactive", verdict: "noise", match: "exact", id: TENANT, predicted: "noise" },
  ]);

  const proposals = [
    sampleProposal({ id: "KB-1", entry_id: FALCO, status: "applied", created_at: Date.now() - 5 * DAY_MS, posted_at: Date.now() - 5 * DAY_MS, approval: { user: "U1", name: "Leo", ts: ((Date.now() - 5 * DAY_MS + 2 * HOUR_MS) / 1000).toFixed(6), permalink: "https://alien.slack.com/archives/C09MWNB6WL8/p1", text: "yes KB-1" } }),
    sampleProposal({ id: "KB-2", entry_id: TENANT, status: "pending", created_at: Date.now() - 2 * DAY_MS - HOUR_MS, posted_at: Date.now() - 2 * DAY_MS - HOUR_MS }),
    sampleProposal({ id: "KB-3", entry_id: REDIS, status: "rejected", created_at: Date.now() - 3 * DAY_MS, posted_at: Date.now() - 3 * DAY_MS }),
    sampleProposal({ id: "KB-4", entry_id: REDIS, status: "expired", created_at: Date.now() - 6 * DAY_MS, posted_at: Date.now() - 6 * DAY_MS }),
    sampleProposal({ id: "KB-5", entry_id: FALCO, status: "applied", created_at: Date.now() - 20 * DAY_MS, posted_at: Date.now() - 20 * DAY_MS }),
  ];
  writeFileSync(join(env.dir, "kedb-proposals.json"), JSON.stringify({ version: 1, next_number: 6, proposals }));
  return env;
}

test("match rate is exact matches over the window's firing alerts, with the rest accounted for", () => {
  const out = statsJson(fixture());
  assert.equal(out.window_days, 7);
  // 10 firing alerts: 4 exact (Falco, 3 tenant), 1 family, 4 none (Tenant re-fire + 3 Slow DB), 1 not reported
  assert.equal(out.alerts, 10);
  assert.equal(out.exact, 4);
  assert.equal(out.family, 1);
  assert.equal(out.none, 4);
  assert.equal(out.unreported, 1);
  assert.equal(out.match_rate, 0.4);
  // The thresholds the lists were cut by travel with the numbers, so a reader need not repeat them
  assert.equal(out.stale_days, 30);
  assert.equal(out.uncovered_min_fires, 3);
});

test("precision counts an operator correction and a re-fire as real against the entry that predicted it", () => {
  const { predictions } = statsJson(fixture());
  // Falco right, tenant "ta" right, "tb" corrected by the operator, "tc" re-fired as real
  assert.deepEqual(predictions, { checked: 4, right: 2, precision: 0.5, refired_real: 1 });
});

test("an entry revision with two mispredictions is listed as wrong, with its open proposal and the incidents", () => {
  const env = fixture();
  const { wrong } = statsJson(env);
  const ids = query(env.db, "SELECT id FROM incidents WHERE alert_name = 'Tenant Inactive' AND fingerprint IN ('tb','tc') AND verdict = 'noise' ORDER BY id;")
    .split("\n")
    .map(Number);
  assert.deepEqual(wrong, [{ entry_id: TENANT, kedb_rev: null, mispredictions: 2, incident_ids: ids, open_proposal: "KB-2" }]);
});

test("mispredictions are counted per entry revision: a revised entry starts again from zero", () => {
  const env = scratch();
  makeKedb(env.kedb, { [TENANT]: 40 });
  const wrongRow = (at: number, rev: string): Row => ({ at, alert: "Tenant Inactive", verdict: "real", match: "exact", id: TENANT, rev, predicted: "noise" });
  insert(env.db, [wrongRow(1 * DAY_MS, "aaaaaaa"), wrongRow(2 * DAY_MS, "aaaaaaa"), wrongRow(3 * DAY_MS, "bbbbbbb")]);
  const { wrong } = statsJson(env);
  assert.deepEqual(
    wrong.map((w: { kedb_rev: string; mispredictions: number }) => [w.kedb_rev, w.mispredictions]),
    [["aaaaaaa", 2]],
  );
});

test("escalations avoided: baseline rate times matched fires, minus actual, unclipped; no baseline is said, not zeroed", () => {
  const { escalations_avoided: avoided } = statsJson(fixture());
  const byId = Object.fromEntries(avoided.entries.map((e: { entry_id: string }) => [e.entry_id, e]));
  // Tenant Inactive: 2 of 4 escalated in the 30 days before the entry; 3 matched fires since, none escalated
  assert.deepEqual(byId[TENANT], { entry_id: TENANT, matched_fires: 3, actual_escalations: 0, baseline_fires: 4, baseline_escalations: 2, expected: 1.5, avoided: 1.5 });
  // Falco: escalated 2 of 2 in its 30 days before the entry, and the one matched fire escalated too: nothing avoided
  assert.equal(byId[FALCO].avoided, 0);
  assert.deepEqual(avoided.skipped, [{ entry_id: REDIS, reason: "no baseline: the alert did not fire in the 30 days before the entry was added" }]);
  assert.equal(avoided.total, 1.5);
});

test("a regression shows as negative escalations avoided", () => {
  const env = fixture();
  // Tenant Inactive escalated half the time before its entry. Five more matched fires, all
  // escalated: 8 matched, 5 escalated, 4 expected.
  insert(
    env.db,
    [1, 2, 3, 4, 5].map((h): Row => ({ at: h * HOUR_MS, alert: "Tenant Inactive", fp: `tz${h}`, verdict: "real", action: "escalated", match: "exact", id: TENANT, predicted: "noise" })),
  );
  const { escalations_avoided: avoided } = statsJson(env);
  const tenant = avoided.entries.find((e: { entry_id: string }) => e.entry_id === TENANT);
  assert.equal(tenant.matched_fires, 8);
  assert.equal(tenant.actual_escalations, 5);
  assert.equal(tenant.expected, 4);
  assert.equal(tenant.avoided, -1);
});

test("stale entries are those added over 30 days ago with no match in 30 days; a new entry is not", () => {
  const { stale } = statsJson(fixture());
  assert.deepEqual(stale, ["old/unused"]);
});

test("loop health counts the proposals made in the window and the median time to approval", () => {
  const { loop } = statsJson(fixture());
  assert.equal(loop.proposed, 4);
  assert.equal(loop.applied, 1);
  assert.equal(loop.rejected, 1);
  assert.equal(loop.expired, 1);
  assert.deepEqual(loop.pending, [{ id: "KB-2", entry_id: TENANT, age_days: 2 }]);
  assert.equal(loop.median_hours_to_approval, 2);
});

test("alerts that fired three times or more with no entry are listed", () => {
  const { uncovered } = statsJson(fixture());
  assert.deepEqual(uncovered, [{ alert_name: "Slow DB Queries", location: "data-cluster-biorxiv", fires: 3 }]);
});

test("an empty window has no rate: null, not 0%", () => {
  const env = scratch();
  makeKedb(env.kedb, { [FALCO]: 20 });
  const out = statsJson(env);
  assert.equal(out.alerts, 0);
  assert.equal(out.match_rate, null);
  assert.equal(out.predictions.precision, null);
  assert.deepEqual(out.wrong, []);
  const text = stats(env);
  assert.equal(text.status, 0, text.stderr);
  assert.match(text.stdout, /no alerts in the last 7 days/i);
});

test("the default output is readable text with the match rate", () => {
  const result = stats(fixture());
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /Match rate: 40% \(4 exact of 10 alerts/);
  assert.match(result.stdout, /Predictions right: 2 of 4 \(50%\)/);
});

test("--days sets the window", () => {
  const out = statsJson(fixture(), "--days", "30");
  assert.equal(out.window_days, 30);
  assert.equal(out.alerts, 11);
});

test("without the KEDB checkout the git-based metrics are reported unavailable, the rest is still computed", () => {
  const env = fixture();
  const result = spawnSync("bash", [SCRIPT, "kedb-stats", "--json"], {
    env: { ...process.env, INCIDENTS_DB: env.db, SRE_KEDB_DIR: join(env.dir, "absent") },
    encoding: "utf8",
  });
  assert.equal(result.status, 0, result.stderr);
  const out = JSON.parse(result.stdout);
  assert.equal(out.match_rate, 0.4);
  assert.equal(out.escalations_avoided, null);
  assert.equal(out.stale, null);
  assert.match(out.unavailable.kedb, /absent/);
});

test("an unreadable proposals file is reported, not read as no proposals", () => {
  const env = fixture();
  writeFileSync(join(env.dir, "kedb-proposals.json"), "{ not json");
  const out = statsJson(env);
  assert.equal(out.loop, null);
  assert.match(out.unavailable.loop, /kedb-proposals\.json/);
});

test("kedb-stats never writes: a missing database is an error and no file appears, an existing one is untouched", () => {
  const dir = mkdtempSync(join(tmpdir(), "sre-kedb-stats-"));
  const missing = join(dir, "incidents.db");
  const result = spawnSync("bash", [SCRIPT, "kedb-stats"], { env: { ...process.env, INCIDENTS_DB: missing }, encoding: "utf8" });
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /incidents\.db/);
  assert.throws(() => statSync(missing));

  const env = fixture();
  const digest = () => createHash("sha256").update(readFileSync(env.db)).digest("hex");
  const before = digest();
  statsJson(env);
  assert.equal(digest(), before);
});

test("a pre-KEDB database is refused with the way out, not migrated", () => {
  const dir = mkdtempSync(join(tmpdir(), "sre-kedb-stats-"));
  const db = join(dir, "incidents.db");
  const init = spawnSync("sqlite3", ["-bail", db], { input: readFileSync("scripts/incidents-db-init.sql", "utf8"), encoding: "utf8" });
  assert.equal(init.status, 0, init.stderr);
  const result = spawnSync("bash", [SCRIPT, "kedb-stats"], { env: { ...process.env, INCIDENTS_DB: db }, encoding: "utf8" });
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /KEDB columns/);
});

test("--days must be a positive integer", () => {
  const env = scratch();
  for (const bad of ["0", "-1", "x", "1000000000", ""]) {
    const result = stats(env, "--days", bad);
    assert.notEqual(result.status, 0, bad);
    assert.match(result.stderr, /--days/, bad);
  }
});


test("a renamed entry keeps the age of the file it was renamed from, so it can still go stale", () => {
  const env = scratch();
  makeKedb(env.kedb, { "a/keep": 60, "a/old": 60 });
  git(env.kedb, 50 * DAY_MS, "mv", "entries/a/old.md", "entries/a/renamed.md");
  git(env.kedb, 50 * DAY_MS, "-c", "commit.gpgsign=false", "commit", "-q", "-m", "rename");
  insert(env.db, [{ at: 1 * DAY_MS, alert: "Keep", verdict: "noise", match: "exact", id: "a/keep", predicted: "noise" }]);
  assert.deepEqual(statsJson(env).stale, ["a/renamed"]);
});

test("a git warning on stderr does not break the run, and is not read as history", () => {
  const env = fixture();
  const result = spawnSync("bash", [SCRIPT, "kedb-stats", "--json"], {
    env: { ...process.env, INCIDENTS_DB: env.db, SRE_KEDB_DIR: env.kedb, GIT_TRACE: "1" },
    encoding: "utf8",
  });
  assert.equal(result.status, 0, result.stderr);
  const out = JSON.parse(result.stdout);
  assert.deepEqual(out.stale, ["old/unused"]);
  assert.equal(out.unavailable.kedb, null);
});

test("a KEDB checkout with no commit history is stated, not a failure of the whole run", () => {
  const env = fixture();
  const bare = join(env.dir, "nohistory");
  mkdirSync(join(bare, "entries", "x"), { recursive: true });
  writeFileSync(join(bare, "entries", "x", "y.md"), "---\nid: x/y\n---\n");
  git(bare, 0, "init", "-q", "-b", "main");
  const result = spawnSync("bash", [SCRIPT, "kedb-stats", "--json"], {
    env: { ...process.env, INCIDENTS_DB: env.db, SRE_KEDB_DIR: bare },
    encoding: "utf8",
  });
  assert.equal(result.status, 0, result.stderr);
  const out = JSON.parse(result.stdout);
  assert.equal(out.match_rate, 0.4);
  assert.deepEqual(out.stale, []);
  assert.deepEqual(out.escalations_avoided.entries, []);
  assert.ok(out.escalations_avoided.skipped.length > 0);
  assert.match(out.escalations_avoided.skipped[0].reason, /no commit/);
});

test("a KEDB directory git cannot read turns only the git metrics unavailable, each with its reason", () => {
  const env = fixture();
  const notGit = join(env.dir, "notgit");
  mkdirSync(join(notGit, "entries"), { recursive: true });
  const result = spawnSync("bash", [SCRIPT, "kedb-stats", "--json"], {
    env: { ...process.env, INCIDENTS_DB: env.db, SRE_KEDB_DIR: notGit, GIT_CEILING_DIRECTORIES: env.dir },
    encoding: "utf8",
  });
  assert.equal(result.status, 0, result.stderr);
  const out = JSON.parse(result.stdout);
  assert.equal(out.match_rate, 0.4);
  assert.equal(out.escalations_avoided, null);
  assert.equal(out.stale, null);
  assert.match(out.unavailable.avoided, /git|history/i);
  assert.match(out.unavailable.stale, /git|history/i);
  assert.equal(out.predictions.checked, 4);
});

test("pending_escalation counts as escalated: the page was owed, so it is not an escalation avoided", () => {
  const env = fixture();
  insert(env.db, [{ at: 1 * HOUR_MS, alert: "Tenant Inactive", fp: "tp", verdict: "real", action: "pending_escalation", match: "exact", id: TENANT, predicted: "noise" }]);
  const tenant = statsJson(env).escalations_avoided.entries.find((e: { entry_id: string }) => e.entry_id === TENANT);
  assert.equal(tenant.matched_fires, 4);
  assert.equal(tenant.actual_escalations, 1);
  assert.equal(tenant.expected, 2);
  assert.equal(tenant.avoided, 1);
  // and in the baseline: a pending_escalation there is an escalation too
  insert(env.db, [{ at: 55 * DAY_MS, alert: "Tenant Inactive", verdict: "real", action: "pending_escalation" }]);
  const again = statsJson(env).escalations_avoided.entries.find((e: { entry_id: string }) => e.entry_id === TENANT);
  assert.equal(again.baseline_fires, 5);
  assert.equal(again.baseline_escalations, 3);
});

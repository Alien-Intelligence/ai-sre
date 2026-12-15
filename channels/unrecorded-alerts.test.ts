// Tests for the sweep of alerts that were pushed and never logged. Run with: npm test
//
// The 2026-12-07 shape: "Journey failing: contract.backend.account" accepted at 17:58:15Z and
// pushed (its payload retained), while 18 other incidents were logged that day, and no row of
// its own ever followed. 0.15.1 guarantees the KEDB columns of a row that is written; it cannot
// make the missing row appear, so the sweep has to find it.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fingerprintDir } from "./alert-payload-store.js";
import { findUnrecorded, listPushedFirings, sweepUnrecorded, UNRECORDED_GRACE_MS, type LoggedRow, type PushedFiring } from "./unrecorded-alerts.js";

const SCRIPT = `${process.cwd()}/scripts/incidents.sh`;
const INIT_SQL = `${process.cwd()}/scripts/incidents-db-init.sql`;
const HOUR = 60 * 60 * 1000;
const JOURNEY_FP = "ed37c0a3bfd736d3";
const JOURNEY = "Journey failing: contract.backend.account";
const PUSHED_AT = 1796666296597; // 2026-12-07T17:58:16.597Z, the file name on the bot
const NOW = Date.parse("2026-12-12T08:00:00Z");

function dataDir(): string {
  return mkdtempSync(join(tmpdir(), "sre-unrecorded-"));
}

/** What pushToSession leaves for a pushed firing (alert-payload-store.ts). */
function retain(data: string, fingerprint: string, at: number, alertName: string, status = "firing"): void {
  const dir = join(data, "alert-payloads", fingerprintDir(fingerprint));
  mkdirSync(dir, { recursive: true });
  const alert = { status, labels: { alertname: alertName, sentinel_class: "journey" }, annotations: {}, startsAt: "2026-12-07T17:52:45Z", endsAt: "0001-01-01T00:00:00Z", fingerprint };
  writeFileSync(join(dir, `${at}-000-${status}.json`), JSON.stringify({ received_at: new Date(at).toISOString(), group_status: status, alert }));
}

/** An incidents.db as incidents.sh creates it, with rows at the given times. */
function database(data: string, rows: Array<{ fingerprint: string | null; alertName: string; createdAt: string; status?: string }>): void {
  const db = join(data, "incidents.db");
  assert.equal(spawnSync("sqlite3", [db], { input: spawnSync("cat", [INIT_SQL], { encoding: "utf8" }).stdout, encoding: "utf8" }).status, 0);
  const values = rows
    .map((r) => `('${r.alertName.replaceAll("'", "''")}', ${r.fingerprint === null ? "NULL" : `'${r.fingerprint}'`}, 'ticket', '${r.status ?? "firing"}', 'real', 'monitoring', '${r.createdAt}')`)
    .join(",");
  if (rows.length > 0) {
    const insert = spawnSync("sqlite3", ["-bail", db], { input: `INSERT INTO incidents (alert_name, fingerprint, severity, status, verdict, action, created_at) VALUES ${values};`, encoding: "utf8" });
    assert.equal(insert.status, 0, insert.stderr);
  }
}

// `incidents.sh logged --days` counts back from the real clock (sqlite's 'now'), not from the
// injected `now`: widen the window by the real time elapsed since NOW so the 7 days still end at
// NOW whenever the test runs. A fixed 7 expired on 2026-12-14 and dropped every fixture row.
const SWEEP_DAYS = 7 + Math.ceil((Date.now() - NOW) / (24 * HOUR));

const sweep = (data: string, now = NOW) => sweepUnrecorded({ scriptPath: SCRIPT, dbPath: join(data, "incidents.db"), payloadsDir: join(data, "alert-payloads"), days: SWEEP_DAYS, now });

/** 18 other incidents on 2026-12-07, as on the bot. */
const OTHERS = Array.from({ length: 18 }, (_, i) => ({ fingerprint: `other-${i}`, alertName: `Other ${i}`, createdAt: `2026-12-07T${String(8 + Math.floor(i / 2)).padStart(2, "0")}:${i % 2 === 0 ? "05" : "35"}:00Z` }));

test("replay of 2026-12-07: pushed at 17:58, 18 other incidents logged, none for it: the sweep lists it", async () => {
  const data = dataDir();
  retain(data, JOURNEY_FP, PUSHED_AT, JOURNEY);
  database(data, OTHERS);

  const found = await sweep(data);

  assert.deepEqual(found.alerts, [{ fingerprint: JOURNEY_FP, alertName: JOURNEY, pushedAt: PUSHED_AT }]);
});

test("a pushed alert that has its row is not listed, and neither is one whose row came before the push", async () => {
  const data = dataDir();
  retain(data, JOURNEY_FP, PUSHED_AT, JOURNEY);
  retain(data, "logged-fp", PUSHED_AT, "Logged one");
  database(data, [
    ...OTHERS,
    { fingerprint: "logged-fp", alertName: "Logged one", createdAt: "2026-12-07T18:09:00Z" },
    { fingerprint: JOURNEY_FP, alertName: JOURNEY, createdAt: "2026-12-07T09:00:00Z" }, // an earlier episode's row
  ]);

  assert.deepEqual((await sweep(data)).alerts.map((a) => a.fingerprint), [JOURNEY_FP]);
});

test("each push is judged on its own: an episode logged does not hide an earlier one that was not", async () => {
  const data = dataDir();
  const second = Date.parse("2026-12-10T04:59:16Z");
  retain(data, JOURNEY_FP, PUSHED_AT, JOURNEY);
  const dir = join(data, "alert-payloads", JOURNEY_FP);
  writeFileSync(join(dir, `${second}-000-firing.json`), readFileLike(join(dir, `${PUSHED_AT}-000-firing.json`)));
  database(data, [{ fingerprint: JOURNEY_FP, alertName: JOURNEY, createdAt: "2026-12-10T05:10:00Z" }]);

  assert.deepEqual((await sweep(data)).alerts.map((a) => a.pushedAt), [PUSHED_AT]);
});

function readFileLike(path: string): string {
  return spawnSync("cat", [path], { encoding: "utf8" }).stdout;
}

test("a row logged without a fingerprint counts for the push of the same alert name", () => {
  const push: PushedFiring = { fingerprint: JOURNEY_FP, alertName: JOURNEY, pushedAt: PUSHED_AT };
  const row: LoggedRow = { fingerprint: "", alertName: JOURNEY, createdAt: PUSHED_AT + 5 * 60_000 };

  assert.deepEqual(findUnrecorded([push], [row], NOW), []);
  assert.deepEqual(findUnrecorded([push], [{ ...row, alertName: "Another alert" }], NOW), [push]);
});

test("a push the session has had less than the grace to log is not listed yet", () => {
  const push: PushedFiring = { fingerprint: "fp", alertName: "A", pushedAt: NOW - UNRECORDED_GRACE_MS + 1 };
  assert.deepEqual(findUnrecorded([push], [], NOW), []);
  assert.deepEqual(findUnrecorded([{ ...push, pushedAt: NOW - UNRECORDED_GRACE_MS }], [], NOW).length, 1);
});

test("Trivy findings, resolved payloads and pushes older than the window are not listed", async () => {
  const data = dataDir();
  retain(data, "trivy-secret-1", PUSHED_AT, "Exposed secret");
  retain(data, "resolved-fp", PUSHED_AT, "Resolved one", "resolved");
  retain(data, "ancient-fp", NOW - (SWEEP_DAYS + 2) * 24 * HOUR, "Ancient");
  database(data, []);

  assert.deepEqual((await sweep(data)).alerts, []);
});

test("a missing payload directory is no pushes, and an unreadable database is an error, never a clean sweep", async () => {
  const data = dataDir();
  database(data, []);
  assert.deepEqual(await sweep(data), { alerts: [], problems: [] });

  const empty = dataDir(); // payloads exist, the database does not
  retain(empty, JOURNEY_FP, PUSHED_AT, JOURNEY);
  await assert.rejects(sweep(empty), /could not check which pushed alerts were logged: incidents\.sh logged exited 1.*No incidents database/s);
});

test("a malformed payload is named next to the real results, and a file pruned mid-sweep is simply gone", async () => {
  const data = dataDir();
  retain(data, JOURNEY_FP, PUSHED_AT, JOURNEY);
  database(data, []);
  const broken = join(data, "alert-payloads", "broken-fp");
  mkdirSync(broken, { recursive: true });
  writeFileSync(join(broken, `${PUSHED_AT}-000-firing.json`), "{ not json");
  mkdirSync(join(data, "alert-payloads", "empty-fp"), { recursive: true }); // a directory with nothing in it

  const found = await sweep(data);

  assert.deepEqual(found.alerts.map((a) => a.fingerprint), [JOURNEY_FP], "the real result is not replaced by the bad file");
  assert.equal(found.problems.length, 1);
  assert.match(found.problems[0], /^broken-fp\/\d+-000-firing\.json: /);
  assert.doesNotMatch(found.problems[0], /not json/, "never the content");
});

test("a payload file that is gone when it is read (pruned since the listing) is not a problem", async () => {
  const data = dataDir();
  const dir = join(data, "alert-payloads", "pruned-fp");
  mkdirSync(dir, { recursive: true });
  // Listed by readdir, ENOENT on read: what a prune between the two looks like
  symlinkSync(join(data, "nowhere.json"), join(dir, `${PUSHED_AT}-000-firing.json`));

  assert.deepEqual(await listPushedFirings(join(data, "alert-payloads"), 0), { pushes: [], problems: [] });
});

// Tests for the KEDB fields of an incident row (bug-list row 190). Run with: npm test
//
// 38 % of a week's incidents were logged without KEDB fields because nothing but the prompt
// asked the agents to copy them. The write path now fills them from the channel's record of
// the alert's triage (channels/kedb-triage-record.ts), and refuses a row it cannot fill.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fingerprintDir } from "../channels/alert-payload-store.js";

const SCRIPT = "scripts/incidents.sh";

function scratchDb(): string {
  return join(mkdtempSync(join(tmpdir(), "sre-incidents-kedb-")), "incidents.db");
}

function run(db: string, ...args: string[]) {
  return spawnSync("bash", [SCRIPT, ...args], { env: { ...process.env, INCIDENTS_DB: db }, encoding: "utf8" });
}

function query(db: string, sql: string): string {
  return spawnSync("sqlite3", [db, sql], { encoding: "utf8" }).stdout.trim();
}

/** What the channel leaves at triage, in the place incidents.sh looks (beside the database). */
function channelRecord(db: string, fingerprint: string, fields: Record<string, string>, raw?: string): void {
  const dir = join(dirname(db), "alert-payloads", fingerprintDir(fingerprint));
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "kedb.json"), raw ?? JSON.stringify({ recorded_at: "2026-12-11T09:00:00.000Z", ...fields }));
}

const EXACT = {
  kedb_match: "exact",
  kedb_rev: "aaaaaaa",
  kedb_id: "falco/delete-or-rename-shell-history",
  kedb_predicted_verdict: "real",
  kedb_predicted_action: "page",
};

/** A log call as a sub-agent that forgot the KEDB flags would make it. */
function logWithoutFlags(db: string, fingerprint: string | null, extra: string[] = []) {
  const fp = fingerprint === null ? [] : ["--fingerprint", fingerprint];
  return run(db, "log", "--alert", "Falco Suspicious Process", "--severity", "critical", "--verdict", "real", "--action", "pending_escalation", ...fp, ...extra);
}

function kedbColumns(db: string, id = 1): string {
  return query(db, `SELECT kedb_match, kedb_id, kedb_rev, kedb_predicted_verdict, kedb_predicted_action FROM incidents WHERE id = ${id};`);
}

test("a row without KEDB flags and without a channel record is refused, and nothing is written", () => {
  const db = scratchDb();
  const result = logWithoutFlags(db, "fp-never-seen");
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /Refused: no KEDB fields/);
  assert.match(result.stderr, /--kedb-match exact\|family\|none/);
  assert.match(result.stderr, /--kedb-match unavailable/);
  assert.equal(query(db, "SELECT COUNT(*) FROM incidents;"), "0");
});

test("a row without KEDB flags and without a fingerprint is refused", () => {
  const db = scratchDb();
  const result = logWithoutFlags(db, null);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /Refused: no KEDB fields.*--fingerprint/);
  assert.equal(query(db, "SELECT COUNT(*) FROM incidents;"), "0");
});

test("an exact match is filled from the channel record", () => {
  const db = scratchDb();
  channelRecord(db, "fp-1", EXACT);
  const result = logWithoutFlags(db, "fp-1");
  assert.equal(result.status, 0, result.stderr);
  assert.equal(kedbColumns(db), "exact|falco/delete-or-rename-shell-history|aaaaaaa|real|page");
});

test("family, none and unavailable records are filled as they are", () => {
  const db = scratchDb();
  channelRecord(db, "fp-family", { kedb_match: "family", kedb_rev: "aaaaaaa", kedb_id: "falco/_family" });
  channelRecord(db, "fp-none", { kedb_match: "none", kedb_rev: "aaaaaaa" });
  channelRecord(db, "fp-down", { kedb_match: "unavailable" });
  for (const fp of ["fp-family", "fp-none", "fp-down"]) assert.equal(logWithoutFlags(db, fp).status, 0, fp);
  assert.equal(kedbColumns(db, 1), "family|falco/_family|aaaaaaa||");
  assert.equal(kedbColumns(db, 2), "none||aaaaaaa||");
  assert.equal(kedbColumns(db, 3), "unavailable||||");
});

test("flags the caller passes win over the channel record", () => {
  const db = scratchDb();
  channelRecord(db, "fp-1", EXACT);
  const result = logWithoutFlags(db, "fp-1", ["--kedb-match", "family", "--kedb-id", "falco/_family", "--kedb-rev", "bbbbbbb"]);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(kedbColumns(db), "family|falco/_family|bbbbbbb||");
});

test("a record is found for a fingerprint that is not a plain token", () => {
  const db = scratchDb();
  const hostile = "x'); DROP TABLE incidents; -- ../..";
  channelRecord(db, hostile, EXACT);
  const result = logWithoutFlags(db, hostile);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(kedbColumns(db), "exact|falco/delete-or-rename-shell-history|aaaaaaa|real|page");
});

test("another alert's record is never used", () => {
  const db = scratchDb();
  channelRecord(db, "fp-other", EXACT);
  assert.notEqual(logWithoutFlags(db, "fp-1").status, 0);
  assert.equal(query(db, "SELECT COUNT(*) FROM incidents;"), "0");
});

test("an unreadable or malformed record is refused, not defaulted", () => {
  const db = scratchDb();
  channelRecord(db, "fp-garbage", {}, "{ not json");
  channelRecord(db, "fp-nomatch", {}, JSON.stringify({ recorded_at: "x" }));
  channelRecord(db, "fp-bogus", { kedb_match: "maybe" });
  const garbage = logWithoutFlags(db, "fp-garbage");
  assert.notEqual(garbage.status, 0);
  assert.match(garbage.stderr, /unreadable/);
  assert.notEqual(logWithoutFlags(db, "fp-nomatch").status, 0);
  const bogus = logWithoutFlags(db, "fp-bogus");
  assert.notEqual(bogus.status, 0);
  assert.match(bogus.stderr, /record .*kedb\.json is invalid: kedb_match .maybe. is not one of/);
  assert.equal(query(db, "SELECT COUNT(*) FROM incidents;"), "0");
});

test("correct still works on a row filled from the record", () => {
  const db = scratchDb();
  channelRecord(db, "fp-1", EXACT);
  assert.equal(logWithoutFlags(db, "fp-1").status, 0);
  const result = run(db, "correct", "--id", "1", "--verdict", "noise", "--by", "leo");
  assert.equal(result.status, 0, result.stderr);
  assert.equal(query(db, "SELECT operator_verdict, kedb_match FROM incidents WHERE id = 1;"), "noise|exact");
});

test("kedb-stats counts rows filled from records by kind, with zero unreported", () => {
  const db = scratchDb();
  channelRecord(db, "fp-exact", EXACT);
  channelRecord(db, "fp-none", { kedb_match: "none", kedb_rev: "aaaaaaa" });
  channelRecord(db, "fp-down", { kedb_match: "unavailable" });
  for (const fp of ["fp-exact", "fp-none", "fp-down"]) assert.equal(logWithoutFlags(db, fp).status, 0, fp);

  const result = spawnSync("bash", [SCRIPT, "kedb-stats", "--json"], {
    env: { ...process.env, INCIDENTS_DB: db, SRE_KEDB_DIR: join(dirname(db), "absent") },
    encoding: "utf8",
  });
  assert.equal(result.status, 0, result.stderr);
  const stats = JSON.parse(result.stdout);
  assert.equal(stats.alerts, 3);
  assert.equal(stats.unreported, 0);
  assert.equal(stats.exact, 1);
  assert.equal(stats.none, 1);
  assert.equal(stats.lookup_unavailable, 1);
});

// -- caller flags are used as passed, never mixed with the record --

test("a KEDB flag without --kedb-match is refused, not completed from the record", () => {
  const db = scratchDb();
  channelRecord(db, "fp-1", EXACT);
  for (const extra of [["--kedb-id", "falco/other"], ["--kedb-rev", "bbbbbbb"], ["--kedb-predicted-verdict", "noise"], ["--kedb-predicted-action", "log"]]) {
    const result = logWithoutFlags(db, "fp-1", extra);
    assert.notEqual(result.status, 0, extra.join(" "));
    assert.match(result.stderr, /--kedb-match is required/, extra.join(" "));
  }
  assert.equal(query(db, "SELECT COUNT(*) FROM incidents;"), "0");
});

test("an explicitly empty --kedb-match is refused, not read as omitted", () => {
  const db = scratchDb();
  channelRecord(db, "fp-1", EXACT);
  const result = logWithoutFlags(db, "fp-1", ["--kedb-match", ""]);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /--kedb-match is required/);
  assert.equal(query(db, "SELECT COUNT(*) FROM incidents;"), "0");
});

// -- a record is validated, and the refusal names it --

test("a record that is empty, null, without a match, not an object or invalid is refused naming the record", () => {
  const db = scratchDb();
  channelRecord(db, "fp-empty", {}, "");
  channelRecord(db, "fp-null", {}, JSON.stringify({ kedb_match: null }));
  channelRecord(db, "fp-missing", {}, JSON.stringify({ recorded_at: "x" }));
  channelRecord(db, "fp-array", {}, "[]");
  channelRecord(db, "fp-bogus", { kedb_match: "bogus" });
  channelRecord(db, "fp-badid", { kedb_match: "exact", kedb_id: "../../x" });
  channelRecord(db, "fp-numid", {}, JSON.stringify({ kedb_match: "exact", kedb_id: 4 }));
  for (const fp of ["fp-empty", "fp-null", "fp-missing", "fp-array", "fp-bogus", "fp-badid", "fp-numid"]) {
    const result = logWithoutFlags(db, fp);
    assert.notEqual(result.status, 0, fp);
    assert.match(result.stderr, /Refused: .*record .*kedb\.json/, `${fp}: ${result.stderr}`);
    assert.doesNotMatch(result.stderr, /unbound variable/, fp);
    assert.doesNotMatch(result.stderr, /Invalid --kedb/, `${fp}: a bad record is not a bad flag: ${result.stderr}`);
  }
  assert.equal(query(db, "SELECT COUNT(*) FROM incidents;"), "0");
});

// -- incidents that are not alerts --

test("an incident that is not an alert says so, and is neither unavailable nor in the alert count", () => {
  const db = scratchDb();
  const manual = logWithoutFlags(db, null, ["--kedb-match", "not_alert"]);
  assert.equal(manual.status, 0, manual.stderr);
  channelRecord(db, "fp-exact", EXACT);
  assert.equal(logWithoutFlags(db, "fp-exact").status, 0);
  assert.equal(query(db, "SELECT kedb_match FROM incidents WHERE id = 1;"), "not_alert");

  const result = spawnSync("bash", [SCRIPT, "kedb-stats", "--json"], { env: { ...process.env, INCIDENTS_DB: db, SRE_KEDB_DIR: join(dirname(db), "absent") }, encoding: "utf8" });
  const stats = JSON.parse(result.stdout);
  assert.equal(stats.alerts, 1);
  assert.equal(stats.lookup_unavailable, 0);
  assert.equal(stats.unreported, 0);
});

test("not_alert takes no other KEDB flag, and is refused for a fingerprint the channel triaged", () => {
  const db = scratchDb();
  channelRecord(db, "fp-1", EXACT);
  const mixed = logWithoutFlags(db, null, ["--kedb-match", "not_alert", "--kedb-id", "falco/_family"]);
  assert.notEqual(mixed.status, 0);
  assert.match(mixed.stderr, /not_alert/);
  const triaged = logWithoutFlags(db, "fp-1", ["--kedb-match", "not_alert"]);
  assert.notEqual(triaged.status, 0);
  assert.match(triaged.stderr, /triaged as an alert/);
  assert.equal(query(db, "SELECT COUNT(*) FROM incidents;"), "0");
});

test("the refusal for an incident with no fingerprint points to not_alert", () => {
  const result = logWithoutFlags(scratchDb(), null);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /--kedb-match not_alert/);
});

// -- one data directory --

test("an INCIDENTS_DB outside SRE_DATA_DIR is refused when the record is needed", () => {
  const db = scratchDb();
  const dataDir = mkdtempSync(join(tmpdir(), "sre-data-"));
  channelRecord(db, "fp-1", EXACT);
  const result = spawnSync("bash", [SCRIPT, "log", "--alert", "A", "--severity", "critical", "--verdict", "real", "--action", "monitoring", "--fingerprint", "fp-1"], {
    env: { ...process.env, INCIDENTS_DB: db, SRE_DATA_DIR: dataDir },
    encoding: "utf8",
  });
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /SRE_DATA_DIR/);
  assert.match(result.stderr, new RegExp(dataDir));
});

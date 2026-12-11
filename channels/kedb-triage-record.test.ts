// Tests for the per-fingerprint KEDB triage record. Run with: npm test
//
// incidents.sh fills the KEDB columns of an incident row from this file, so what matters is
// that each kind of lookup result leaves the right file, that "the KEDB could not be consulted"
// is a value of its own, and that recording never costs an alert its delivery.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fingerprintDir } from "./alert-payload-store.js";
import { createKedbLookup, type KedbAlert } from "./kedb-index.js";
import { createKedbTriageRecorder, KEDB_TRIAGE_FILE } from "./kedb-triage-record.js";
import { FALCO_FAMILY, HISTORY_ENTRY } from "./kedb-test-entries.js";

const SHA = "a".repeat(40);
const NOW = Date.UTC(2026, 11, 11, 9, 0);

function write(dir: string, path: string, content: string): void {
  mkdirSync(dirname(join(dir, path)), { recursive: true });
  writeFileSync(join(dir, path), content);
}

function checkout(): string {
  const dir = mkdtempSync(join(tmpdir(), "sre-kedb-triage-"));
  write(dir, ".git/HEAD", "ref: refs/heads/main\n");
  write(dir, ".git/refs/heads/main", `${SHA}\n`);
  write(dir, "entries/falco/_family.md", FALCO_FAMILY);
  write(dir, "entries/falco/delete-or-rename-shell-history.md", HISTORY_ENTRY);
  return dir;
}

function alert(labels: Record<string, string>): KedbAlert {
  return { labels, annotations: {} };
}

const SHELL_HISTORY = alert({ alertname: "Falco Suspicious Process", rule: "Delete or rename shell history" });
const OTHER_FALCO = alert({ alertname: "Falco Event Surge" });
const UNRELATED = alert({ alertname: "Disk Pressure" });

function recorded(dir: string, fingerprint: string): Record<string, string> {
  return JSON.parse(readFileSync(join(dir, fingerprintDir(fingerprint), KEDB_TRIAGE_FILE), "utf8"));
}

function setup() {
  const logs: string[] = [];
  const dir = join(mkdtempSync(join(tmpdir(), "sre-kedb-triage-store-")), "alert-payloads");
  const recorder = createKedbTriageRecorder({ dir, now: () => NOW, log: (line) => logs.push(line) });
  const lookup = createKedbLookup({ dir: checkout(), timeoutMs: 2000, log: () => {} });
  return { dir, logs, recorder, lookup };
}

test("an exact match is recorded with the entry, the short rev and the prediction", async () => {
  const { dir, recorder, lookup } = setup();
  await recorder.record("fp-exact", await lookup.lookup(SHELL_HISTORY));
  assert.deepEqual(recorded(dir, "fp-exact"), {
    recorded_at: new Date(NOW).toISOString(),
    kedb_match: "exact",
    kedb_rev: "aaaaaaa",
    kedb_id: "falco/delete-or-rename-shell-history",
    kedb_predicted_verdict: "real",
    kedb_predicted_action: "page",
  });
});

test("a family match is recorded with the family entry", async () => {
  const { dir, recorder, lookup } = setup();
  await recorder.record("fp-family", await lookup.lookup(OTHER_FALCO));
  const record = recorded(dir, "fp-family");
  assert.equal(record.kedb_match, "family");
  assert.equal(record.kedb_id, "falco/_family");
  assert.equal(record.kedb_rev, "aaaaaaa");
});

test("no match is recorded as none, with the rev and no entry", async () => {
  const { dir, recorder, lookup } = setup();
  await recorder.record("fp-none", await lookup.lookup(UNRELATED));
  assert.deepEqual(recorded(dir, "fp-none"), { recorded_at: new Date(NOW).toISOString(), kedb_match: "none", kedb_rev: "aaaaaaa" });
});

test("a lookup that could not run is recorded as unavailable, not as none", async () => {
  const { dir, recorder } = setup();
  const missing = createKedbLookup({ dir: join(tmpdir(), "sre-kedb-triage-missing"), timeoutMs: 2000, log: () => {} });
  await recorder.record("fp-down", await missing.lookup(SHELL_HISTORY));
  assert.deepEqual(recorded(dir, "fp-down"), { recorded_at: new Date(NOW).toISOString(), kedb_match: "unavailable" });
});

test("the latest triage of a fingerprint replaces the earlier record", async () => {
  const { dir, recorder, lookup } = setup();
  await recorder.record("fp-again", await lookup.lookup(UNRELATED));
  await recorder.record("fp-again", await lookup.lookup(SHELL_HISTORY));
  assert.equal(recorded(dir, "fp-again").kedb_match, "exact");
});

test("a fingerprint that is not a plain token is hashed, and the file is private", async () => {
  const { dir, recorder, lookup } = setup();
  const hostile = "../../etc/x y";
  await recorder.record(hostile, await lookup.lookup(UNRELATED));
  assert.match(fingerprintDir(hostile), /^h-[0-9a-f]{32}$/);
  assert.equal(recorded(dir, hostile).kedb_match, "none");
  assert.equal(statSync(join(dir, fingerprintDir(hostile), KEDB_TRIAGE_FILE)).mode & 0o777, 0o600);
});

test("a store that cannot be written is logged, never thrown", async () => {
  const blocked = join(mkdtempSync(join(tmpdir(), "sre-kedb-triage-blocked-")), "file");
  writeFileSync(blocked, "not a directory");
  const logs: string[] = [];
  const recorder = createKedbTriageRecorder({ dir: join(blocked, "alert-payloads"), log: (line) => logs.push(line) });
  await recorder.record("fp-x", { kind: "none", rev: SHA });
  assert.equal(logs.length, 1);
  assert.match(logs[0], /could not record the KEDB result of "fp-x"/);
});

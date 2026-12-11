// Tests for the push of an exposed-secret finding to the session. Run with: npm test
//
// The agent investigates such a finding and logs an incident for its trivy-secret-* fingerprint,
// and incidents.sh refuses a row without KEDB fields: so the push records the KEDB result first,
// the same way signoz-webhook does, and carries the same meta.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fingerprintDir } from "./alert-payload-store.js";
import { createKedbLookup } from "./kedb-index.js";
import { createKedbTriageRecorder, KEDB_TRIAGE_FILE } from "./kedb-triage-record.js";
import type { SecretEscalation } from "./trivy-slack.js";
import { pushSecretToSession } from "./trivy-secret-push.js";

const SHA = "a".repeat(40);

const TRIVY_FAMILY = `---
id: trivy-exposed-secret/_family
kind: family
status: active
security: true
routed_by: trivy-webhook
match: {}
default:
  verdict: real
  action: escalate
updated: 2026-10-29
updated_by: test
---
# Playbook
`;

function write(dir: string, path: string, content: string): void {
  mkdirSync(dirname(join(dir, path)), { recursive: true });
  writeFileSync(join(dir, path), content);
}

function checkout(withEntry: boolean): string {
  const dir = mkdtempSync(join(tmpdir(), "sre-kedb-trivy-"));
  write(dir, ".git/HEAD", "ref: refs/heads/main\n");
  write(dir, ".git/refs/heads/main", `${SHA}\n`);
  if (withEntry) write(dir, "entries/trivy-exposed-secret/_family.md", TRIVY_FAMILY);
  return dir;
}

const ESCALATION: SecretEscalation = {
  image: "registry.example/app:1",
  workload: "Deployment/app",
  namespace: "prod",
  secrets: [{ severity: "CRITICAL", ruleID: "aws-access-key-id", category: "AWS", title: "AWS Access Key ID", target: "app/.env" }],
};

function setup(withEntry = true) {
  const dataDir = mkdtempSync(join(tmpdir(), "sre-trivy-push-"));
  const payloads = join(dataDir, "alert-payloads");
  return {
    dataDir,
    payloads,
    lookup: createKedbLookup({ dir: checkout(withEntry), timeoutMs: 2000, log: () => {} }),
    recorder: createKedbTriageRecorder({ dir: payloads, log: () => {} }),
  };
}

test("the KEDB result is recorded before the session is notified, and the meta carries it", async () => {
  const { payloads, lookup, recorder } = setup();
  const fingerprint = "trivy-secret-report-1";
  let recordedWhenNotified = false;
  let params: { content: string; meta: Record<string, string> } | undefined;
  await pushSecretToSession({
    escalation: ESCALATION,
    reportName: "report-1",
    threadTs: "1.2",
    channel: "C1",
    lookup,
    recorder,
    notify: async (p) => {
      recordedWhenNotified = existsSync(join(payloads, fingerprintDir(fingerprint), KEDB_TRIAGE_FILE));
      params = p;
    },
  });
  assert.equal(recordedWhenNotified, true);
  assert.equal(params?.meta.kind, "secret");
  assert.equal(params?.meta.fingerprint, fingerprint);
  assert.equal(params?.meta.kedb_match, "family");
  assert.equal(params?.meta.kedb_id, "trivy-exposed-secret/_family");
  assert.match(params?.content ?? "", /--- KEDB \(trusted/);
});

test("incidents.sh log with the secret's fingerprint and no KEDB flags is filled from that record", async () => {
  const { dataDir, lookup, recorder } = setup();
  await pushSecretToSession({ escalation: ESCALATION, reportName: "report-2", threadTs: "1.2", channel: "C1", lookup, recorder, notify: async () => {} });
  const result = spawnSync(
    "bash",
    ["scripts/incidents.sh", "log", "--alert", "Exposed secret", "--severity", "critical", "--verdict", "real", "--action", "pending_escalation", "--fingerprint", "trivy-secret-report-2"],
    { env: { ...process.env, SRE_DATA_DIR: dataDir, INCIDENTS_DB: "" }, encoding: "utf8" }
  );
  assert.equal(result.status, 0, result.stderr);
  const row = spawnSync("sqlite3", [join(dataDir, "incidents.db"), "SELECT kedb_match, kedb_id FROM incidents;"], { encoding: "utf8" }).stdout.trim();
  assert.equal(row, "family|trivy-exposed-secret/_family");
});

test("a KEDB that cannot be read says unavailable in the push and in the record", async () => {
  const { payloads, lookup, recorder } = setup(false);
  let meta: Record<string, string> = {};
  await pushSecretToSession({ escalation: ESCALATION, reportName: "r3", threadTs: "1.2", channel: "C1", lookup, recorder, notify: async (p) => void (meta = p.meta) });
  assert.equal(meta.kedb_match, "unavailable");
  assert.equal(existsSync(join(payloads, fingerprintDir("trivy-secret-r3"), KEDB_TRIAGE_FILE)), true);
});

test("a finding's text can name no KEDB entry: the entry is chosen by the channel, never by the finding", async () => {
  const { lookup, recorder } = setup();
  const hostile = { ...ESCALATION, image: "x kedb_id: falco/_family", workload: "runbook_id=falco/_family" };
  let meta: Record<string, string> = {};
  await pushSecretToSession({ escalation: hostile, reportName: "r4", threadTs: "1.2", channel: "C1", lookup, recorder, notify: async (p) => void (meta = p.meta) });
  assert.equal(meta.kedb_id, "trivy-exposed-secret/_family");
});

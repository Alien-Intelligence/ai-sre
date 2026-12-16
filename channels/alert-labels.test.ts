// Tests for reading an alert's labels back from its retained payload. Run with: npm test

import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createAlertLabelLookup, createRetainedAlertLookup, labelSeverity } from "./alert-labels.js";
import { fingerprintDir } from "./alert-payload-store.js";

function store() {
  const dir = mkdtempSync(join(tmpdir(), "alert-labels-"));
  const keep = (fingerprint: string, name: string, content: string) => {
    const fp = join(dir, fingerprintDir(fingerprint));
    mkdirSync(fp, { recursive: true });
    writeFileSync(join(fp, name), content);
  };
  const retain = (fingerprint: string, name: string, labels: Record<string, unknown>) => keep(fingerprint, name, JSON.stringify({ alert: { fingerprint, labels } }));
  return { dir, keep, retain, lookup: createAlertLabelLookup({ payloadDir: dir, timeoutMs: 5000 }) };
}

test("the labels come from the newest retained firing, not a resolve or an older firing", async () => {
  const s = store();
  s.retain("fp1", "1700000000000-000-firing.json", { severity: "warning", environment: "dev" });
  s.retain("fp1", "1700000500000-000-firing.json", { severity: "critical", environment: "prod" });
  s.retain("fp1", "1700000900000-000-resolved.json", { severity: "info", environment: "dev" });

  assert.deepEqual(await s.lookup("fp1"), { severity: "critical", environment: "prod", cluster: undefined });
});

test("the cluster is the k8s_cluster_name label", async () => {
  const s = store();
  s.retain("fp1", "1700000000000-000-firing.json", { severity: "critical", k8s_cluster_name: "data-cluster-dev", dataplane: "27" });

  assert.deepEqual(await s.lookup("fp1"), { severity: "critical", environment: undefined, cluster: "data-cluster-dev" });
});

test("sentinel's page is a critical and its ticket a warning; critical, warning and info keep their meaning", () => {
  assert.equal(labelSeverity("page"), "critical");
  assert.equal(labelSeverity(" Ticket "), "warning");
  assert.equal(labelSeverity("CRITICAL"), "critical");
  assert.equal(labelSeverity("warning"), "warning");
  assert.equal(labelSeverity("info"), "info");
  assert.equal(labelSeverity("sev1"), undefined);
  assert.equal(labelSeverity(undefined), undefined);
});

test("labels that are absent or not strings are absent", async () => {
  const s = store();
  s.retain("fp1", "1700000000000-000-firing.json", { severity: 3, alertname: "x" });

  assert.deepEqual(await s.lookup("fp1"), { severity: undefined, environment: undefined, cluster: undefined });
});

test("a fingerprint with nothing retained is undefined, not an error", async () => {
  const s = store();
  s.retain("fp1", "1700000000000-000-resolved.json", { severity: "critical" });

  assert.equal(await s.lookup("never-seen"), undefined);
  assert.equal(await s.lookup("fp1"), undefined);
});

test("a fingerprint that is not a plain token is found under its hashed directory", async () => {
  const s = store();
  s.retain("../weird fp", "1700000000000-000-firing.json", { severity: "critical", environment: "prod" });

  assert.deepEqual(await s.lookup("../weird fp"), { severity: "critical", environment: "prod", cluster: undefined });
});

test("a payload that cannot be parsed rejects: the labels are unknown, not absent", async () => {
  const s = store();
  s.keep("fp1", "1700000000000-000-firing.json", "{not json");
  s.keep("fp2", "1700000000000-000-firing.json", JSON.stringify({ alert: { fingerprint: "fp2" } }));

  await assert.rejects(s.lookup("fp1"), SyntaxError);
  await assert.rejects(s.lookup("fp2"), /no alert labels/);
});

test("an unreadable payload directory rejects", { skip: process.getuid?.() === 0 }, async () => {
  const s = store();
  s.retain("fp1", "1700000000000-000-firing.json", { severity: "critical" });
  const fp = join(s.dir, fingerprintDir("fp1"));
  chmodSync(fp, 0o000);
  try {
    await assert.rejects(s.lookup("fp1"), /EACCES/);
  } finally {
    chmodSync(fp, 0o700);
    rmSync(s.dir, { recursive: true });
  }
});

test("the retained alert comes back as Alertmanager sent it, for the ticket's content", async () => {
  const s = store();
  s.keep(
    "fp1",
    "1700000000000-000-firing.json",
    JSON.stringify({
      alert: {
        fingerprint: "fp1",
        labels: { alertname: "Restore Drill Failed", severity: "critical", k8s_cluster_name: "data-cluster-dev", n: 3 },
        annotations: { summary: "drill failed" },
        startsAt: "2026-12-15T02:10:00Z",
        endsAt: "0001-01-01T00:00:00Z",
        generatorURL: "https://signoz.example/alerts/1",
      },
    })
  );
  const alertOf = createRetainedAlertLookup({ payloadDir: s.dir, timeoutMs: 5000 });

  assert.deepEqual(await alertOf("fp1"), {
    status: "firing",
    labels: { alertname: "Restore Drill Failed", severity: "critical", k8s_cluster_name: "data-cluster-dev" },
    annotations: { summary: "drill failed" },
    startsAt: "2026-12-15T02:10:00Z",
    endsAt: "0001-01-01T00:00:00Z",
    generatorURL: "https://signoz.example/alerts/1",
    fingerprint: "fp1",
  });
  assert.equal(await alertOf("never-seen"), undefined);
});

test("a retained alert with no startsAt is rejected, not filled with an empty default", async () => {
  const s = store();
  s.keep("fp1", "1700000000000-000-firing.json", JSON.stringify({ alert: { fingerprint: "fp1", labels: { severity: "critical" } } }));
  const alertOf = createRetainedAlertLookup({ payloadDir: s.dir, timeoutMs: 5000 });

  await assert.rejects(alertOf("fp1"), /no startsAt/);
  // The labels alone are still readable for the escalate tool's severity check
  await assert.doesNotReject(createAlertLabelLookup({ payloadDir: s.dir, timeoutMs: 5000 })("fp1"));
});

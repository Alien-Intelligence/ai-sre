// Tests for the ticket of a legacy critical the session logs as real. Run with: npm test
//
// Leo, 12-16: "any critical the session judges real gets a ticket". The verdict is written by
// scripts/incidents.sh into incidents.db; the channel that owns the legacy ticket record (slack-sre)
// reads new rows and files through the same ticketer the escalate tool uses, so the two triggers
// share one record and one writer.

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AlertmanagerAlert } from "./alert-delivery.js";
import { createAlertTicketer } from "./alert-ticket.js";
import type { AlertTicketRecord } from "./alert-ticket-store.js";
import { createIncidentTicketSweep } from "./incident-tickets.js";
import type { JiraClient, NewJiraIssue } from "./jira-client.js";
import { runEscalateTool } from "./escalate-tool.js";
import type { EscalateOutcome } from "./escalator.js";

const FP = "136ef62118500e17";

function legacy(labels: Record<string, string> = {}): AlertmanagerAlert {
  return {
    status: "firing",
    labels: { alertname: "Data Plane Backups: Restore Drill Failed", severity: "critical", k8s_cluster_name: "data-cluster-dev", dataplane: "27", ...labels },
    annotations: {},
    startsAt: "2026-12-15T02:10:00Z",
    endsAt: "0001-01-01T00:00:00Z",
    fingerprint: FP,
  };
}

function fakeJira() {
  const created: NewJiraIssue[] = [];
  const comments: string[] = [];
  const jira: JiraClient = {
    async search() {
      return [];
    },
    async getIssue(key) {
      return { key, done: false };
    },
    async createIssue(issue) {
      created.push(issue);
      return `SDS-${100 + created.length}`;
    },
    async linkTypes() {
      return ["Relates"];
    },
    async linkIssues() {},
    async addComment(_key, body) {
      comments.push(JSON.stringify(body));
    },
    browseUrl: (key) => `https://example.atlassian.net/browse/${key}`,
  };
  return { jira, created, comments };
}

function world(retained: Record<string, AlertmanagerAlert | undefined | Error> = { [FP]: legacy() }) {
  const dir = mkdtempSync(join(tmpdir(), "incident-tickets-"));
  const dbPath = join(dir, "incidents.db");
  const markPath = join(dir, "mark.json");
  const sql = (statement: string) => execFileSync("sqlite3", [dbPath, statement], { encoding: "utf8" });
  sql(
    "CREATE TABLE incidents (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT, alert_name TEXT NOT NULL, fingerprint TEXT, severity TEXT NOT NULL, status TEXT NOT NULL, verdict TEXT NOT NULL, action TEXT NOT NULL, cause TEXT);"
  );
  const log = (id: string, fp: string | null, verdict: string, action = "logged", name = "Data Plane Backups: Restore Drill Failed") =>
    sql(`INSERT INTO incidents (alert_name, fingerprint, severity, status, verdict, action, cause) VALUES ('${name}', ${fp === null ? "NULL" : `'${fp}'`}, 'critical', 'firing', '${verdict}', '${action}', 'cause of ${id}');`);
  const { jira, created, comments } = fakeJira();
  const records = new Map<string, AlertTicketRecord>();
  const logs: string[] = [];
  const ticketer = createAlertTicketer({ jira, records, persist: () => {}, callTimeoutMs: 100, budgetMs: 1000, log: (line) => logs.push(line) });
  const alertOf = async (fingerprint: string) => {
    const found = retained[fingerprint];
    if (found instanceof Error) throw found;
    return found;
  };
  const sweep = createIncidentTicketSweep({ dbPath, markPath, timeoutMs: 5000, alertOf, ticketer, log: (line) => logs.push(line) });
  return { sql, log, created, comments, records, logs, ticketer, alertOf, sweep, markPath, dbPath };
}

test("a legacy critical logged as real gets exactly one ticket, with the incident's cause as the reason; a second sweep and an escalate file nothing more", async () => {
  const w = world();
  await w.sweep.run(); // first run: history before the sweep existed is never ticketed
  w.log("1", FP, "real");

  const first = await w.sweep.run();
  assert.equal(w.created.length, 1);
  assert.equal(first.filed, 1);
  assert.ok(JSON.stringify(w.created[0].description).includes("cause of 1"));

  const again = await w.sweep.run();
  assert.equal(again.filed, 0);
  assert.equal(w.created.length, 1);

  // The escalate tool on the same fingerprint, a joined thread: nothing new
  const joined: EscalateOutcome = { kind: "deduplicated", channel: "C1", ts: "1.2", page: { status: "not_needed" } };
  const answer = await runEscalateTool(
    { alert_fingerprint: FP, alert_name: "x", severity: "critical", environment: "dev", message: "m" },
    { escalator: { escalate: async () => joined }, tickets: { alertOf: w.alertOf, ticketer: w.ticketer }, log: () => {} }
  );
  assert.equal(answer.isError, false);
  assert.equal(w.created.length, 1);
  assert.equal(w.comments.length, 0);
});

test("the other order holds too: an escalate that filed first leaves the sweep nothing to file", async () => {
  const w = world();
  await w.sweep.run();
  const posted: EscalateOutcome = { kind: "posted", channel: "C1", ts: "1.2", superseded: undefined, recovered: false };
  await runEscalateTool(
    { alert_fingerprint: FP, alert_name: "x", severity: "critical", environment: "dev", message: "m" },
    { escalator: { escalate: async () => posted }, tickets: { alertOf: w.alertOf, ticketer: w.ticketer }, log: () => {} }
  );
  w.log("1", FP, "real", "escalated");

  const result = await w.sweep.run();

  assert.equal(w.created.length, 1);
  assert.equal(result.filed, 0);
});

test("a warning judged real, a noise verdict and every other benign verdict get no ticket", async () => {
  const w = world({ [FP]: legacy(), ffff: legacy({ severity: "warning" }) });
  await w.sweep.run();
  w.log("1", "ffff", "real");
  for (const verdict of ["noise", "false_positive", "known_issue", "flapping"]) w.log("2", FP, verdict);

  const result = await w.sweep.run();

  assert.equal(w.created.length, 0);
  assert.equal(result.filed, 0);
});

test("a row with no fingerprint, or whose payload is gone or unreadable, is not ticketed and is logged", async () => {
  const w = world({ gone: undefined, broken: new Error("EACCES") });
  await w.sweep.run();
  w.log("1", null, "real");
  w.log("2", "", "real");
  w.log("3", "gone", "real");
  w.log("4", "broken", "real");

  await w.sweep.run();

  assert.equal(w.created.length, 0);
  assert.equal(w.logs.filter((line) => /not ticketed/.test(line)).length, 4, w.logs.join("\n"));
  assert.ok(w.logs.some((line) => /no fingerprint/.test(line)));
  assert.ok(w.logs.some((line) => /no retained alert/.test(line)));
  assert.ok(w.logs.some((line) => /EACCES/.test(line)));
});

test("a sentinel-class alert logged as real keeps its own path: no legacy ticket", async () => {
  const w = world({ [FP]: legacy({ sentinel_class: "journey" }) });
  await w.sweep.run();
  w.log("1", FP, "real");

  await w.sweep.run();

  assert.equal(w.created.length, 0);
});

test("the high-water mark persists: a restarted sweep does not re-read what it has done, and finds only newer rows", async () => {
  const w = world();
  await w.sweep.run();
  w.log("1", FP, "real");
  await w.sweep.run();
  assert.equal(JSON.parse(readFileSync(w.markPath, "utf8")).lastId, 1);

  const restarted = createIncidentTicketSweep({ dbPath: w.dbPath, markPath: w.markPath, timeoutMs: 5000, alertOf: w.alertOf, ticketer: w.ticketer, log: (line) => w.logs.push(line) });
  w.log("2", FP, "real");
  const result = await restarted.run();

  assert.equal(result.examined, 1);
  assert.equal(w.created.length, 1, "the same fingerprint again is the recorded issue, not a second one");
});

test("a Jira failure leaves the row to the next sweep, which files it; the failure is logged", async () => {
  const w = world();
  await w.sweep.run();
  w.log("1", FP, "real");
  let down = true;
  const failing = createAlertTicketer({
    jira: {
      ...fakeJira().jira,
      search: async () => {
        if (down) throw new Error("Jira search failed with HTTP 503");
        return [];
      },
      createIssue: async (issue) => {
        w.created.push(issue);
        return "SDS-1";
      },
    },
    records: w.records,
    persist: () => {},
    callTimeoutMs: 100,
    budgetMs: 1000,
    log: (line) => w.logs.push(line),
  });
  const sweep = createIncidentTicketSweep({ dbPath: w.dbPath, markPath: w.markPath, timeoutMs: 5000, alertOf: w.alertOf, ticketer: failing, log: (line) => w.logs.push(line) });

  const failed = await sweep.run();
  assert.equal(failed.failed, 1);
  assert.equal(w.created.length, 0);
  assert.ok(w.logs.some((line) => /ERROR/.test(line) && /503/.test(line)));

  down = false;
  const retried = await sweep.run();
  assert.equal(retried.filed, 1);
  assert.equal(w.created.length, 1);
});

test("a database that does not exist yet is not an error and writes no mark", async () => {
  const w = world();
  const sweep = createIncidentTicketSweep({ dbPath: join(tmpdir(), "no-such-dir", "incidents.db"), markPath: w.markPath, timeoutMs: 5000, alertOf: w.alertOf, ticketer: w.ticketer, log: () => {} });

  const result = await sweep.run();

  assert.equal(result.examined, 0);
  assert.equal(existsSync(w.markPath), false);
});

test("the usual order: the sweep files, then escalate posts new for the same firing: one issue, no comment, and the answer says so", async () => {
  const w = world();
  await w.sweep.run();
  w.log("1", FP, "real");
  await w.sweep.run();
  const posted: EscalateOutcome = { kind: "posted", channel: "C1", ts: "1.2", superseded: undefined, recovered: false };

  const answer = await runEscalateTool(
    { alert_fingerprint: FP, alert_name: "x", severity: "critical", environment: "dev", message: "m" },
    { escalator: { escalate: async () => posted }, tickets: { alertOf: w.alertOf, ticketer: w.ticketer }, log: () => {} }
  );

  assert.equal(w.created.length, 1);
  assert.equal(w.comments.length, 0);
  assert.match(answer.content[0].text, /already filed for this firing/);
});

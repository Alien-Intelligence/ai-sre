// Tests for the escalate tool's mapping of every outcome to a tool result. Run with: npm test
//
// Agentic tool rule: a failure becomes a result the model reads (isError), never a throw that
// aborts the turn. A refused escalation must reach the model with its reason.

import { test } from "node:test";
import assert from "node:assert/strict";
import type { AlertmanagerAlert } from "./alert-delivery.js";
import type { AlertTicketer, TicketOutcome } from "./alert-ticket.js";
import { runEscalateTool } from "./escalate-tool.js";
import type { EscalateOutcome, EscalateRefusal, Escalator } from "./escalator.js";
import { SlackPostRejected } from "./slack-poster.js";
import { OperationTimeoutError } from "./with-timeout.js";

const ARGS = { alert_fingerprint: "fp1", alert_name: "WAL Archiving", severity: "warning", environment: "prod", message: "m" };

function run(escalate: Escalator["escalate"], args: unknown = ARGS) {
  const logs: string[] = [];
  const result = runEscalateTool(args, { escalator: { escalate }, tickets: { alertOf: async () => undefined, ticketer: { ticketLegacy: async () => undefined } }, log: (line) => logs.push(line) });
  return { result, logs };
}

test("a refused escalation is an error result carrying the reason the model must act on", async () => {
  const refusal: EscalateRefusal = { kind: "refused", reason: "escalate refused, nothing was posted: prod critical, escalate it as critical" };
  const { result } = run(async () => refusal);

  const answer = await result;
  assert.equal(answer.isError, true);
  assert.equal(answer.content[0].text, refusal.reason);
});

test("a posted escalation is a success result naming its thread", async () => {
  const outcome: EscalateOutcome = { kind: "posted", channel: "C1", ts: "1.2", superseded: undefined, recovered: false };
  const answer = await run(async () => outcome).result;

  assert.equal(answer.isError, false);
  assert.match(answer.content[0].text, /posted a new top-level escalation/);
  assert.match(answer.content[0].text, /"thread_ts":"1\.2"/);
});

test("a failed page into a waiting thread is an error result", async () => {
  const outcome: EscalateOutcome = { kind: "deduplicated", channel: "C1", ts: "1.2", page: { status: "failed", reason: "ratelimited" } };
  const answer = await run(async () => outcome).result;

  assert.equal(answer.isError, true);
  assert.match(answer.content[0].text, /ratelimited/);
});

test("a Slack rejection, a timeout and any other failure are error results, never a throw", async () => {
  for (const err of [new SlackPostRejected("channel_not_found"), new OperationTimeoutError("slack chat.postMessage", 20_000), new Error("boom")]) {
    const { result } = run(async () => {
      throw err;
    });
    const answer = await result;
    assert.equal(answer.isError, true, String(err));
    assert.ok(answer.content[0].text.length > 0);
  }
});

test("malformed arguments and Trivy fingerprints are refused as results without reaching the escalator", async () => {
  let called = 0;
  const escalate: Escalator["escalate"] = async () => {
    called++;
    throw new Error("must not be called");
  };

  const malformed = await run(escalate, { ...ARGS, severity: "page" }).result;
  const trivy = await run(escalate, { ...ARGS, alert_fingerprint: "trivy-image-abc" }).result;

  assert.equal(malformed.isError, true);
  assert.match(malformed.content[0].text, /severity/);
  assert.equal(trivy.isError, true);
  assert.equal(called, 0);
});

// -- Legacy critical tickets (Leo, 12-16): the escalate tool is where the session declares an alert real ----


const LEGACY: AlertmanagerAlert = {
  status: "firing",
  labels: { alertname: "Data Plane Backups: Restore Drill Failed", severity: "critical", k8s_cluster_name: "data-cluster-dev" },
  annotations: {},
  startsAt: "2026-12-15T02:10:00Z",
  endsAt: "0001-01-01T00:00:00Z",
  fingerprint: "fp1",
};
const POSTED: EscalateOutcome = { kind: "posted", channel: "C1", ts: "1.2", superseded: undefined, recovered: false };
const FILED: TicketOutcome = { status: "filed", issueKey: "SDS-9", url: "https://example.atlassian.net/browse/SDS-9", created: true, regressionOf: undefined, warning: undefined };

function runWithTickets(
  outcome: EscalateOutcome | EscalateRefusal | Error,
  tickets: { alert?: AlertmanagerAlert | undefined | Error; ticket?: TicketOutcome | undefined | Error } = {}
) {
  const filings: Array<{ alert: AlertmanagerAlert; reason: string; onlyIfUnrecorded: boolean | undefined }> = [];
  const ticketer: Pick<AlertTicketer, "ticketLegacy"> = {
    async ticketLegacy(alert, reason, options) {
      filings.push({ alert, reason, onlyIfUnrecorded: options?.onlyIfUnrecorded });
      if (tickets.ticket instanceof Error) throw tickets.ticket;
      return tickets.ticket;
    },
  };
  const logs: string[] = [];
  const result = runEscalateTool(ARGS, {
    escalator: {
      escalate: async () => {
        if (outcome instanceof Error) throw outcome;
        return outcome;
      },
    },
    tickets: {
      alertOf: async () => {
        if (tickets.alert instanceof Error) throw tickets.alert;
        return "alert" in tickets ? tickets.alert : LEGACY;
      },
      ticketer,
    },
    log: (line) => logs.push(line),
  });
  return { result, filings, logs };
}

test("a new escalation files the legacy critical's issue with the session's message as the reason, and names it", async () => {
  const { result, filings } = runWithTickets(POSTED, { ticket: FILED });

  const answer = await result;
  assert.equal(answer.isError, false);
  assert.match(answer.content[0].text, /SDS-9/);
  assert.equal(filings.length, 1);
  assert.equal(filings[0].reason, "m");
  assert.equal(filings[0].onlyIfUnrecorded, undefined);
});

test("joining a waiting thread only retries a filing that has no record: onlyIfUnrecorded", async () => {
  const joined: EscalateOutcome = { kind: "deduplicated", channel: "C1", ts: "1.2", page: { status: "not_needed" } };
  const { result, filings } = runWithTickets(joined, { ticket: undefined });

  const answer = await result;
  assert.equal(answer.isError, false);
  assert.deepEqual(filings.map((f) => f.onlyIfUnrecorded), [true]);
  assert.doesNotMatch(answer.content[0].text, /SDS-/);
});

test("nothing is filed when the escalation was refused, failed, or there is no retained alert", async () => {
  const refused = runWithTickets({ kind: "refused", reason: "escalate refused, nothing was posted: x" });
  const failed = runWithTickets(new SlackPostRejected("channel_not_found"));
  const none = runWithTickets(POSTED, { alert: undefined });

  await Promise.all([refused.result, failed.result, none.result]);
  assert.equal(refused.filings.length + failed.filings.length + none.filings.length, 0);
});

test("a ticket that could not be filed never drops the escalation: it is posted, the failure is in the result and the log, and a retry is offered", async () => {
  for (const ticket of [{ status: "failed", reason: "Jira search failed with HTTP 503" } as TicketOutcome, new Error("boom")]) {
    const { result, logs } = runWithTickets(POSTED, { ticket });
    const answer = await result;

    assert.match(answer.content[0].text, /escalated: posted a new top-level escalation/);
    assert.match(answer.content[0].text, /SDS ticket was NOT filed/);
    assert.match(answer.content[0].text, /503|boom/);
    assert.match(answer.content[0].text, /call escalate again/i);
    assert.ok(logs.some((line) => /ticket/i.test(line) && /503|boom/.test(line)), logs.join("\n"));
  }
});

test("a retained alert that cannot be read does not drop the escalation either", async () => {
  const { result } = runWithTickets(POSTED, { alert: new Error("EACCES") });

  const answer = await result;
  assert.match(answer.content[0].text, /escalated: posted/);
  assert.match(answer.content[0].text, /SDS ticket was NOT filed/);
  assert.match(answer.content[0].text, /EACCES/);
});

// -- Review fixes ------------------------------------------------------------------------------

test("a re-page that supersedes a stale thread, or adopts a post that timed out, is not a new firing: onlyIfUnrecorded", async () => {
  const superseded: EscalateOutcome = { kind: "posted", channel: "C1", ts: "1.2", superseded: { ts: "0.9", reason: "the earlier thread has waited 3 h unacknowledged" }, recovered: false };
  const recovered: EscalateOutcome = { kind: "posted", channel: "C1", ts: "1.2", superseded: undefined, recovered: true };
  for (const outcome of [superseded, recovered]) {
    const { result, filings } = runWithTickets(outcome, { ticket: undefined });
    await result;
    assert.deepEqual(filings.map((f) => f.onlyIfUnrecorded), [true]);
  }
});

test("a critical escalated below its label (lowered_from critical) still gets its ticket: lowering never cancels it", async () => {
  const filings: string[] = [];
  const answer = await runEscalateTool(
    { ...ARGS, severity: "warning", environment: "dev", lowered_from: "critical", lower_reason: "dev canary" },
    {
      escalator: { escalate: async () => POSTED },
      tickets: {
        alertOf: async () => LEGACY,
        ticketer: {
          ticketLegacy: async (alert) => {
            filings.push(alert.labels.severity);
            return FILED;
          },
        },
      },
      log: () => {},
    }
  );

  assert.equal(answer.isError, false);
  assert.deepEqual(filings, ["critical"]);
  assert.match(answer.content[0].text, /SDS-9/);
});

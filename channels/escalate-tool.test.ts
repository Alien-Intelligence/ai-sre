// Tests for the escalate tool's mapping of every outcome to a tool result. Run with: npm test
//
// Agentic tool rule: a failure becomes a result the model reads (isError), never a throw that
// aborts the turn. A refused escalation must reach the model with its reason.

import { test } from "node:test";
import assert from "node:assert/strict";
import { runEscalateTool } from "./escalate-tool.js";
import type { EscalateOutcome, EscalateRefusal, Escalator } from "./escalator.js";
import { SlackPostRejected } from "./slack-poster.js";
import { OperationTimeoutError } from "./with-timeout.js";

const ARGS = { alert_fingerprint: "fp1", alert_name: "WAL Archiving", severity: "warning", environment: "prod", message: "m" };

function run(escalate: Escalator["escalate"], args: unknown = ARGS) {
  const logs: string[] = [];
  const result = runEscalateTool(args, { escalator: { escalate }, log: (line) => logs.push(line) });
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

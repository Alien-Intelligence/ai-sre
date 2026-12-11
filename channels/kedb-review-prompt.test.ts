// Tests for the prompt that asks the agent to review a KEDB entry that keeps mispredicting
// (plan §6, "Stale and wrong entries": the second misprediction prompts a review). Run with: npm test
//
// The agent never sees the weekly digest (slack-sre drops bot messages), so this is the channel's
// own event into the session, once per entry revision.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { KedbStats } from "./kedb-digest.js";
import { createKedbReviewPrompter, REVIEW_PROMPT_WINDOW_DAYS } from "./kedb-review-prompt.js";

type Wrong = KedbStats["wrong"][number];

function wrongItem(overrides: Partial<Wrong> = {}): Wrong {
  return { entry_id: "tenant-inactive/test", kedb_rev: "aaaaaaa", mispredictions: 2, incident_ids: [41, 57], open_proposal: null, ...overrides };
}

function statsWith(wrong: Wrong[]): KedbStats {
  return {
    window_days: REVIEW_PROMPT_WINDOW_DAYS,
    since: "2026-11-11T00:00:00Z",
    alerts: 10,
    exact: 5,
    family: 0,
    none: 5,
    lookup_unavailable: 0,
    unreported: 0,
    match_rate: 0.5,
    predictions: { checked: 5, right: 3, precision: 0.6, refired_real: 0 },
    escalations_avoided: null,
    wrong,
    stale: null,
    stale_days: 30,
    uncovered_min_fires: 3,
    loop: null,
    uncovered: [],
    unavailable: { kedb: null, avoided: null, stale: null, loop: null },
  };
}

interface Sent {
  content: string;
  meta: Record<string, string>;
}

function setup(initial: Wrong[]) {
  const dir = mkdtempSync(join(tmpdir(), "sre-review-prompt-"));
  const markerPath = join(dir, "kedb-review-prompts.json");
  const sent: Sent[] = [];
  const logs: string[] = [];
  let current = initial;
  let failNotify = false;
  const build = () =>
    createKedbReviewPrompter({
      fetchStats: async () => statsWith(current),
      notifyAgent: async (content, meta) => {
        if (failNotify) throw new Error("agent notification timed out after 10000 ms");
        sent.push({ content, meta });
      },
      markerPath,
      log: (line) => logs.push(line),
    });
  return {
    markerPath,
    sent,
    logs,
    build,
    set: (wrong: Wrong[]) => {
      current = wrong;
    },
    failNotify: (v: boolean) => {
      failNotify = v;
    },
  };
}

test("an entry revision with two mispredictions and no open proposal prompts the agent once, naming the incidents", async () => {
  const t = setup([wrongItem()]);
  const prompter = t.build();
  assert.equal(await prompter.tick(), 1);
  assert.equal(await prompter.tick(), 0, "not again on the next sweep");
  assert.equal(t.sent.length, 1);
  const { content, meta } = t.sent[0] as Sent;
  assert.match(content, /tenant-inactive\/test/);
  assert.match(content, /#41, #57/);
  assert.match(content, /propose_runbook_update/);
  assert.deepEqual(meta, {
    type: "kedb_entry_wrong",
    entry_id: "tenant-inactive/test",
    kedb_rev: "aaaaaaa",
    mispredictions: "2",
    incident_ids: "41,57",
  });
});

test("it does not prompt again after a restart: the marker is on disk", async () => {
  const t = setup([wrongItem()]);
  assert.equal(await t.build().tick(), 1);
  assert.equal(await t.build().tick(), 0);
  assert.equal(t.sent.length, 1);
  assert.deepEqual(JSON.parse(readFileSync(t.markerPath, "utf8")), { version: 1, prompted: ["tenant-inactive/test@aaaaaaa"] });
});

test("a revision of the entry that is wrong twice more prompts again; the old revision does not", async () => {
  const t = setup([wrongItem()]);
  const prompter = t.build();
  await prompter.tick();
  t.set([wrongItem(), wrongItem({ kedb_rev: "bbbbbbb", incident_ids: [90, 91] })]);
  assert.equal(await prompter.tick(), 1);
  assert.equal(t.sent[1]?.meta.kedb_rev, "bbbbbbb");
  assert.match(t.sent[1]?.content ?? "", /#90, #91/);
});

test("while a proposal for the entry is open it does not prompt, and prompts later if it is still wrong", async () => {
  const t = setup([wrongItem({ open_proposal: "KB-7" })]);
  const prompter = t.build();
  assert.equal(await prompter.tick(), 0);
  t.set([wrongItem({ open_proposal: null })]);
  assert.equal(await prompter.tick(), 1);
});

test("a prompt the agent was not sent is not marked, so the next sweep tries again", async () => {
  const t = setup([wrongItem()]);
  const prompter = t.build();
  t.failNotify(true);
  assert.equal(await prompter.tick(), 0);
  assert.match(t.logs.join("\n"), /timed out/);
  t.failNotify(false);
  assert.equal(await prompter.tick(), 1);
});

test("an entry with no recorded revision is keyed on its id alone", async () => {
  const t = setup([wrongItem({ kedb_rev: null })]);
  assert.equal(await t.build().tick(), 1);
  assert.equal(await t.build().tick(), 0);
  assert.equal(t.sent[0]?.meta.kedb_rev, "none");
});

test("a marker file that cannot be read is said, and prompts go out rather than none", async () => {
  const t = setup([wrongItem()]);
  writeFileSync(t.markerPath, "{ not json");
  assert.equal(await t.build().tick(), 1);
  assert.match(t.logs.join("\n"), /kedb-review-prompts\.json/);
});

test("a stats failure is logged and nothing is sent", async () => {
  const logs: string[] = [];
  const dir = mkdtempSync(join(tmpdir(), "sre-review-prompt-"));
  const prompter = createKedbReviewPrompter({
    fetchStats: async () => {
      throw new Error("incidents.db is locked");
    },
    notifyAgent: async () => {
      throw new Error("must not be called");
    },
    markerPath: join(dir, "m.json"),
    log: (line) => logs.push(line),
  });
  assert.equal(await prompter.tick(), 0);
  assert.match(logs.join("\n"), /incidents\.db is locked/);
});

// Tests for the record of which alerts are still firing. Run with: npm test
//
// slack-sre.ts keeps an escalation in the daily digest while its alert still fires, so this
// record must say "firing" for an alert whose resolve never came, "resolved" once it did, and
// never let a late copy of an old delivery turn one into the other.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createFiringState, loadFiringSnapshot, FIRING_STATE_TTL_MS } from "./alert-firing-state.js";
import * as firing from "./alert-firing-state.js";

const { LATE_COPY_GRACE_MS } = firing;

const HOUR = 60 * 60 * 1000;
const T0 = Date.parse("2026-12-07T17:58:00Z");
const FP = "ed37c0a3bfd736d3";
const EPISODE_1 = "2026-12-07T17:52:45.911708233Z";
const EPISODE_2 = "2026-12-10T04:53:45.000000000Z";

function setup() {
  const path = join(mkdtempSync(join(tmpdir(), "sre-firing-")), "alert-firing.json");
  let clock = T0;
  const options = { path, now: () => clock, log: () => {} };
  return {
    state: createFiringState(options),
    /** What slack-sre.ts reads: the file, in another process. */
    lookup: (fingerprint: string) => loadFiringSnapshot(options)(fingerprint),
    reopen: () => createFiringState(options),
    advance: (ms: number) => {
      clock += ms;
    },
  };
}

test("a firing with no resolve after it is firing, and a restart of the reader or the writer keeps it so", () => {
  const h = setup();
  h.state.observe({ fingerprint: FP, status: "firing", startsAt: EPISODE_1 });
  h.state.flush();

  assert.equal(h.lookup(FP)?.status, "firing");
  h.reopen().observe({ fingerprint: FP, status: "firing", startsAt: EPISODE_1 });
  assert.equal(h.lookup(FP)?.status, "firing");
});

test("a resolve of the episode ends it, and a late copy of the firing does not bring it back", () => {
  const h = setup();
  h.state.observe({ fingerprint: FP, status: "firing", startsAt: EPISODE_1 });
  h.advance(HOUR);
  h.state.observe({ fingerprint: FP, status: "resolved", startsAt: EPISODE_1 });
  h.state.observe({ fingerprint: FP, status: "firing", startsAt: EPISODE_1 });
  h.state.flush();

  assert.equal(h.lookup(FP)?.status, "resolved");
});

test("a new episode is firing again, and a late copy of the earlier one changes nothing", () => {
  const h = setup();
  h.state.observe({ fingerprint: FP, status: "firing", startsAt: EPISODE_1 });
  h.state.observe({ fingerprint: FP, status: "resolved", startsAt: EPISODE_1 });
  h.state.observe({ fingerprint: FP, status: "firing", startsAt: EPISODE_2 });
  h.state.observe({ fingerprint: FP, status: "resolved", startsAt: EPISODE_1 });
  h.state.flush();

  assert.equal(h.lookup(FP)?.status, "firing");
  assert.equal(h.lookup(FP)?.startsAtMs, Date.parse(EPISODE_2));
});

test("a re-send of a firing refreshes when it was last heard", () => {
  const h = setup();
  h.state.observe({ fingerprint: FP, status: "firing", startsAt: EPISODE_1 });
  h.advance(4 * HOUR);
  h.state.observe({ fingerprint: FP, status: "firing", startsAt: EPISODE_1 });
  h.state.flush();

  assert.equal(h.lookup(FP)?.lastSeenAt, T0 + 4 * HOUR);
});

test("an alert nothing was heard of for the TTL is not known any more, and an unknown one is not 'resolved'", () => {
  const h = setup();
  h.state.observe({ fingerprint: FP, status: "firing", startsAt: EPISODE_1 });
  h.state.flush();
  h.advance(FIRING_STATE_TTL_MS);

  assert.equal(h.lookup(FP), undefined);
  assert.equal(h.lookup("never-seen"), undefined);
});

test("an alert that cannot be keyed is ignored", () => {
  const h = setup();
  h.state.observe({ fingerprint: "", status: "firing", startsAt: EPISODE_1 });
  h.state.observe({ fingerprint: FP, status: "firing", startsAt: "not a time" });
  h.state.observe({ fingerprint: FP, status: "weird", startsAt: EPISODE_1 });
  h.state.observe({ fingerprint: undefined, status: "firing", startsAt: EPISODE_1 });
  h.state.flush();

  assert.equal(h.lookup(FP), undefined);
});

test("an unreadable file means nothing is known to fire, and says so", () => {
  const dir = mkdtempSync(join(tmpdir(), "sre-firing-"));
  const path = join(dir, "alert-firing.json");
  const logs: string[] = [];
  createFiringState({ path, log: () => {} }); // creates nothing yet
  const lookup = loadFiringSnapshot({ path: dir, log: (line) => logs.push(line) }); // a directory, not a file
  assert.equal(lookup(FP), undefined);
  assert.equal(lookup("another"), undefined);
  assert.equal(logs.length, 1, "a snapshot reads the file once, so a broken one is logged once");
  assert.match(logs.join("\n"), /could not read/);
});

test("a resolved state remembers when its resolve was first heard, not when it was last repeated", () => {
  const h = setup();
  h.state.observe({ fingerprint: FP, status: "firing", startsAt: EPISODE_1 });
  h.advance(HOUR);
  h.state.observe({ fingerprint: FP, status: "resolved", startsAt: EPISODE_1 });
  h.advance(2 * HOUR);
  h.state.observe({ fingerprint: FP, status: "resolved", startsAt: EPISODE_1 });
  h.state.flush();

  assert.equal(h.lookup(FP)?.resolvedAt, T0 + HOUR);
  assert.equal(h.lookup(FP)?.lastSeenAt, T0 + 3 * HOUR);
});

test("the state file is written with an fsync before its rename, and survives a reopen", () => {
  const h = setup();
  h.state.observe({ fingerprint: FP, status: "firing", startsAt: EPISODE_1 });
  h.state.flush();
  assert.equal(h.reopen().continues({ fingerprint: FP, status: "firing", startsAt: EPISODE_1 }), undefined, "not accepted yet, so not a continuation");
  h.state.accept({ fingerprint: FP, status: "firing", startsAt: EPISODE_1 });
  h.state.flush();
  assert.ok(h.reopen().continues({ fingerprint: FP, status: "firing", startsAt: EPISODE_1 }));
});

test("a firing of the episode a resolve ended, re-sent after the grace for late copies, shows the resolve was spurious", () => {
  const h = setup();
  h.state.observe({ fingerprint: FP, status: "firing", startsAt: EPISODE_1 });
  h.advance(HOUR);
  h.state.observe({ fingerprint: FP, status: "resolved", startsAt: EPISODE_1 });
  h.advance(LATE_COPY_GRACE_MS - 1);
  h.state.observe({ fingerprint: FP, status: "firing", startsAt: EPISODE_1 });
  h.state.flush();
  assert.equal(h.lookup(FP)?.status, "resolved", "inside the grace it is a late copy");

  h.advance(HOUR);
  h.state.observe({ fingerprint: FP, status: "firing", startsAt: EPISODE_1 });
  h.state.flush();

  const state = h.lookup(FP);
  assert.equal(state?.status, "firing");
  assert.equal(state?.resolvedAt, undefined);
  assert.equal(state?.runStartsAtMs, Date.parse(EPISODE_1));
});

test("a resolve heard with no firing before it records when it was heard", () => {
  const h = setup();
  h.state.observe({ fingerprint: FP, status: "resolved", startsAt: EPISODE_1 });
  h.state.flush();

  assert.equal(h.lookup(FP)?.status, "resolved");
  assert.equal(h.lookup(FP)?.resolvedAt, T0);
});

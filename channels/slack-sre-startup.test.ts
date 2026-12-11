// Startup checks of the slack-sre channel that run before it connects to anything. Run with: npm test

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";

const SLACK_ENV = {
  SLACK_BOT_TOKEN: "xoxb-test",
  SLACK_APP_TOKEN: "xapp-test",
  SRE_SLACK_CHANNEL: "C0TEST",
  SRE_OPERATORS: "U1:Leo",
  SRE_KEDB_APPROVERS: "U1",
};

function startSlack(env: Record<string, string | undefined>) {
  return spawnSync(process.execPath, ["--import", "tsx", "channels/slack-sre.ts"], {
    env: { ...process.env, ...SLACK_ENV, ...env },
    encoding: "utf8",
    timeout: 15_000,
  });
}

for (const hour of ["24", "-1", "8.5", "eight", " "]) {
  test(`channels/slack-sre.ts refuses KEDB_DIGEST_HOUR_UTC=${JSON.stringify(hour)}`, () => {
    const result = startSlack({ KEDB_DIGEST_HOUR_UTC: hour });

    assert.equal(result.status, 1, "channel must exit 1");
    assert.match(result.stderr, /KEDB_DIGEST_HOUR_UTC must be an integer hour from 0 to 23/);
  });
}

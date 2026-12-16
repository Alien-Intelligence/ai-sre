// Tests for the start script's check of the channels' required settings. Run with: npm test
//
// A channel without one of its required settings exits before it binds its port, and
// start-agent.sh used to learn that only from a port left unbound, after it had already
// killed the running session. 0.4.0 makes the Trivy channel require the Jira credentials,
// which a VM upgraded in place does not have yet, so start-agent.sh now checks the settings
// first (scripts/lib/channel-settings.sh). These tests keep its list in step with the
// channels, and prove that a refused start names what is missing, tells the team channel,
// and leaves the running session alone.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { JIRA_SETTINGS } from "../channels/jira-client.js";
import { RUNDECK_SETTINGS } from "../channels/rundeck-client.js";

const COMPLETE_SETTINGS: Record<string, string> = {
  SIGNOZ_WEBHOOK_TOKEN: "signoz-secret",
  RUNDECK_URL: "http://10.66.0.1:30440",
  RUNDECK_API_TOKEN: "rundeck-token",
  SLACK_BOT_TOKEN: "xoxb-test-token",
  SLACK_APP_TOKEN: "xapp-test-token",
  SRE_SLACK_CHANNEL: "C0TESTCHAN",
  TRIVY_WEBHOOK_TOKEN: "trivy-secret",
  JIRA_BASE_URL: "https://example.atlassian.net",
  JIRA_USER_EMAIL: "sre-agent@example.com",
  JIRA_API_TOKEN: "atlassian-token",
};

function without(settings: Record<string, string>, ...names: string[]): Record<string, string> {
  return Object.fromEntries(Object.entries(settings).filter(([name]) => !names.includes(name)));
}

/** Every setting a channel refuses to start without, read from the channels' sources. */
function settingsTheChannelsRequire(): string[] {
  const required = new Set<string>();
  const sources = readdirSync("channels").filter((file) => file.endsWith(".ts") && !file.endsWith(".test.ts"));
  for (const file of sources) {
    const source = readFileSync(join("channels", file), "utf8");
    const calls = source.matchAll(/\b(?:requireEnv|requireSetting)\(\s*"(\w+)"|\brequireWebhookToken\(\s*process\.env,\s*"(\w+)"/g);
    for (const match of calls) required.add(match[1] ?? match[2]);
    if (/\breadJiraConfig\(\s*process\.env\s*\)/.test(source)) for (const name of JIRA_SETTINGS) required.add(name);
    if (/\breadRundeckConfig\(\s*process\.env\s*\)/.test(source)) for (const name of RUNDECK_SETTINGS) required.add(name);
  }
  return [...required].sort();
}

function checkedSettings(): string[] {
  const result = spawnSync("bash", ["-c", 'source scripts/lib/channel-settings.sh && printf "%s\\n" "${REQUIRED_CHANNEL_SETTINGS[@]}"'], {
    encoding: "utf8",
  });
  assert.equal(result.status, 0, result.stderr);
  return result.stdout.split("\n").filter(Boolean).sort();
}

function missing(settings: Record<string, string>): string {
  const result = spawnSync("bash", ["-c", "source scripts/lib/channel-settings.sh && missing_channel_settings"], {
    env: { PATH: process.env.PATH, ...settings },
    encoding: "utf8",
  });
  assert.equal(result.status, 0, result.stderr);
  return result.stdout;
}

test("start-agent.sh checks exactly the settings the channels require", () => {
  const required = settingsTheChannelsRequire();
  // The scan must find the channels' checks, or it would pass with an empty list
  assert.ok(
    required.includes("SIGNOZ_WEBHOOK_TOKEN") && required.includes("JIRA_API_TOKEN") && required.includes("RUNDECK_API_TOKEN"),
    required.join(" ")
  );
  assert.deepEqual(checkedSettings(), required);
  assert.deepEqual(Object.keys(COMPLETE_SETTINGS).sort(), required);
});

test("missing_channel_settings is empty when every setting is set", () => {
  assert.equal(missing(COMPLETE_SETTINGS), "");
});

test("missing_channel_settings names every unset or blank setting", () => {
  assert.equal(
    missing({ ...without(COMPLETE_SETTINGS, "JIRA_API_TOKEN"), JIRA_USER_EMAIL: "", SLACK_APP_TOKEN: "  \t" }),
    "SLACK_APP_TOKEN JIRA_USER_EMAIL JIRA_API_TOKEN"
  );
});

// Runs the real start-agent.sh from a sandbox copy, with its .env, a tmux that only logs
// (has-session succeeds when a session is said to be running, anything else fails) and the
// Slack stub curl. The environment is built from scratch so no real setting leaks in.
function startAgent(env: Record<string, string>, sessionRunning: boolean, options: { withRoster?: boolean; roster?: string } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "sre-start-"));
  const bin = join(dir, "bin");
  mkdirSync(join(dir, "scripts/lib"), { recursive: true });
  mkdirSync(bin);
  // The roster check runs the channels' own loader (bun in production; node here, same code)
  cpSync("channels", join(dir, "channels"), { recursive: true });
  copyFileSync("package.json", join(dir, "package.json"));
  symlinkSync(join(process.cwd(), "node_modules"), join(dir, "node_modules"));
  if (options.roster !== undefined) writeFileSync(join(dir, "channels/operators.json"), options.roster);
  if (options.withRoster === false) rmSync(join(dir, "channels/operators.json"));
  copyFileSync("scripts/start-agent.sh", join(dir, "scripts/start-agent.sh"));
  for (const lib of readdirSync("scripts/lib")) copyFileSync(join("scripts/lib", lib), join(dir, "scripts/lib", lib));
  writeFileSync(join(dir, ".env"), Object.entries(env).map(([name, value]) => `${name}=${value}\n`).join(""));
  writeFileSync(
    join(bin, "tmux"),
    `#!/usr/bin/env bash\nprintf '%s\\n' "$*" >> "${dir}/tmux.log"\n[ "$1" = has-session ] && [ -n "$STUB_SESSION_RUNNING" ]\n`
  );
  writeFileSync(join(bin, "bun"), '#!/usr/bin/env bash\nexec node --import tsx "$@"\n');
  chmodSync(join(bin, "bun"), 0o755);
  copyFileSync("scripts/fixtures/curl-stub.sh", join(bin, "curl"));
  chmodSync(join(bin, "tmux"), 0o755);
  chmodSync(join(bin, "curl"), 0o755);
  writeFileSync(join(dir, "tmux.log"), "");

  const result = spawnSync("bash", [join(dir, "scripts/start-agent.sh")], {
    env: {
      PATH: `${bin}:${process.env.PATH}`,
      HOME: dir,
      CURL_DIR: dir,
      CURL_RESPONSE: '{"ok":true}',
      CURL_EXIT: "0",
      ...(sessionRunning ? { STUB_SESSION_RUNNING: "1" } : {}),
    },
    encoding: "utf8",
    timeout: 10_000,
  });
  const tmuxCalls = readFileSync(join(dir, "tmux.log"), "utf8").split("\n").filter(Boolean);
  const read = (name: string) => (existsSync(join(dir, name)) ? readFileSync(join(dir, name), "utf8") : undefined);
  return { ...result, tmuxCalls, slackBody: read("body") };
}

test("a start without the Jira settings is refused before the running session is touched", () => {
  const result = startAgent(without(COMPLETE_SETTINGS, ...JIRA_SETTINGS), true);

  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stderr, /not restarting: \.env does not set JIRA_BASE_URL JIRA_USER_EMAIL JIRA_API_TOKEN/);
  assert.match(result.stderr, /session already running was left as it is/);
  // Only asked whether a session runs: never killed it nor started another
  assert.deepEqual(result.tmuxCalls, ["has-session -t sre-agent"]);

  assert.ok(result.slackBody, "the team channel must be told");
  const notice = JSON.parse(result.slackBody) as { channel: string; text: string };
  assert.equal(notice.channel, "C0TESTCHAN");
  assert.match(notice.text, /Restart refused/);
  assert.match(notice.text, /does not set JIRA_BASE_URL JIRA_USER_EMAIL JIRA_API_TOKEN/);
});

test("a refused start says so when no session is left handling alerts", () => {
  const result = startAgent(without(COMPLETE_SETTINGS, "TRIVY_WEBHOOK_TOKEN"), false);

  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stderr, /does not set TRIVY_WEBHOOK_TOKEN/);
  assert.match(result.stderr, /No agent session is running/);
  assert.deepEqual(result.tmuxCalls, ["has-session -t sre-agent"]);
  assert.match(JSON.parse(result.slackBody ?? "{}").text, /No agent session is running/);
});

test("a refused start is still logged when the team channel cannot be told", () => {
  const result = startAgent(without(COMPLETE_SETTINGS, "SLACK_BOT_TOKEN"), true);

  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stderr, /does not set SLACK_BOT_TOKEN/);
  assert.match(result.stderr, /team channel could not be told that the restart was refused/);
  assert.equal(result.slackBody, undefined);
  assert.deepEqual(result.tmuxCalls, ["has-session -t sre-agent"]);
});

// The channels refuse to start when they cannot append to their log (channel-log.ts), which
// start-agent.sh would see only as a port left unbound after it had killed the session; slack-sre
// has no port at all. So the log directory is checked first, with the settings.
function logDirCase(prepare: (dir: string) => string) {
  const dir = mkdtempSync(join(tmpdir(), "sre-logdir-"));
  const logDir = prepare(dir);
  return startAgent({ ...COMPLETE_SETTINGS, SRE_LOG_DIR: logDir }, true);
}

for (const [name, prepare, expected] of [
  ["missing", (dir: string) => join(dir, "absent"), /the log directory .*absent does not exist/],
  [
    "not a directory",
    (dir: string) => {
      writeFileSync(join(dir, "file"), "");
      return join(dir, "file");
    },
    /the log path .*file is not a directory/,
  ],
  [
    "not writable",
    (dir: string) => {
      mkdirSync(join(dir, "ro"));
      chmodSync(join(dir, "ro"), 0o500);
      return join(dir, "ro");
    },
    /the log directory .*ro is not writable/,
  ],
] as const) {
  test(`a start with a ${name} log directory is refused before the running session is touched`, { skip: name === "not writable" && process.getuid?.() === 0 }, () => {
    const result = logDirCase(prepare);

    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stderr, /not restarting: /);
    assert.match(result.stderr, expected);
    assert.match(result.stderr, /session already running was left as it is/);
    assert.deepEqual(result.tmuxCalls, ["has-session -t sre-agent"]);
    const notice = JSON.parse(result.slackBody ?? "{}") as { text?: string };
    assert.match(notice.text ?? "", /Restart refused/);
    assert.match(notice.text ?? "", expected);
  });
}

test("a log file the agent cannot append to is refused too", { skip: process.getuid?.() === 0 }, () => {
  const result = logDirCase((dir) => {
    writeFileSync(join(dir, "channels.log"), "");
    chmodSync(join(dir, "channels.log"), 0o400);
    return dir;
  });

  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stderr, /channels\.log is not writable/);
  assert.deepEqual(result.tmuxCalls, ["has-session -t sre-agent"]);
});

// The roster is channels/operators.json since 0.17.0. A leftover SRE_OPERATORS or
// SRE_KEDB_APPROVERS in .env would be refused by the channels after the running session was
// killed, and a deploy that lost the file would fail the same way: both are caught first.
for (const stale of ["SRE_OPERATORS", "SRE_KEDB_APPROVERS", "SRE_OPERATORS_FILE"]) {
  test(`a start with ${stale} still in .env is refused before the running session is touched`, () => {
    const result = startAgent({ ...COMPLETE_SETTINGS, [stale]: "U0TEST" }, true);

    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stderr, new RegExp(`not restarting: .*${stale} is set`));
    assert.match(result.stderr, /channels\/operators\.json/);
    assert.match(result.stderr, /pm2 delete sre-agent && pm2 start ecosystem\.config\.cjs && pm2 save/);
    assert.match(result.stderr, /session already running was left as it is/);
    assert.deepEqual(result.tmuxCalls, ["has-session -t sre-agent"]);
    assert.match(JSON.parse(result.slackBody ?? "{}").text, new RegExp(`${stale} is set`));
  });
}

test("a start whose release lacks channels/operators.json is refused before the running session is touched", () => {
  const result = startAgent(COMPLETE_SETTINGS, true, { withRoster: false });

  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stderr, /not restarting: cannot read the operator roster .*channels\/operators\.json/);
  assert.deepEqual(result.tmuxCalls, ["has-session -t sre-agent"]);
});

// Presence is not enough: the channels validate the roster and exit 1, which start-agent.sh
// would see only after it had killed the working session
test("a start with a malformed roster is refused before the running session is touched", () => {
  const result = startAgent(COMPLETE_SETTINGS, true, { roster: "{not json" });

  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stderr, /not restarting: operator roster .*operators\.json: is not valid JSON/);
  assert.match(result.stderr, /session already running was left as it is/);
  assert.deepEqual(result.tmuxCalls, ["has-session -t sre-agent"]);
});

test("a start with an approver who is not an operator is refused before the running session is touched", () => {
  const roster = JSON.stringify({ operators: [{ slack_user_id: "U054PDMV69X", name: "Leo" }], kedb_approvers: ["U0NOTANOP"] });
  const result = startAgent(COMPLETE_SETTINGS, true, { roster });

  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stderr, /U0NOTANOP is not an operator/);
  assert.deepEqual(result.tmuxCalls, ["has-session -t sre-agent"]);
});

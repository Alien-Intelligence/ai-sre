// The channels' log file. Run with: npm test
//
// The channels run as MCP servers spawned by the Claude Code session, so their stderr reaches
// no file. These tests prove a line logged by a channel, or by a module it uses, reaches
// SRE_LOG_DIR/channels.log, and that a channel refuses to start when it could not.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createAlertPayloadStore } from "./alert-payload-store.js";
import {
  CHANNEL_LOG_FILE,
  ChannelLogUnavailable,
  DEFAULT_LOG_DIR,
  formatRecord,
  installChannelLog,
  logDirFromEnv,
} from "./channel-log.js";

function tempDir(): string {
  return mkdtempSync(join(tmpdir(), "sre-channel-log-"));
}

function readLog(dir: string): string {
  return readFileSync(join(dir, CHANNEL_LOG_FILE), "utf8");
}

const STARTED = new Date("2026-12-15T10:00:00.000Z");

test("a line a channel module logs through its default log reaches the file, with time and channel", async () => {
  const dir = tempDir();
  const log = installChannelLog({ channel: "signoz-webhook", env: { SRE_LOG_DIR: dir }, now: () => STARTED });
  try {
    // No `log` option: the store falls back to its default, console.error. A payload directory
    // that is a file cannot be written, which makes it log.
    writeFileSync(join(dir, "blocked"), "");
    const store = createAlertPayloadStore({ dir: join(dir, "blocked"), now: () => STARTED.getTime() });
    await store.retain({ fingerprint: "f2", status: "firing", labels: {}, annotations: {} } as never, "firing");
  } finally {
    log.uninstall();
  }

  const lines = readLog(dir).split("\n").filter((line) => line.includes("[alert-payloads]"));
  assert.ok(lines.length > 0, `no [alert-payloads] line in the log:\n${readLog(dir)}`);
  assert.match(lines[0], /^2026-12-15T10:00:00\.000Z signoz-webhook \[alert-payloads\]/);
});

test("installChannelLog appends console.error and console.warn lines and leaves them on stderr", () => {
  const dir = tempDir();
  const seen: string[] = [];
  const record = (kind: string) => (...args: unknown[]) => void seen.push(`${kind}:${args.join(" ")}`);
  const target = { error: record("error"), warn: record("warn"), log: record("log"), info: record("info"), debug: record("debug") };
  const log = installChannelLog({ channel: "slack-sre", env: { SRE_LOG_DIR: dir }, target, now: () => STARTED });

  target.error("[slack-sre] posted", 3, "escalations");
  target.warn("[slack-sre] slow");
  // What a library logs at INFO must not reach stdout, the MCP stream: it lands on stderr
  target.info("[INFO]  bolt-app connected");
  target.log("a log");
  target.debug("a debug");
  log.uninstall();
  target.error("[slack-sre] after uninstall");

  assert.deepEqual(seen, [
    "error:[slack-sre] posted 3 escalations",
    "warn:[slack-sre] slow",
    "error:[INFO]  bolt-app connected",
    "error:a log",
    "error:a debug",
    "error:[slack-sre] after uninstall",
  ]);
  const written = readLog(dir);
  assert.match(written, /2026-12-15T10:00:00\.000Z slack-sre \[slack-sre\] posted 3 escalations\n/);
  assert.match(written, / slack-sre \[slack-sre\] slow\n/);
  assert.match(written, / slack-sre \[INFO\]  bolt-app connected\n/);
  assert.doesNotMatch(written, /after uninstall/);
});

test("a multi-line message is written one record per line", () => {
  assert.equal(formatRecord(STARTED, "trivy-webhook", "boom\n  at x\n  at y"), [
    "2026-12-15T10:00:00.000Z trivy-webhook boom",
    "2026-12-15T10:00:00.000Z trivy-webhook   at x",
    "2026-12-15T10:00:00.000Z trivy-webhook   at y",
    "",
  ].join("\n"));
});

test("SRE_LOG_DIR defaults to /var/log/sre-agent when unset or empty", () => {
  assert.equal(logDirFromEnv({}), DEFAULT_LOG_DIR);
  assert.equal(logDirFromEnv({ SRE_LOG_DIR: "" }), DEFAULT_LOG_DIR);
  assert.equal(logDirFromEnv({ SRE_LOG_DIR: "/somewhere" }), "/somewhere");
});

test("startup fails loudly when the log directory is missing", () => {
  const missing = join(tempDir(), "does-not-exist");
  assert.throws(
    () => installChannelLog({ channel: "signoz-webhook", env: { SRE_LOG_DIR: missing } }),
    (err: unknown) => err instanceof ChannelLogUnavailable && err.message.includes(missing) && /SRE_LOG_DIR/.test(err.message),
  );
  assert.equal(existsSync(missing), false, "the directory is not created behind the operator's back");
});

test("startup fails loudly when the log path is not a directory", () => {
  const file = join(tempDir(), "a-file");
  writeFileSync(file, "");
  assert.throws(() => installChannelLog({ channel: "signoz-webhook", env: { SRE_LOG_DIR: file } }), /not a directory/);
});

test("startup fails loudly when the log directory is not writable", { skip: process.getuid?.() === 0 }, () => {
  const dir = tempDir();
  const readOnly = join(dir, "ro");
  mkdirSync(readOnly);
  chmodSync(readOnly, 0o500);
  assert.throws(
    () => installChannelLog({ channel: "signoz-webhook", env: { SRE_LOG_DIR: readOnly } }),
    (err: unknown) => err instanceof ChannelLogUnavailable && err.message.includes(readOnly),
  );
});

test("a channel entry point exits 1 naming the directory when it cannot log, and writes nothing to stdout", () => {
  const missing = join(tempDir(), "does-not-exist");
  const result = spawnSync(process.execPath, ["--import", "tsx", "channels/trivy-webhook.ts"], {
    env: { ...process.env, SRE_LOG_DIR: missing },
    encoding: "utf8",
    timeout: 15_000,
  });

  assert.equal(result.status, 1);
  assert.match(result.stderr, /\[trivy-webhook\] channel log directory .* is not usable/);
  assert.ok(result.stderr.includes(missing));
  assert.equal(result.stdout, "", "stdout carries the MCP protocol only");
});

for (const [script, channel, variable] of [
  ["channels/signoz-webhook.ts", "signoz-webhook", "SIGNOZ_WEBHOOK_TOKEN"],
  ["channels/trivy-webhook.ts", "trivy-webhook", "TRIVY_WEBHOOK_TOKEN"],
] as const) {
  test(`${script} writes its startup failure to ${CHANNEL_LOG_FILE}`, () => {
    const dir = tempDir();
    const env: Record<string, string | undefined> = { ...process.env, SRE_LOG_DIR: dir };
    delete env[variable];

    const result = spawnSync(process.execPath, ["--import", "tsx", script], { env, encoding: "utf8", timeout: 15_000 });

    assert.notEqual(result.status, 0);
    assert.equal(result.stdout, "", "stdout carries the MCP protocol only");
    const lines = readLog(dir).split("\n");
    assert.ok(
      lines.some((line) => new RegExp(`^\\S+ ${channel} .*${variable} is not set`).test(line)),
      `the failure is not in the log:\n${lines.join("\n")}`,
    );
  });
}

test("channels.log is created with mode 0640", () => {
  const dir = tempDir();
  const log = installChannelLog({ channel: "signoz-webhook", env: { SRE_LOG_DIR: dir } });
  log.uninstall();
  assert.equal(statSync(join(dir, CHANNEL_LOG_FILE)).mode & 0o777, 0o640 & ~process.umask());
});

// A child that installs the log, then does what the channel would: log through the console
// methods, or let a promise rejection go unhandled. Stdout is the MCP stream.
function runInstalled(body: string, dir: string) {
  const code = `import { installChannelLog } from "./channels/channel-log.ts";
installChannelLog({ channel: "probe", env: { SRE_LOG_DIR: ${JSON.stringify(dir)} } });
${body}`;
  return spawnSync(process.execPath, ["--import", "tsx", "--input-type=module", "-e", code], { encoding: "utf8", timeout: 15_000 });
}

test("what a library logs at INFO stays off stdout and reaches the file", () => {
  const dir = tempDir();
  const result = runInstalled(`console.info("[INFO]  bolt-app connected"); console.log("plain"); console.debug("dbg");`, dir);

  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, "", "stdout carries the MCP protocol only");
  assert.match(result.stderr, /\[INFO\]  bolt-app connected/);
  assert.match(readLog(dir), / probe \[INFO\]  bolt-app connected\n/);
});

test("an unhandled rejection reaches the file and still kills the process with exit 1", () => {
  const dir = tempDir();
  const result = runInstalled(`Promise.reject(new Error("rejected-in-handler"));\nsetTimeout(() => { console.error("still alive"); }, 500);`, dir);

  assert.equal(result.status, 1, result.stderr);
  assert.doesNotMatch(result.stderr, /still alive/, "the rejection must stop the process, not be swallowed");
  assert.match(result.stderr, /fatal: unhandled rejection: rejected-in-handler/);
  assert.match(readLog(dir), / probe \[channel-log\] unhandledRejection: Error: rejected-in-handler/);
});

// The channels' log file. The channels run as MCP servers that the Claude Code session spawns
// from .mcp.json. Their stderr never reaches pm2 (its error.log has none of it), and the
// Claude Code session's own MCP log is not a file an operator can rely on: on the bot VM it holds
// MCP debug events and no stderr entries. So every `console.error` of every channel and of the
// modules they share (alert-delivery, alert-dedupe, kedb-index, ...) was lost to the operator.
// One call at the top of each channel entry point appends all of it to SRE_LOG_DIR/channels.log,
// so no module and no call site changes.
//
// Stdout carries the MCP stdio protocol and nothing else. The console's stdout methods
// (log, info, debug) are therefore moved to stderr too: a library that logs at INFO through
// them, Bolt's default logger for one, would otherwise put a non-protocol line on the protocol
// stream. Everything the console prints still reaches stderr, as before; the file is an addition.
//
// Rotation is logrotate's (INSTALL.md): each line is appended with its own open and close, so
// a rotated-away file is never written to again and no `copytruncate` window can lose lines.

import { appendFileSync, accessSync, constants, statSync } from "node:fs";
import { join } from "node:path";
import { format } from "node:util";

/** Where pm2's own logs live, and where INSTALL.md §3 creates the directory for the agent user. */
export const DEFAULT_LOG_DIR = "/var/log/sre-agent";
export const CHANNEL_LOG_FILE = "channels.log";
/** Mode of a newly created channels.log: it can hold alert names and error text. */
export const CHANNEL_LOG_MODE = 0o640;

/** The log directory cannot be used; the message says which directory and why. */
export class ChannelLogUnavailable extends Error {
  constructor(dir: string, reason: string) {
    super(
      `channel log directory ${dir} is not usable: ${reason}. ` +
        `Create it and make it writable by this user (INSTALL.md §3), or set SRE_LOG_DIR to a writable directory`,
    );
    this.name = "ChannelLogUnavailable";
  }
}

/** `env.SRE_LOG_DIR` when set and not empty, else the install's /var/log/sre-agent. */
export function logDirFromEnv(env: Record<string, string | undefined>): string {
  const configured = env.SRE_LOG_DIR;
  return configured === undefined || configured === "" ? DEFAULT_LOG_DIR : configured;
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/** One record per line of `text`, so a stack trace stays greppable by channel and time. */
export function formatRecord(timestamp: Date, channel: string, text: string): string {
  const stamp = timestamp.toISOString();
  return text
    .split("\n")
    .map((line) => `${stamp} ${channel} ${line}\n`)
    .join("");
}

export interface ChannelLogOptions {
  channel: string;
  env: Record<string, string | undefined>;
  /** Injected so a test can capture the console instead of patching the real one. */
  target?: Pick<Console, "error" | "warn" | "log" | "info" | "debug">;
  now?: () => Date;
}

export interface ChannelLog {
  path: string;
  /** Puts the console back as it was. For tests; a channel keeps the log for its whole life. */
  uninstall(): void;
}

/**
 * Proves the directory exists and can be appended to, and returns the file's path. Throws
 * ChannelLogUnavailable otherwise: a channel with no log file must not start silently.
 */
function openLogFile(dir: string, channel: string, now: () => Date): string {
  let isDirectory: boolean;
  try {
    isDirectory = statSync(dir).isDirectory();
  } catch (err) {
    throw new ChannelLogUnavailable(dir, errorMessage(err));
  }
  if (!isDirectory) throw new ChannelLogUnavailable(dir, "it is not a directory");
  try {
    accessSync(dir, constants.W_OK);
    const path = join(dir, CHANNEL_LOG_FILE);
    appendFileSync(path, formatRecord(now(), channel, "[channel-log] started"), { mode: CHANNEL_LOG_MODE });
    return path;
  } catch (err) {
    throw new ChannelLogUnavailable(dir, errorMessage(err));
  }
}

/**
 * Appends every `console.error` / `console.warn` line of this process to the channel log, and
 * what kills the process (uncaught exceptions are printed by the runtime, not the console).
 * Throws ChannelLogUnavailable when the directory is missing or not writable.
 */
export function installChannelLog(options: ChannelLogOptions): ChannelLog {
  const { channel, env, target = console, now = () => new Date() } = options;
  const path = openLogFile(logDirFromEnv(env), channel, now);
  const original = {
    error: target.error,
    warn: target.warn,
    log: target.log,
    info: target.info,
    debug: target.debug,
  };

  // A failing append is reported on stderr, where it was going anyway; it never throws into the
  // code that was only trying to log.
  function append(text: string): void {
    try {
      appendFileSync(path, formatRecord(now(), channel, text), { mode: CHANNEL_LOG_MODE });
    } catch (err) {
      original.error.call(target, `[channel-log] could not append to ${path}: ${errorMessage(err)}`);
    }
  }

  // Every console method ends on stderr (the error method) after the file: stdout is the MCP stream.
  for (const method of ["error", "warn", "log", "info", "debug"] as const) {
    target[method] = (...args: unknown[]): void => {
      append(format(...args));
      (method === "warn" ? original.warn : original.error).apply(target, args);
    };
  }

  const onCrash = (err: unknown, origin: string): void => {
    append(`[channel-log] ${origin}: ${err instanceof Error ? (err.stack ?? err.message) : String(err)}`);
  };
  // The monitor observes the crash without handling it: the process still dies as before.
  process.on("uncaughtExceptionMonitor", onCrash);

  // Under bun the monitor does not fire for an unhandled promise rejection, which still kills the
  // process. Log it, then die as before, unless the channel has its own handler (slack-sre
  // does, and says what to check): then that handler decides, as it always did.
  const onRejection = (reason: unknown): void => {
    onCrash(reason, "unhandledRejection");
    original.error.call(target, `[${channel}] fatal: unhandled rejection: ${errorMessage(reason)}`);
    if (process.listenerCount("unhandledRejection") === 1) process.exit(1);
  };
  process.on("unhandledRejection", onRejection);

  return {
    path,
    uninstall() {
      Object.assign(target, original);
      process.off("uncaughtExceptionMonitor", onCrash);
      process.off("unhandledRejection", onRejection);
    },
  };
}

/** The channel entry points' one call: installs the log, or says why not and exits 1. */
export function startChannelLog(channel: string): ChannelLog {
  try {
    return installChannelLog({ channel, env: process.env });
  } catch (err) {
    console.error(`[${channel}] ${errorMessage(err)}`);
    process.exit(1);
  }
}

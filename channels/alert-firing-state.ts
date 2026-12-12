// Which alerts are firing right now, as this agent last heard.
//
// Escalations are retired after 24 h (escalation-store.ts supersedeOlderThan) so a stale thread
// cannot absorb a new alert of its fingerprint. Retiring says nothing about the alert: on
// 2026-12-07 "Journey failing: contract.backend.account" went on firing for days while its
// escalation, an info one nobody nags, was retired and dropped from the daily digest. To keep a
// still-firing alert in front of a human, slack-sre.ts needs to know it is still firing.
//
// The answer is the channel's own received state, no outbound call: an alert is firing when
// the latest thing heard of its fingerprint is a firing (its episode is the newest startsAt
// seen, and no resolved of that episode came after it). Every delivery is observed here, copies
// and repeat_interval re-sends included, because those re-sends are the evidence it still fires.
//
// Two processes share the file: signoz-webhook.ts is the only writer (it receives the alerts),
// slack-sre.ts only reads it (readFiringState). Atomic write like the escalation store.
//
// Not knowing is not "resolved": a fingerprint absent from the file (the agent was deployed
// while it fired, or it was never delivered) is simply unknown, and the callers keep today's
// behaviour for it. The file learns it at the next re-send.

import { mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

/**
 * An entry nothing was heard of for this long is dropped, so a resolve that never reached us
 * cannot keep an alert "firing" forever. Same bound as the dedupe keys and the payload store.
 */
export const FIRING_STATE_TTL_MS = 7 * 24 * 60 * 60 * 1000;

export interface AlertState {
  fingerprint: string;
  status: "firing" | "resolved";
  /** The episode this state is about, ms since epoch. */
  startsAtMs: number;
  /** Heard last, ms since epoch: refreshed by every copy and re-send. */
  lastSeenAt: number;
}

/** What `observe` needs of an Alertmanager alert. */
export interface ObservedAlert {
  fingerprint: unknown;
  status: unknown;
  startsAt: unknown;
}

export interface FiringState {
  /** Records one delivery. Alerts it cannot key, and deliveries of an older episode, change nothing. */
  observe(alert: ObservedAlert): void;
  /** Writes the changes to disk, when there are any. Never throws. */
  flush(): void;
}

/** What slack-sre.ts asks: is this fingerprint firing, resolved, or not known. */
export type FiringLookup = (fingerprint: string) => AlertState | undefined;

export interface FiringStateOptions {
  /** Where the state lives. Its directory is created if missing. */
  path: string;
  ttlMs?: number;
  now?: () => number;
  log?: (line: string) => void;
}

function isAlertState(value: unknown): value is AlertState {
  if (typeof value !== "object" || value === null) return false;
  const candidate = value as Record<string, unknown>;
  return (
    typeof candidate.fingerprint === "string" &&
    candidate.fingerprint !== "" &&
    (candidate.status === "firing" || candidate.status === "resolved") &&
    typeof candidate.startsAtMs === "number" &&
    Number.isFinite(candidate.startsAtMs) &&
    typeof candidate.lastSeenAt === "number" &&
    Number.isFinite(candidate.lastSeenAt)
  );
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function readStates(path: string, now: number, ttlMs: number, log: (line: string) => void): Map<string, AlertState> {
  const states = new Map<string, AlertState>();
  let raw: string;
  try {
    raw = readFileSync(path, "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") log(`[alert-firing-state] could not read ${path}, no alert is known to be firing: ${errorMessage(err)}`);
    return states;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    log(`[alert-firing-state] ${path} is not valid JSON, no alert is known to be firing: ${errorMessage(err)}`);
    return states;
  }
  if (!Array.isArray(parsed)) {
    log(`[alert-firing-state] ${path} is not an array, no alert is known to be firing`);
    return states;
  }
  for (const entry of parsed) {
    if (isAlertState(entry) && now - entry.lastSeenAt < ttlMs) states.set(entry.fingerprint, { ...entry });
  }
  return states;
}

/** The reader slack-sre.ts uses: the file is read afresh at each call to the returned lookup. */
export function createFiringLookup(options: FiringStateOptions): FiringLookup {
  const { path, ttlMs = FIRING_STATE_TTL_MS, now = Date.now, log = (line: string) => console.error(line) } = options;
  return (fingerprint) => readStates(path, now(), ttlMs, log).get(fingerprint);
}

export function createFiringState(options: FiringStateOptions): FiringState {
  const { path, ttlMs = FIRING_STATE_TTL_MS, now = Date.now, log = (line: string) => console.error(line) } = options;
  const states = readStates(path, now(), ttlMs, log);
  let dirty = false;

  return {
    observe(alert) {
      const { fingerprint, status, startsAt } = alert;
      if (typeof fingerprint !== "string" || fingerprint === "") return;
      if (status !== "firing" && status !== "resolved") return;
      if (typeof startsAt !== "string") return;
      const startsAtMs = Date.parse(startsAt);
      if (!Number.isFinite(startsAtMs)) return;

      const at = now();
      const known = states.get(fingerprint);
      if (known !== undefined && startsAtMs < known.startsAtMs) return; // a late copy of an earlier episode
      if (known !== undefined && startsAtMs === known.startsAtMs && known.status === "resolved" && status === "firing") return; // a late copy of the firing the resolve ended
      states.set(fingerprint, { fingerprint, status, startsAtMs, lastSeenAt: at });
      dirty = true;
    },

    flush() {
      const at = now();
      for (const [fingerprint, state] of states) {
        if (at - state.lastSeenAt >= ttlMs) {
          states.delete(fingerprint);
          dirty = true;
        }
      }
      if (!dirty) return;
      const tempPath = `${path}.tmp`;
      try {
        mkdirSync(dirname(path), { recursive: true });
        writeFileSync(tempPath, JSON.stringify([...states.values()]), "utf8");
        renameSync(tempPath, path);
        dirty = false;
      } catch (err) {
        // Kept dirty, so the next delivery retries. What is lost meanwhile is only slack-sre's view.
        log(`[alert-firing-state] ERROR: failed to persist ${path}: ${errorMessage(err)}`);
        try {
          unlinkSync(tempPath);
        } catch {
          // Nothing to clean up, or the directory is unwritable: the error above is the one to report
        }
      }
    },
  };
}

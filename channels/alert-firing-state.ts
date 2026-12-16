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
// It also decides what a "new firing" is. The dedupe key holds startsAt (alert-dedupe.ts), and on
// 2026-12-10 04:53Z SigNoz Cloud restarted and reset the startsAt of every active rule: each
// still-firing alert looked new, was re-triaged and re-escalated. A firing of a fingerprint held
// as firing, with no resolve in between, is the same alert whatever its startsAt (`continues`);
// only a firing after a resolve, or after the run aged out, is a new one.
//
// Two processes share the file: signoz-webhook.ts is the only writer (it receives the alerts),
// slack-sre.ts only reads it (readFiringState). Atomic write like the escalation store.
//
// Not knowing is not "resolved": a fingerprint absent from the file (the agent was deployed
// while it fired, or it was never delivered) is simply unknown, and the callers keep today's
// behaviour for it. The file learns it at the next re-send.

import { closeSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, unlinkSync, writeSync } from "node:fs";
import { dirname } from "node:path";
import { DEDUPE_TTL_MS } from "./alert-dedupe.js";

/**
 * An entry nothing was heard of for this long is dropped, so a resolve that never reached us
 * cannot keep an alert "firing" forever. Same bound as the dedupe keys and the payload store.
 */
export const FIRING_STATE_TTL_MS = 7 * 24 * 60 * 60 * 1000;

/**
 * How long an alert may go unheard and still be "the same alert" when its startsAt moved. Every
 * route that delivers to the bot re-sends a still-firing alert every repeat_interval, so a firing
 * alert is heard again within the longest of them. From sentinel's generated/alertmanager/
 * am-s.yml and am-r.yml (origin/dev, 2026-12-12), the routes to the sre_agent receiver repeat
 * every 24 h (23 routes, the ticket and journey classes among them), 4 h (4), 1 h (1), and the
 * Alertmanager default of 4 h where none is set; SigNoz Cloud's own route is no longer than that default.
 * So 24 h, plus 2 h for a late or missed re-send and the two Alertmanagers' skew.
 *
 * One constant, not each route's own interval: the payload names no route, only the receiver, so
 * the bot would have to re-implement Alertmanager's matching over a file it does not own. The
 * price of the wide window on a 1 h route is small and bounded: a resolve that was lost, followed
 * by a new episode inside 26 h of the last re-send, is taken for the same alert. Beyond it a
 * lost resolve can no longer hide a real new incident, which the 7-day run bound did.
 */
export const CONTINUITY_MS = 26 * 60 * 60 * 1000;

/**
 * How long an alert must have stayed resolved before a human is told it needs nothing. A resolve
 * can be spurious (the relay's, bug 193), and the firing it wrongly ended is re-sent within
 * CONTINUITY_MS: past that, the resolve was real.
 */
export const RESOLVED_QUIET_MS = CONTINUITY_MS;

/**
 * A firing of the episode a resolve just ended, heard within this long after the resolve, is a delayed copy that
 * overtook it, not a sign the resolve was wrong (a Slack-side re-send comes after repeat_interval, an hour or more).
 */
export const LATE_COPY_GRACE_MS = 5 * 60 * 1000;

export interface AlertState {
  fingerprint: string;
  status: "firing" | "resolved";
  /** The startsAt of the latest delivery, ms since epoch. SigNoz can move it forward without a resolve. */
  startsAtMs: number;
  /** The startsAt of the firing that began this run of firings: no firing or resolve of an earlier one counts. */
  runStartsAtMs: number;
  /** When this run of firings was first heard, ms since epoch. */
  runBeganAt: number;
  /**
   * The run's first firing was accepted for delivery (the dedupe claimed it) and its push has not failed since.
   * Only an accepted run makes a later firing "the same alert": one whose push failed must still get through.
   */
  accepted: boolean;
  /** Heard last, ms since epoch: refreshed by every copy and re-send. */
  lastSeenAt: number;
  /** When the resolve that ended the run was first heard; absent while it fires. */
  resolvedAt?: number;
}

/** What `observe` needs of an Alertmanager alert. */
export interface ObservedAlert {
  fingerprint: unknown;
  status: unknown;
  startsAt: unknown;
}

export interface FiringState {
  /**
   * Whether this firing is a re-delivery of an alert already held as firing, a startsAt reset
   * included, and for how long the run has been going. False for a firing after a resolve, for
   * an alert not held, and for a run older than the dedupe TTL (pushed once more, as the dedupe's bound says).
   * Asked before `observe` records the delivery.
   */
  continues(alert: ObservedAlert): { ageMs: number; startsAtMoved: boolean } | undefined;
  /** The firing was accepted for delivery: the run it belongs to continues from now on. Mirrors the dedupe's claim. */
  accept(alert: ObservedAlert): void;
  /** Its push failed: the run is not accepted after all, as the dedupe forgets the key. */
  release(alert: ObservedAlert): void;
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
    typeof candidate.runStartsAtMs === "number" &&
    Number.isFinite(candidate.runStartsAtMs) &&
    typeof candidate.accepted === "boolean" &&
    typeof candidate.runBeganAt === "number" &&
    Number.isFinite(candidate.runBeganAt) &&
    typeof candidate.lastSeenAt === "number" &&
    Number.isFinite(candidate.lastSeenAt) &&
    (candidate.resolvedAt === undefined || (typeof candidate.resolvedAt === "number" && Number.isFinite(candidate.resolvedAt)))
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

/**
 * The reader slack-sre.ts uses: the file is read once, now, and the lookup answers from that
 * snapshot, so one digest sees one consistent state and a corrupt file is logged once.
 */
export function loadFiringSnapshot(options: FiringStateOptions): FiringLookup {
  const { path, ttlMs = FIRING_STATE_TTL_MS, now = Date.now, log = (line: string) => console.error(line) } = options;
  const states = readStates(path, now(), ttlMs, log);
  return (fingerprint) => states.get(fingerprint);
}

/**
 * The reader slack-sre.ts's nag sweep uses, once a minute: a snapshot per call, like loadFiringSnapshot, but a
 * failure to read the file is logged when it first happens and again only when it changes or comes back, not
 * every minute. A file that cannot be read knows no alert as resolved, so the escalations keep nagging.
 */
export function createFiringReader(options: FiringStateOptions): () => FiringLookup {
  const { log = (line: string) => console.error(line), ...rest } = options;
  let reported = new Set<string>();
  return () => {
    const lines = new Set<string>();
    const lookup = loadFiringSnapshot({
      ...rest,
      log: (line) => {
        lines.add(line);
        if (!reported.has(line)) log(line);
      },
    });
    reported = lines;
    return lookup;
  };
}

/** The alert's key and episode start, or undefined when it cannot be tracked. */
function keyOf(alert: ObservedAlert): { fingerprint: string; status: "firing" | "resolved"; startsAtMs: number } | undefined {
  const { fingerprint, status, startsAt } = alert;
  if (typeof fingerprint !== "string" || fingerprint === "") return undefined;
  if (status !== "firing" && status !== "resolved") return undefined;
  if (typeof startsAt !== "string") return undefined;
  const startsAtMs = Date.parse(startsAt);
  return Number.isFinite(startsAtMs) ? { fingerprint, status, startsAtMs } : undefined;
}

export function createFiringState(options: FiringStateOptions): FiringState {
  const { path, ttlMs = FIRING_STATE_TTL_MS, now = Date.now, log = (line: string) => console.error(line) } = options;
  const states = readStates(path, now(), ttlMs, log);
  let dirty = false;

  function setAccepted(alert: ObservedAlert, accepted: boolean): void {
    const key = keyOf(alert);
    if (key === undefined || key.status !== "firing") return;
    const known = states.get(key.fingerprint);
    if (known === undefined || known.status !== "firing" || known.accepted === accepted) return;
    known.accepted = accepted;
    dirty = true;
  }

  return {
    continues(alert) {
      const key = keyOf(alert);
      if (key === undefined || key.status !== "firing") return undefined;
      const known = states.get(key.fingerprint);
      if (known === undefined || known.status !== "firing" || !known.accepted || key.startsAtMs < known.runStartsAtMs) return undefined;
      // Heard firing recently, or a lost resolve could hide a real new incident behind a moved startsAt
      if (now() - known.lastSeenAt >= CONTINUITY_MS) return undefined;
      const ageMs = now() - known.runBeganAt;
      return ageMs < DEDUPE_TTL_MS ? { ageMs, startsAtMoved: key.startsAtMs !== known.startsAtMs } : undefined;
    },

    accept(alert) {
      setAccepted(alert, true);
    },

    release(alert) {
      setAccepted(alert, false);
    },

    observe(alert) {
      const key = keyOf(alert);
      if (key === undefined) return;
      const { fingerprint, status, startsAtMs } = key;

      const at = now();
      const known = states.get(fingerprint);
      if (known === undefined) {
        // A resolve heard first (the agent was deployed while it fired) still ends the run: it carries its time
        states.set(fingerprint, {
          fingerprint,
          status,
          startsAtMs,
          runStartsAtMs: startsAtMs,
          runBeganAt: at,
          accepted: false,
          lastSeenAt: at,
          ...(status === "resolved" ? { resolvedAt: at } : {}),
        });
      } else if (status === "resolved") {
        // Only a resolve of this run (or a later one) ends it: a late copy of an earlier episode's resolve does not
        if (startsAtMs < known.runStartsAtMs) return;
        states.set(fingerprint, { ...known, status, startsAtMs, lastSeenAt: at, resolvedAt: known.status === "resolved" ? (known.resolvedAt ?? at) : at });
      } else if (known.status === "firing" && at - known.lastSeenAt >= CONTINUITY_MS) {
        // Unheard for longer than any re-send takes: its resolve was lost, and this is a new run
        if (startsAtMs < known.runStartsAtMs) return;
        states.set(fingerprint, { fingerprint, status, startsAtMs, runStartsAtMs: startsAtMs, runBeganAt: at, accepted: false, lastSeenAt: at });
      } else if (known.status === "firing") {
        if (startsAtMs < known.runStartsAtMs) return; // a late copy of an earlier episode
        // The same run: a re-send, or SigNoz moved startsAt forward without a resolve
        states.set(fingerprint, { ...known, startsAtMs, lastSeenAt: at });
      } else {
        // Held as resolved: a firing after the resolve starts a new run
        if (startsAtMs < known.startsAtMs) return; // a late copy of an earlier episode
        if (startsAtMs === known.startsAtMs) {
          // The firing the resolve ended, heard again after the grace for delayed copies: the resolve was spurious
          // (bug 193) and the alert never stopped firing, so the run goes on and is no longer resolved
          if (at - (known.resolvedAt ?? known.lastSeenAt) < LATE_COPY_GRACE_MS) return;
          const { resolvedAt: _spurious, ...firing } = known;
          states.set(fingerprint, { ...firing, status, lastSeenAt: at });
          dirty = true;
          return;
        }
        states.set(fingerprint, { fingerprint, status, startsAtMs, runStartsAtMs: startsAtMs, runBeganAt: at, accepted: false, lastSeenAt: at });
      }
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
        // fsync before the rename: a power cut must not leave a renamed, empty file
        const fd = openSync(tempPath, "w");
        try {
          writeSync(fd, JSON.stringify([...states.values()]));
          fsyncSync(fd);
        } finally {
          closeSync(fd);
        }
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

// Alerts the channel accepted and pushed, and the incident log never heard of.
//
// The channel's job ends at the push (alert-delivery.ts). Whether the session then runs
// `incidents.sh log` is only asked of it. On 2026-12-07 17:58Z "Journey failing:
// contract.backend.account" was accepted by the dedupe and pushed (its payload was retained),
// and no incident row, ticket or escalation ever followed: the session was busy, restarted or
// decided nothing, and nothing noticed for three days. 0.15.1 made every row that IS written
// carry its KEDB match; it cannot make a row appear. This sweep is what notices the missing
// ones, so the daily digest can list them (escalation-digest.ts).
//
// The evidence is the channel's own: a pushed firing leaves data/alert-payloads/<fp>/
// <received ms>-<n>-firing.json (alert-payload-store.ts), and the incident rows come from
// `incidents.sh logged`, read-only. A push is recorded when a row of its fingerprint (or, for a
// row logged without one, of its alert name) was created after it and before the fingerprint's
// next push; the grace is what the session is given to triage.

import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { isTrivyEscalation } from "./escalation-policy.js";
import { runProcess } from "./kedb-git.js";
import { withTimeout } from "./with-timeout.js";

/** The session is given this long to log an alert it was pushed. */
export const UNRECORDED_GRACE_MS = 30 * 60 * 1000;
const READ_TIMEOUT_MS = 30 * 1000;
const FIRING_FILE = /^(\d+)-\d+-firing\.json$/;

export interface PushedFiring {
  fingerprint: string;
  alertName: string;
  /** When the channel received and pushed it, ms since epoch. */
  pushedAt: number;
}

export interface LoggedRow {
  fingerprint: string;
  alertName: string;
  /** ms since epoch. */
  createdAt: number;
}

/** What the digest says about one alert nobody logged. */
export interface UnrecordedAlert extends PushedFiring {}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/** The alert's identity in the newest firing file of a fingerprint directory, or why it has none. */
async function identityOf(path: string): Promise<{ fingerprint: string; alertName: string }> {
  const parsed: unknown = JSON.parse(await readFile(path, "utf8"));
  const alert = typeof parsed === "object" && parsed !== null && "alert" in parsed ? parsed.alert : undefined;
  if (typeof alert !== "object" || alert === null) throw new Error("no alert object");
  const fingerprint = "fingerprint" in alert ? alert.fingerprint : undefined;
  const labels = "labels" in alert ? alert.labels : undefined;
  const alertName = typeof labels === "object" && labels !== null && "alertname" in labels ? labels.alertname : undefined;
  if (typeof fingerprint !== "string" || fingerprint === "") throw new Error("no fingerprint");
  return { fingerprint, alertName: typeof alertName === "string" ? alertName : "" };
}

/** What the payload store holds: the pushes it could read, and what it could not, by name. */
export interface PushedFirings {
  pushes: PushedFiring[];
  /** One line per directory or file it could not read; never the content, which can hold secrets. */
  problems: string[];
}

/**
 * Every firing the channel retained since `sinceMs`, from the payload store at `dir`. A file
 * pruned between the listing and the read is gone, not an error. One that cannot be read or is
 * not an alert is named in `problems` beside the real results, never replacing them. A store
 * that cannot be listed at all is an error: a sweep that sees nothing must not look clean.
 */
export async function listPushedFirings(dir: string, sinceMs: number): Promise<PushedFirings> {
  let directories: string[];
  try {
    directories = await readdir(dir);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return { pushes: [], problems: [] };
    throw err;
  }

  const pushes: PushedFiring[] = [];
  const problems: string[] = [];
  for (const name of directories) {
    let files: string[];
    try {
      files = await readdir(join(dir, name));
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ENOTDIR" || code === "ENOENT") continue;
      problems.push(`${name}: ${errorMessage(err)}`);
      continue;
    }
    const times = files
      .map((file) => ({ file, at: Number(FIRING_FILE.exec(file)?.[1]) }))
      .filter(({ at }) => Number.isFinite(at) && at >= sinceMs)
      .sort((a, b) => a.at - b.at);
    const newest = times.at(-1);
    if (newest === undefined) continue;
    let identity: { fingerprint: string; alertName: string };
    try {
      identity = await identityOf(join(dir, name, newest.file));
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") continue; // pruned since the listing
      problems.push(`${name}/${newest.file}: ${errorMessage(err)}`);
      continue;
    }
    if (isTrivyEscalation(identity.fingerprint)) continue;
    for (const { at } of times) pushes.push({ ...identity, pushedAt: at });
  }
  return { pushes, problems };
}

/**
 * The pushes no incident row followed, oldest first. Pure. A row belongs to the latest push
 * of its fingerprint that came before it, so a later episode's row never covers an earlier
 * episode; pushes less than the grace apart are one (a re-push the session answers once).
 */
export function findUnrecorded(pushes: PushedFiring[], rows: LoggedRow[], now: number, graceMs = UNRECORDED_GRACE_MS): UnrecordedAlert[] {
  const byFingerprint = new Map<string, PushedFiring[]>();
  for (const push of pushes) byFingerprint.set(push.fingerprint, [...(byFingerprint.get(push.fingerprint) ?? []), push].sort((a, b) => a.pushedAt - b.pushedAt));

  const unrecorded: UnrecordedAlert[] = [];
  for (const all of byFingerprint.values()) {
    const episodes = all.filter((push, index) => index === 0 || push.pushedAt - all[index - 1].pushedAt >= graceMs);
    episodes.forEach((push, index) => {
      if (now - push.pushedAt < graceMs) return;
      const until = episodes[index + 1]?.pushedAt ?? Number.POSITIVE_INFINITY;
      const logged = rows.some(
        (row) =>
          row.createdAt >= push.pushedAt &&
          row.createdAt < until &&
          (row.fingerprint === push.fingerprint || (row.fingerprint === "" && push.alertName !== "" && row.alertName === push.alertName))
      );
      if (!logged) unrecorded.push(push);
    });
  }
  return unrecorded.sort((a, b) => a.pushedAt - b.pushedAt);
}

export interface FetchLoggedOptions {
  /** Absolute path of scripts/incidents.sh (the process runs from /). */
  scriptPath: string;
  dbPath: string;
  days: number;
  timeoutMs: number;
}

/** Runs `incidents.sh logged`, bounded by `timeoutMs`. */
export async function fetchLoggedRows(options: FetchLoggedOptions): Promise<LoggedRow[]> {
  const { scriptPath, dbPath, days, timeoutMs } = options;
  const result = await runProcess("bash", [scriptPath, "logged", "--days", String(days)], {
    cwd: "/",
    timeoutMs,
    env: { ...process.env, INCIDENTS_DB: dbPath },
    killProcessGroup: true,
  });
  if (result.code !== 0) {
    const reason = result.stderr.trim().slice(0, 300);
    throw new Error(`incidents.sh logged exited ${result.code}${reason === "" ? "" : `: ${reason}`}`);
  }
  const parsed: unknown = JSON.parse(result.stdout);
  if (!Array.isArray(parsed)) throw new Error("incidents.sh logged did not print a JSON array");
  return parsed.map((row: unknown) => {
    const candidate = (typeof row === "object" && row !== null ? row : {}) as Record<string, unknown>;
    const createdAt = typeof candidate.created_at === "string" ? Date.parse(candidate.created_at) : Number.NaN;
    if (typeof candidate.fingerprint !== "string" || typeof candidate.alert_name !== "string" || !Number.isFinite(createdAt)) {
      throw new Error("incidents.sh logged printed a row without fingerprint, alert_name and created_at");
    }
    return { fingerprint: candidate.fingerprint, alertName: candidate.alert_name, createdAt };
  });
}

export interface UnrecordedSweepOptions extends Omit<FetchLoggedOptions, "timeoutMs"> {
  payloadsDir: string;
  now: number;
}

export interface UnrecordedSweep {
  alerts: UnrecordedAlert[];
  /** Payload files the sweep could not read (see PushedFirings). */
  problems: string[];
}

/** The sweep: what was pushed in the last `days` days and never logged. Rejects when it cannot tell. */
export async function sweepUnrecorded(options: UnrecordedSweepOptions): Promise<UnrecordedSweep> {
  const { payloadsDir, now, days } = options;
  const since = now - days * 24 * 60 * 60 * 1000;
  try {
    const [{ pushes, problems }, rows] = await withTimeout(
      Promise.all([listPushedFirings(payloadsDir, since), fetchLoggedRows({ ...options, timeoutMs: READ_TIMEOUT_MS })]),
      2 * READ_TIMEOUT_MS,
      "unrecorded alert sweep"
    );
    return { alerts: findUnrecorded(pushes, rows, now), problems };
  } catch (err) {
    throw new Error(`could not check which pushed alerts were logged: ${errorMessage(err)}`);
  }
}

// The weekly KEDB digest (plan §6, "Weekly digest"): one top-level message on Monday morning
// with the numbers `incidents.sh kedb-stats` computes from incidents.db.
//
// Deterministic, like the other digests: no agent writes it. The message is built from the
// stats JSON, every string out of the database is escaped so it can never mention anyone, and
// it pages no one. When it last went out is persisted (createDigestClock), so the nightly
// restart neither skips nor repeats it.
//
// When the numbers cannot be had the digest says so in the log at every attempt and, after
// KEDB_DIGEST_MAX_STATS_FAILURES attempts, in a short message to the channel: a digest that
// silently stops arriving is the failure this exists to prevent.

import { join } from "node:path";
import { z } from "zod";
import { isWeeklySlotDue } from "./daily-slot.js";
import type { DigestClock } from "./escalation-digest.js";
import { runProcess } from "./kedb-git.js";
import { SlackPostRejected } from "./slack-poster.js";
import { escapeSlackText } from "./slack-text.js";

/** Monday: the plan's slot. The hour is configuration (KEDB_DIGEST_HOUR_UTC). */
export const KEDB_DIGEST_WEEKDAY_UTC = 1;
/** The window the digest reports, in days. */
export const KEDB_DIGEST_DAYS = 7;
/** Failed attempts to compute the numbers before the channel is told. */
export const KEDB_DIGEST_MAX_STATS_FAILURES = 3;
/** Entries named on the "escalations avoided" line; the total still covers all. */
const AVOIDED_NAMED = 5;
const WRONG_NAMED = 5;
const UNCOVERED_NAMED = 5;
const STALE_NAMED = 5;

const RETRY_MIN_MS = 60 * 1000;
const RETRY_MAX_MS = 60 * 60 * 1000;

const Count = z.number().int().min(0);
const Entry = z.string().min(1);

const KedbStatsSchema = z
  .object({
    window_days: Count,
    since: z.string(),
    alerts: Count,
    exact: Count,
    family: Count,
    none: Count,
    lookup_unavailable: Count,
    unreported: Count,
    match_rate: z.number().min(0).max(1).nullable(),
    predictions: z.object({ checked: Count, right: Count, precision: z.number().min(0).max(1).nullable(), refired_real: Count }),
    escalations_avoided: z
      .object({
        entries: z.array(
          z.object({
            entry_id: Entry,
            matched_fires: Count,
            actual_escalations: Count,
            baseline_fires: Count,
            baseline_escalations: Count,
            expected: z.number(),
            avoided: z.number(),
          }),
        ),
        skipped: z.array(z.object({ entry_id: Entry, reason: z.string() })),
        total: z.number(),
      })
      .nullable(),
    wrong: z.array(
      z.object({
        entry_id: Entry,
        kedb_rev: z.string().nullable(),
        mispredictions: Count,
        incident_ids: z.array(Count),
        open_proposal: z.string().nullable(),
      }),
    ),
    stale: z.array(Entry).nullable(),
    stale_days: Count,
    uncovered_min_fires: Count,
    loop: z
      .object({
        proposed: Count,
        applied: Count,
        rejected: Count,
        expired: Count,
        pending: z.array(z.object({ id: z.string(), entry_id: Entry, age_days: Count })),
        median_hours_to_approval: z.number().nullable(),
      })
      .nullable(),
    uncovered: z.array(z.object({ alert_name: z.string(), location: z.string(), fires: Count })),
    unavailable: z.object({
      kedb: z.string().nullable(),
      avoided: z.string().nullable(),
      stale: z.string().nullable(),
      loop: z.string().nullable(),
    }),
  })
  .strict();
export type KedbStats = z.infer<typeof KedbStatsSchema>;

/** @throws Error naming what is wrong with the JSON `incidents.sh kedb-stats --json` printed. */
export function parseKedbStats(raw: string): KedbStats {
  let json: unknown;
  try {
    json = JSON.parse(raw);
  } catch {
    throw new Error(`kedb-stats output is not JSON: ${raw.slice(0, 200)}`);
  }
  const parsed = KedbStatsSchema.safeParse(json);
  if (!parsed.success) {
    const issues = parsed.error.issues.map((i) => `${i.path.join(".") || "(root)"}: ${i.message}`).join("; ");
    throw new Error(`kedb-stats output does not match the expected shape: ${issues}`);
  }
  return parsed.data;
}

export interface KedbDigestPaths {
  scriptPath: string;
  dbPath: string;
  clockPath: string;
}

/** Where the digest reads and writes: this repo's script, and the data directory's database and clock. */
export function kedbDigestPaths(repoDir: string, dataDir: string): KedbDigestPaths {
  return {
    scriptPath: join(repoDir, "scripts", "incidents.sh"),
    dbPath: join(dataDir, "incidents.db"),
    clockPath: join(dataDir, "slack-kedb-digest.json"),
  };
}

export interface FetchKedbStatsOptions {
  /** Absolute path of scripts/incidents.sh (the process runs from /). */
  scriptPath: string;
  /** incidents.db; kedb-stats opens it read-only. */
  dbPath: string;
  /** The sre-kedb checkout kedb-stats reads entry history from. */
  kedbDir: string;
  days: number;
  timeoutMs: number;
}

/** Runs `incidents.sh kedb-stats --days N --json`, bounded by `timeoutMs`. */
export async function fetchKedbStats(options: FetchKedbStatsOptions): Promise<KedbStats> {
  const { scriptPath, dbPath, kedbDir, days, timeoutMs } = options;
  const result = await runProcess("bash", [scriptPath, "kedb-stats", "--days", String(days), "--json"], {
    cwd: "/",
    timeoutMs,
    env: { ...process.env, INCIDENTS_DB: dbPath, SRE_KEDB_DIR: kedbDir },
    killProcessGroup: true,
  });
  if (result.code !== 0) {
    const reason = result.stderr.trim().slice(0, 300);
    throw new Error(`incidents.sh kedb-stats exited ${result.code}${reason === "" ? "" : `: ${reason}`}`);
  }
  return parseKedbStats(result.stdout);
}

const percent = (rate: number): string => `${Math.round(rate * 100)}%`;
const number = (n: number): string => String(Math.round(n * 10) / 10);
const esc = escapeSlackText;

/**
 * The digest's text, or undefined when the window had no alerts: there is no rate to report.
 * Everything that came out of the database is escaped.
 */
export function buildKedbDigest(stats: KedbStats, now: number): string | undefined {
  if (stats.alerts === 0 || stats.match_rate === null) return undefined;

  const { predictions } = stats;
  const right =
    predictions.precision === null ? "n/a" : `${predictions.right}/${predictions.checked} (${percent(predictions.precision)})`;
  const lines = [
    `:books: *KEDB weekly* — ${new Date(now).toISOString().slice(0, 10)}: ${stats.alerts} alerts, ` +
      `${stats.exact} matched (${percent(stats.match_rate)}), predictions right ${right}`,
  ];
  if (stats.unreported > 0) {
    lines.push(`${stats.unreported} logged without KEDB fields, counted as unmatched.`);
  }
  if (stats.lookup_unavailable > 0) {
    lines.push(`${stats.lookup_unavailable} arrived while the KEDB could not be consulted, counted as unmatched.`);
  }

  const { unavailable } = stats;
  if (stats.escalations_avoided === null) {
    const shared = stats.stale === null && unavailable.stale === unavailable.avoided;
    lines.push(
      `:warning: Escalations avoided${shared ? " and stale entries" : ""} unavailable: ${esc(unavailable.avoided ?? unavailable.kedb ?? "reason not reported")}`,
    );
  } else {
    const named = stats.escalations_avoided.entries
      .filter((e) => e.avoided !== 0)
      .sort((a, b) => b.avoided - a.avoided || a.entry_id.localeCompare(b.entry_id))
      .slice(0, AVOIDED_NAMED)
      .map((e) => `${esc(e.entry_id)} ${number(e.avoided)}`);
    lines.push(`Escalations avoided ≈ ${number(stats.escalations_avoided.total)}${named.length > 0 ? ` (${named.join(", ")})` : ""}`);
  }

  if (stats.wrong.length > 0) {
    const wrong = stats.wrong
      .slice(0, WRONG_NAMED)
      .map((w) => `${esc(w.entry_id)} ×${w.mispredictions}${w.open_proposal === null ? "" : ` → review proposed (${esc(w.open_proposal)})`}`);
    lines.push(`Wrong: ${wrong.join("; ")}`);
  }

  if (stats.loop === null) {
    lines.push(`:warning: Loop numbers unavailable: ${esc(stats.unavailable.loop ?? "reason not reported")}`);
  } else {
    const { loop } = stats;
    const pending = loop.pending.slice(0, 3).map((p) => `${esc(p.id)}, ${p.age_days}d`);
    lines.push(
      `Loop: ${loop.proposed} proposed, ${loop.applied} applied` +
        (loop.rejected > 0 ? `, ${loop.rejected} rejected` : "") +
        (loop.expired > 0 ? `, ${loop.expired} expired` : "") +
        (loop.pending.length > 0 ? `, ${loop.pending.length} pending (${pending.join("; ")})` : ""),
    );
  }

  if (stats.stale === null && !(stats.escalations_avoided === null && unavailable.stale === unavailable.avoided)) {
    lines.push(`:warning: Stale entries unavailable: ${esc(unavailable.stale ?? unavailable.kedb ?? "reason not reported")}`);
  }
  if (stats.stale !== null && stats.stale.length > 0) {
    const extra = stats.stale.length > STALE_NAMED ? `, +${stats.stale.length - STALE_NAMED} more` : "";
    lines.push(`Stale (no match in ${stats.stale_days} days): ${stats.stale.slice(0, STALE_NAMED).map(esc).join(", ")}${extra}`);
  }

  if (stats.uncovered.length > 0) {
    const named = stats.uncovered.slice(0, UNCOVERED_NAMED).map((u) => `"${esc(u.alert_name)}" on ${esc(u.location)} (${u.fires}×)`);
    lines.push(`No entry yet (fired ≥${stats.uncovered_min_fires}×): ${named.join("; ")}`);
  }

  return lines.join("\n");
}

export interface KedbDigestDeps {
  clock: DigestClock;
  hourUtc: number;
  fetchStats(): Promise<KedbStats>;
  /** Posts to the channel. Rejects with SlackPostRejected when Slack refused it (nothing posted). */
  post(text: string): Promise<void>;
  log(line: string): void;
}

export type KedbDigestOutcome =
  | "not-due"
  | "waiting" // inside a retry backoff
  | "empty" // nothing to report this week
  | "posted"
  | "posted-unconfirmed" // the post failed in a way that may have succeeded; not repeated
  | "post-refused" // Slack refused it; retried
  | "stats-failed" // retried
  | "gave-up"; // told the channel the numbers could not be computed, closed this week's slot

export interface KedbDigest {
  /** Called on every sweep; posts when the weekly slot is due. Never throws. */
  tick(now: number): Promise<KedbDigestOutcome>;
}

export function createKedbDigest(deps: KedbDigestDeps): KedbDigest {
  // The count is persisted with the clock: a process that restarts between attempts (the nightly
  // restart, a crash loop) must not start counting again and never reach the notice.
  let failures = deps.clock.failures();
  let nextAttemptAt = 0;

  const backoff = (now: number): void => {
    failures++;
    deps.clock.setFailures(failures);
    nextAttemptAt = now + Math.min(RETRY_MIN_MS * 2 ** (failures - 1), RETRY_MAX_MS);
  };
  const close = (now: number): void => {
    failures = 0;
    nextAttemptAt = 0;
    deps.clock.markPosted(now); // also resets the persisted count
  };

  return {
    async tick(now) {
      if (!isWeeklySlotDue(deps.clock.lastPostedAt(), now, KEDB_DIGEST_WEEKDAY_UTC, deps.hourUtc)) return "not-due";
      if (now < nextAttemptAt) return "waiting";

      let text: string | undefined;
      try {
        text = buildKedbDigest(await deps.fetchStats(), now);
      } catch (err) {
        const reason = err instanceof Error ? err.message : String(err);
        backoff(now);
        deps.log(`[kedb-digest] could not compute the weekly numbers (attempt ${failures} of ${KEDB_DIGEST_MAX_STATS_FAILURES}): ${reason}`);
        if (failures < KEDB_DIGEST_MAX_STATS_FAILURES) return "stats-failed";
        try {
          await deps.post(`:warning: The KEDB weekly digest could not be computed: ${esc(reason.slice(0, 300))}`);
        } catch (postErr) {
          deps.log(`[kedb-digest] and the failure notice was not posted: ${postErr instanceof Error ? postErr.message : String(postErr)}`);
        }
        close(now);
        return "gave-up";
      }

      if (text === undefined) {
        deps.log("[kedb-digest] no alerts in the last week: nothing to report, nothing posted");
        close(now);
        return "empty";
      }

      try {
        await deps.post(text);
      } catch (err) {
        if (err instanceof SlackPostRejected) {
          backoff(now);
          deps.log(`[kedb-digest] Slack refused the weekly digest (attempt ${failures}): ${err.message}`);
          return "post-refused";
        }
        // It may be visible: posting it twice is worse than once late, so this week is done.
        deps.log(`[kedb-digest] the weekly digest post failed with an unknown outcome, not repeating it: ${err instanceof Error ? err.message : String(err)}`);
        close(now);
        return "posted-unconfirmed";
      }
      deps.log("[kedb-digest] weekly digest posted");
      close(now);
      return "posted";
    },
  };
}

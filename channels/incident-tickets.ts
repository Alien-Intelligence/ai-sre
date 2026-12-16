// Files the SDS issue of a legacy critical the session logged as real.
//
// Leo's rule is that any critical the session judges real gets a ticket. The session's verdict is
// written by scripts/incidents.sh into incidents.db, so this sweep reads the rows added since its
// last run and files each `real` one through the same ticketer the escalate tool uses: the one
// legacy record file, written by slack-sre alone, and the same dedup. It always asks for
// `onlyIfUnrecorded`, so an alert the escalate tool already filed, or an earlier row of the same
// fingerprint, adds nothing; a recurrence is the escalate tool's to comment.
//
// Only the alert's retained label severity decides whether it is a critical: the severity column
// is what the session typed. A row with no fingerprint, or whose alert payload is truly gone,
// cannot be verified and files nothing; it is logged. A payload that cannot be read, or a Jira
// that fails, is not "nothing": the row is retried on later sweeps, up to MAX_ATTEMPTS, then given
// up on with an ERROR naming it. Rows from before the sweep first ran are never ticketed: its first
// run only marks where the table ends.
//
// What it does not see: `incidents.sh correct` turns an incident's operator verdict to real with an
// UPDATE, and no high-water mark tracks updates. Only the session's own verdict files. That is a
// decision, not an oversight (CLAUDE.md): a correction is a person's judgment made later, outside
// the session's loop, and a person who wants an issue for it files it.
//
// Bounded: every sqlite3 call has a timeout, a sweep reads at most BATCH rows and stops starting
// rows after DEADLINE_MS, and a failing row is tracked by id (`pending`) beside the mark, so it
// never holds the mark, and the rows behind it, back.

import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, writeSync } from "node:fs";
import { dirname } from "node:path";
import { z } from "zod";
import type { AlertmanagerAlert } from "./alert-delivery.js";
import type { AlertTicketer } from "./alert-ticket.js";
import { runProcess } from "./kedb-git.js";

/** Rows read per sweep; a backlog is worked off over the following sweeps. */
const BATCH = 200;
/**
 * Attempts at one row before it is given up on. A sweep runs every minute, so this rides out a Jira
 * outage of about half an hour; a row that can never be filed costs 30 cheap attempts, then one ERROR.
 */
const MAX_ATTEMPTS = 30;
/** No new row is started past this, so a slow Jira cannot hold one sweep for the 200 x 15 s the rows could take. */
const DEADLINE_MS = 4 * 60 * 1000;

const INCIDENT_ID = /^[0-9]{1,9}$/;

const MarkFile = z
  .object({
    /** Every real incident up to this id has been examined, except those in `pending`. */
    lastId: z.number().int().nonnegative(),
    /** Incident id -> failed attempts so far. */
    pending: z.record(z.string().regex(INCIDENT_ID), z.number().int().positive()).default({}),
  })
  .strict();
type Mark = z.infer<typeof MarkFile>;

const Row = z.object({
  id: z.number().int(),
  fingerprint: z.string().nullable(),
  alert_name: z.string(),
  cause: z.string().nullable(),
});
type Row = z.infer<typeof Row>;

export interface IncidentTicketSweepDeps {
  dbPath: string;
  /** Where the high-water mark and the retry counts are kept. */
  markPath: string;
  /** Bound on each sqlite3 call. */
  timeoutMs: number;
  /** The newest retained firing of a fingerprint; undefined when none, rejects when unreadable. */
  alertOf: (fingerprint: string) => Promise<AlertmanagerAlert | undefined>;
  ticketer: Pick<AlertTicketer, "ticketLegacy">;
  log: (line: string) => void;
  sqlite3?: string;
  now?: () => number;
  deadlineMs?: number;
  maxAttempts?: number;
}

export interface SweepResult {
  /** Real rows looked at, new and retried. */
  examined: number;
  filed: number;
  failed: number;
}

export interface IncidentTicketSweep {
  /** One sweep. @throws when the database or the mark cannot be read or written: the caller logs it and the next tick retries. */
  run(): Promise<SweepResult>;
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

type RowResult = { kind: "filed" } | { kind: "none" } | { kind: "failed"; reason: string };

export function createIncidentTicketSweep(deps: IncidentTicketSweepDeps): IncidentTicketSweep {
  const { dbPath, markPath, timeoutMs, alertOf, ticketer, log, sqlite3 = "sqlite3", now = Date.now, deadlineMs = DEADLINE_MS, maxAttempts = MAX_ATTEMPTS } = deps;

  async function query(sql: string): Promise<unknown[]> {
    const result = await runProcess(sqlite3, ["-readonly", "-json", dbPath, sql], { cwd: "/", timeoutMs });
    if (result.code !== 0) throw new Error(`cannot read incidents.db (${dbPath}): ${result.stderr.trim().slice(0, 300) || `sqlite3 exited ${result.code}`}`);
    // sqlite3 -json prints nothing at all for an empty result
    if (result.stdout.trim() === "") return [];
    const rows: unknown = JSON.parse(result.stdout);
    if (!Array.isArray(rows)) throw new Error("incidents.db answered something that is not a list of rows");
    return rows;
  }

  /** The mark, or undefined when there is none yet. A mark that cannot be read throws: re-baselining would skip rows. */
  function readMark(): Mark | undefined {
    if (!existsSync(markPath)) return undefined;
    try {
      return MarkFile.parse(JSON.parse(readFileSync(markPath, "utf8")));
    } catch (err) {
      throw new Error(`the incident ticket mark ${markPath} is unreadable (${errorMessage(err)}); fix or delete it, which re-baselines to the end of incidents.db`);
    }
  }

  /** Durable before it replaces the old mark: a crash between the write and the rename must leave one of the two. */
  function writeMark(mark: Mark): void {
    mkdirSync(dirname(markPath), { recursive: true });
    const temp = `${markPath}.tmp`;
    const fd = openSync(temp, "w");
    try {
      writeSync(fd, JSON.stringify(mark));
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(temp, markPath);
  }

  async function maxId(): Promise<number> {
    const [top] = await query("SELECT COALESCE(MAX(id), 0) AS id FROM incidents;");
    return z.object({ id: z.number().int() }).parse(top).id;
  }

  async function ticketRow(row: Row): Promise<RowResult> {
    const skip = (why: string): RowResult => {
      log(`[incident-tickets] incident ${row.id} (${row.alert_name}) judged real, not ticketed: ${why}`);
      return { kind: "none" };
    };
    if (row.fingerprint === null || row.fingerprint === "") return skip("it was logged with no fingerprint, so its alert cannot be found");
    let alert: AlertmanagerAlert | undefined;
    try {
      alert = await alertOf(row.fingerprint);
    } catch (err) {
      return { kind: "failed", reason: `its retained alert could not be read: ${errorMessage(err)}` };
    }
    if (alert === undefined) return skip(`no retained alert for fingerprint ${row.fingerprint}, so its severity cannot be verified`);
    const outcome = await ticketer.ticketLegacy(alert, row.cause?.trim() || `the session logged incident ${row.id} as real`, { onlyIfUnrecorded: true });
    if (outcome === undefined) return { kind: "none" };
    if (outcome.status === "failed") return { kind: "failed", reason: outcome.reason };
    log(`[incident-tickets] incident ${row.id} (${row.alert_name}): SDS ${outcome.issueKey} ${outcome.url}`);
    return { kind: "filed" };
  }

  const SELECT = "SELECT id, fingerprint, alert_name, cause FROM incidents WHERE verdict = 'real'";

  return {
    async run() {
      const started = now();
      const expired = () => now() - started >= deadlineMs;
      const result: SweepResult = { examined: 0, filed: 0, failed: 0 };

      if (!existsSync(dbPath)) {
        // Nothing logged yet: 0, so the first rows once the database exists are not skipped
        if (readMark() === undefined) writeMark({ lastId: 0, pending: {} });
        return result;
      }
      const mark = readMark();
      const top = await maxId();
      if (mark === undefined) {
        writeMark({ lastId: top, pending: {} });
        return result;
      }
      if (top < mark.lastId) {
        throw new Error(`incidents.db has fewer rows than the mark (newest id ${top}, mark ${mark.lastId}): it was recreated. Delete ${markPath} to re-baseline to its end`);
      }

      const pending = { ...mark.pending };
      /** One row's outcome into the totals and the retry counts. */
      const settle = (row: Row, outcome: RowResult) => {
        result.examined += 1;
        if (outcome.kind === "failed") {
          result.failed += 1;
          const attempts = (pending[String(row.id)] ?? 0) + 1;
          if (attempts >= maxAttempts) {
            log(`[incident-tickets] ERROR: giving up on incident ${row.id} (${row.alert_name}, fingerprint ${row.fingerprint ?? "none"}) after ${attempts} attempts, no SDS ticket: ${outcome.reason}`);
            delete pending[String(row.id)];
          } else {
            log(`[incident-tickets] incident ${row.id} (${row.alert_name}) not ticketed yet (attempt ${attempts} of ${maxAttempts}): ${outcome.reason}`);
            pending[String(row.id)] = attempts;
          }
          return;
        }
        delete pending[String(row.id)];
        if (outcome.kind === "filed") result.filed += 1;
      };

      let stopped = false;
      // Rows that failed before first: their ids are ours, digits only
      const retryIds = Object.keys(pending).filter((id) => INCIDENT_ID.test(id)).map(Number);
      if (retryIds.length > 0) {
        const rows = (await query(`${SELECT} AND id IN (${retryIds.join(",")}) ORDER BY id;`)).map((row) => Row.parse(row));
        for (const id of retryIds) if (!rows.some((row) => row.id === id)) delete pending[String(id)];
        for (const row of rows) {
          if (expired()) {
            stopped = true;
            break;
          }
          settle(row, await ticketRow(row));
        }
      }

      let lastId = mark.lastId;
      if (!stopped) {
        const rows = (await query(`${SELECT} AND id > ${mark.lastId} ORDER BY id LIMIT ${BATCH};`)).map((row) => Row.parse(row));
        let examinedThrough = mark.lastId;
        for (const row of rows) {
          if (expired()) {
            stopped = true;
            break;
          }
          settle(row, await ticketRow(row));
          examinedThrough = row.id;
        }
        // Everything up to the newest id seen before the read is examined when the batch was not full and nothing stopped it
        lastId = !stopped && rows.length < BATCH ? Math.max(top, examinedThrough) : examinedThrough;
      }

      writeMark({ lastId, pending });
      return result;
    },
  };
}

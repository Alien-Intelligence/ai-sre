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
// is what the session typed. A row with no fingerprint, or whose alert is no longer retained, cannot
// be verified and files nothing; it is logged. Rows from before the sweep first ran are never
// ticketed: its first run only marks where the table ends.
//
// A row whose filing failed (Jira down) is retried: the mark stops before it. That is safe because
// every filing is idempotent.

import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { z } from "zod";
import type { AlertmanagerAlert } from "./alert-delivery.js";
import type { AlertTicketer } from "./alert-ticket.js";
import { runProcess } from "./kedb-git.js";

/** Rows read per sweep; a backlog is worked off over the following sweeps. */
const BATCH = 200;

const MarkFile = z.object({ lastId: z.number().int().nonnegative() }).strict();

const Row = z.object({
  id: z.number().int(),
  fingerprint: z.string().nullable(),
  alert_name: z.string(),
  verdict: z.string(),
  cause: z.string().nullable(),
});
type Row = z.infer<typeof Row>;

export interface IncidentTicketSweepDeps {
  dbPath: string;
  /** Where the high-water mark (the last incident id examined) is kept. */
  markPath: string;
  /** Bound on each sqlite3 call. */
  timeoutMs: number;
  /** The newest retained firing of a fingerprint; undefined when none, rejects when unreadable. */
  alertOf: (fingerprint: string) => Promise<AlertmanagerAlert | undefined>;
  ticketer: Pick<AlertTicketer, "ticketLegacy">;
  log: (line: string) => void;
  sqlite3?: string;
}

export interface SweepResult {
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

export function createIncidentTicketSweep(deps: IncidentTicketSweepDeps): IncidentTicketSweep {
  const { dbPath, markPath, timeoutMs, alertOf, ticketer, log, sqlite3 = "sqlite3" } = deps;

  async function query(sql: string): Promise<unknown[]> {
    const result = await runProcess(sqlite3, ["-readonly", "-json", dbPath, sql], { cwd: "/", timeoutMs });
    if (result.code !== 0) throw new Error(`cannot read incidents.db (${dbPath}): ${result.stderr.trim().slice(0, 300) || `sqlite3 exited ${result.code}`}`);
    // sqlite3 -json prints nothing at all for an empty result
    if (result.stdout.trim() === "") return [];
    const rows: unknown = JSON.parse(result.stdout);
    if (!Array.isArray(rows)) throw new Error("incidents.db answered something that is not a list of rows");
    return rows;
  }

  function readMark(): number | undefined {
    if (!existsSync(markPath)) return undefined;
    return MarkFile.parse(JSON.parse(readFileSync(markPath, "utf8"))).lastId;
  }

  function writeMark(lastId: number): void {
    mkdirSync(dirname(markPath), { recursive: true });
    const temp = `${markPath}.tmp`;
    writeFileSync(temp, JSON.stringify({ lastId }), "utf8");
    renameSync(temp, markPath);
  }

  /** Files one real incident; true when an issue was filed or failed to be, false when there was nothing to file. */
  async function ticketRow(row: Row): Promise<"filed" | "failed" | "none"> {
    const skip = (why: string): "none" => {
      log(`[incident-tickets] incident ${row.id} (${row.alert_name}) judged real, not ticketed: ${why}`);
      return "none";
    };
    if (row.fingerprint === null || row.fingerprint === "") return skip("it was logged with no fingerprint, so its alert cannot be found");
    let alert: AlertmanagerAlert | undefined;
    try {
      alert = await alertOf(row.fingerprint);
    } catch (err) {
      return skip(`its retained alert could not be read: ${errorMessage(err)}`);
    }
    if (alert === undefined) return skip(`no retained alert for fingerprint ${row.fingerprint}, so its severity cannot be verified`);
    const outcome = await ticketer.ticketLegacy(alert, row.cause?.trim() || `the session logged incident ${row.id} as real`, { onlyIfUnrecorded: true });
    if (outcome === undefined) return "none";
    if (outcome.status === "failed") {
      log(`[incident-tickets] ERROR: incident ${row.id} (${row.alert_name}) judged real but its SDS ticket was not filed: ${outcome.reason}`);
      return "failed";
    }
    log(`[incident-tickets] incident ${row.id} (${row.alert_name}): SDS ${outcome.issueKey} ${outcome.url}`);
    return "filed";
  }

  return {
    async run() {
      if (!existsSync(dbPath)) return { examined: 0, filed: 0, failed: 0 };
      const mark = readMark();
      if (mark === undefined) {
        const [top] = await query("SELECT COALESCE(MAX(id), 0) AS id FROM incidents;");
        writeMark(z.object({ id: z.number().int() }).parse(top).id);
        return { examined: 0, filed: 0, failed: 0 };
      }

      const rows = (await query(`SELECT id, fingerprint, alert_name, verdict, cause FROM incidents WHERE id > ${mark} ORDER BY id LIMIT ${BATCH};`)).map((row) => Row.parse(row));
      let filed = 0;
      let failed = 0;
      let firstFailure: number | undefined;
      for (const row of rows) {
        if (row.verdict !== "real") continue;
        const result = await ticketRow(row);
        if (result === "filed") filed += 1;
        if (result === "failed") {
          failed += 1;
          firstFailure ??= row.id;
        }
      }
      if (rows.length > 0) writeMark(firstFailure === undefined ? rows[rows.length - 1].id : firstFailure - 1);
      return { examined: rows.length, filed, failed };
    },
  };
}

// The KEDB result of triage, kept per alert fingerprint for incidents.sh.
//
// The channel matches every pushed alert against the KEDB, but the incident row is written
// later, by the agent or a sub-agent, through scripts/incidents.sh. Copying the flags from the
// alert's meta was only asked of them, and 38 % of a week's incidents came out without. So the
// triage result is written next to the alert's retained payloads
// (data/alert-payloads/<fingerprint>/kedb.json), and `incidents.sh log` fills the KEDB columns
// from it, and refuses a row for which neither the caller nor this record has them.
//
// The file is replaced at each triage of the fingerprint, so it holds the latest result, and
// the payload store's pruning deletes it with the rest of the directory after 7 days.
// Recording must never cost an alert its delivery: it never rejects, is bounded and logs.

import { mkdir, rename, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { fingerprintDir } from "./alert-payload-store.js";
import { type KedbAlert, type KedbLookup, type KedbMatch, kedbTriageFields } from "./kedb-index.js";
import { withTimeout } from "./with-timeout.js";

export const KEDB_TRIAGE_FILE = "kedb.json";
const RECORD_TIMEOUT_MS = 5 * 1000;

export interface KedbTriageRecorderOptions {
  /** The alert payload store's directory (<data>/alert-payloads). */
  dir: string;
  now?: () => number;
  log?: (line: string) => void;
}

export interface KedbTriageRecorder {
  /** Never rejects. */
  record(fingerprint: string | undefined, match: KedbMatch): Promise<void>;
}

/**
 * Matches the alert against the KEDB and records the result, in that order, and returns the
 * match only once the record is on disk: the push that follows tells the session to log this
 * alert, and incidents.sh reads the record then. Never rejects (lookup() and record() do not).
 */
export async function lookupAndRecord(alert: KedbAlert & { fingerprint?: string }, lookup: KedbLookup, recorder: KedbTriageRecorder): Promise<KedbMatch> {
  const match = await lookup.lookup(alert);
  await recorder.record(alert.fingerprint, match);
  return match;
}

export function createKedbTriageRecorder(options: KedbTriageRecorderOptions): KedbTriageRecorder {
  const { dir, now = Date.now, log = (line) => console.error(line) } = options;
  let sequence = 0;

  async function write(fingerprint: string | undefined, match: KedbMatch): Promise<void> {
    const fpDir = join(dir, fingerprintDir(fingerprint));
    await mkdir(fpDir, { recursive: true, mode: 0o700 });
    const path = join(fpDir, KEDB_TRIAGE_FILE);
    // Unique per write: two records of one fingerprint in flight must not share a temporary file.
    const temp = `${path}.${process.pid}-${sequence++}.tmp`;
    const record = { recorded_at: new Date(now()).toISOString(), ...kedbTriageFields(match) };
    try {
      await writeFile(temp, JSON.stringify(record), { mode: 0o600 });
      await rename(temp, path);
    } catch (err) {
      await rm(temp, { force: true });
      throw err;
    }
  }

  return {
    async record(fingerprint, match) {
      try {
        await withTimeout(write(fingerprint, match), RECORD_TIMEOUT_MS, "KEDB triage record");
      } catch (err) {
        // The incident row of this alert will be refused unless its writer passes the flags:
        // loud on purpose, and never the payload.
        log(`[kedb-triage] could not record the KEDB result of ${JSON.stringify(fingerprint)}: ${err instanceof Error ? err.message : String(err)}`);
      }
    },
  };
}

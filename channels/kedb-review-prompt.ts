// Asks the agent to review a KEDB entry that keeps mispredicting (plan §6, "Stale and wrong
// entries": two mispredictions prompt a review).
//
// The weekly digest tells the operators; the agent never sees it, because slack-sre drops bot
// messages. So the channel pushes its own event into the session: `kedb_entry_wrong`, once per
// entry revision (kedb_id, kedb_rev) that kedb-stats counts at least twice wrong, with no
// proposal open for the entry. The marker of what was prompted is persisted, so a restart does
// not ask again, and a revised entry (a new kedb_rev) starts again from zero because kedb-stats
// counts per revision.
//
// A prompt that could not be sent is not marked: the next run sends it.

import { mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type { KedbStats } from "./kedb-digest.js";

/** How far back mispredictions are counted for a prompt. Longer than the weekly digest's window. */
export const REVIEW_PROMPT_WINDOW_DAYS = 30;
/** Incident ids named in the prompt; the rest are counted. */
const INCIDENTS_NAMED = 10;

export interface KedbReviewPrompterOptions {
  /** kedb-stats over REVIEW_PROMPT_WINDOW_DAYS. */
  fetchStats(): Promise<KedbStats>;
  /** Pushes an event into the Claude session; rejects when it could not be delivered. */
  notifyAgent(content: string, meta: Record<string, string>): Promise<void>;
  /** data/kedb-review-prompts.json */
  markerPath: string;
  log(line: string): void;
}

export interface KedbReviewPrompter {
  /** Looks at the numbers and prompts for what is new. Resolves with the prompts sent; never throws. */
  tick(): Promise<number>;
}

const markerKey = (entryId: string, rev: string | null): string => `${entryId}@${rev ?? "none"}`;

function loadMarkers(path: string, log: (line: string) => void): Set<string> {
  try {
    const parsed: unknown = JSON.parse(readFileSync(path, "utf8"));
    if (
      typeof parsed === "object" &&
      parsed !== null &&
      "prompted" in parsed &&
      Array.isArray(parsed.prompted) &&
      parsed.prompted.every((k): k is string => typeof k === "string")
    ) {
      return new Set(parsed.prompted);
    }
    log(`[kedb-review] ${path} is not the expected shape; prompting as if nothing had been prompted`);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      log(`[kedb-review] cannot read ${path}; prompting as if nothing had been prompted: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  return new Set();
}

function saveMarkers(path: string, markers: ReadonlySet<string>, log: (line: string) => void): void {
  const temp = `${path}.tmp`;
  try {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(temp, JSON.stringify({ version: 1, prompted: [...markers].sort() }), "utf8");
    renameSync(temp, path);
  } catch (err) {
    log(`[kedb-review] failed to persist ${path}: ${err instanceof Error ? err.message : String(err)}`);
    try {
      unlinkSync(temp);
    } catch {
      // Nothing to clean up, or the directory is unwritable: the error above says which.
    }
  }
}

export function createKedbReviewPrompter(options: KedbReviewPrompterOptions): KedbReviewPrompter {
  const { fetchStats, notifyAgent, markerPath, log } = options;

  return {
    async tick() {
      let stats: KedbStats;
      try {
        stats = await fetchStats();
      } catch (err) {
        log(`[kedb-review] could not read the KEDB numbers: ${err instanceof Error ? err.message : String(err)}`);
        return 0;
      }

      const markers = loadMarkers(markerPath, log);
      let sent = 0;
      for (const wrong of stats.wrong) {
        const key = markerKey(wrong.entry_id, wrong.kedb_rev);
        if (wrong.open_proposal !== null || markers.has(key)) continue;

        const named = wrong.incident_ids.slice(0, INCIDENTS_NAMED).map((id) => `#${id}`);
        const more = wrong.incident_ids.length > INCIDENTS_NAMED ? `, +${wrong.incident_ids.length - INCIDENTS_NAMED} more` : "";
        const content =
          `KEDB entry ${wrong.entry_id}${wrong.kedb_rev === null ? "" : ` (rev ${wrong.kedb_rev})`} has mispredicted ` +
          `${wrong.mispredictions} times in the last ${REVIEW_PROMPT_WINDOW_DAYS} days: incidents ${named.join(", ")}${more}. ` +
          `Have a sub-agent read the entry and those incidents. If the entry should change, call propose_runbook_update ` +
          `for it with one of those incidents as incident_id; if it is right and the verdicts were wrong, say why in the thread of the incident.`;
        try {
          await notifyAgent(content, {
            type: "kedb_entry_wrong",
            entry_id: wrong.entry_id,
            kedb_rev: wrong.kedb_rev ?? "none",
            mispredictions: String(wrong.mispredictions),
            incident_ids: wrong.incident_ids.join(","),
          });
        } catch (err) {
          log(`[kedb-review] could not prompt the agent about ${key}; will retry: ${err instanceof Error ? err.message : String(err)}`);
          continue;
        }
        markers.add(key);
        saveMarkers(markerPath, markers, log);
        sent++;
        log(`[kedb-review] asked the agent to review ${key} (${wrong.mispredictions} mispredictions)`);
      }
      return sent;
    },
  };
}

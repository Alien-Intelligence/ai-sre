// The labels of an alert the channel pushed, read back from its retained payload.
//
// The escalate tool holds an escalation below critical to the alert's own label severity and
// environment (escalator.ts), and the session must not be the source of either. The payloads
// signoz-webhook keeps for 7 days (alert-payload-store.ts) are the channel's own record of what
// Alertmanager sent, on the same disk: the newest firing one of the fingerprint names the labels.

import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { fingerprintDir } from "./alert-payload-store.js";
import type { AlertLabels, LabelsOf } from "./escalator.js";
import { withTimeout } from "./with-timeout.js";

export interface AlertLabelLookupOptions {
  /** The payload store's directory (<data>/alert-payloads). */
  payloadDir: string;
  timeoutMs: number;
}

const FIRING_FILE = /^\d+-\d+-firing\.json$/;

function labelOf(labels: Record<string, unknown>, key: string): string | undefined {
  const value = labels[key];
  return typeof value === "string" ? value : undefined;
}

/**
 * The labels of the newest retained firing of `fingerprint`, or undefined when none is kept
 * (never pushed, or past the 7 days). Rejects when the directory or the file cannot be read:
 * that is not the same as none being kept.
 */
export function createAlertLabelLookup(options: AlertLabelLookupOptions): LabelsOf {
  const { payloadDir, timeoutMs } = options;

  async function read(fingerprint: string): Promise<AlertLabels | undefined> {
    const dir = join(payloadDir, fingerprintDir(fingerprint));
    let names: string[];
    try {
      names = (await readdir(dir)).filter((name) => FIRING_FILE.test(name));
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return undefined;
      throw err;
    }
    // <received ms>-<n>-firing.json: the receive time is a fixed-width prefix, so the last sorts newest
    const newest = names.sort().at(-1);
    if (newest === undefined) return undefined;

    const record: unknown = JSON.parse(await readFile(join(dir, newest), "utf8"));
    const alert = typeof record === "object" && record !== null && "alert" in record ? record.alert : undefined;
    const labels = typeof alert === "object" && alert !== null && "labels" in alert ? alert.labels : undefined;
    if (typeof labels !== "object" || labels === null) throw new Error(`${newest} holds no alert labels`);
    const raw = labels as Record<string, unknown>;
    return { severity: labelOf(raw, "severity"), environment: labelOf(raw, "environment") };
  }

  return (fingerprint) => withTimeout(read(fingerprint), timeoutMs, "reading the retained alert labels");
}

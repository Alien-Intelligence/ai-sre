// The labels of an alert the channel pushed, read back from its retained payload.
//
// The escalate tool holds an escalation below critical to the alert's own label severity and
// environment (escalator.ts), and the session must not be the source of either. The payloads
// signoz-webhook keeps for 7 days (alert-payload-store.ts) are the channel's own record of what
// Alertmanager sent, on the same disk: the newest firing one of the fingerprint names the labels.

import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import type { AlertmanagerAlert } from "./alert-delivery.js";
import { fingerprintDir } from "./alert-payload-store.js";
import { SEVERITIES, type Severity } from "./escalation-store.js";
import { withTimeout } from "./with-timeout.js";

/** What an alert's labels say, raw: `severity` and `environment` as written, `cluster` from `k8s_cluster_name`. */
export interface AlertLabels {
  severity?: string;
  environment?: string;
  cluster?: string;
}

/** The labels of the newest firing retained for a fingerprint, or undefined when none is retained. Rejects on a read failure. */
export type LabelsOf = (alertFingerprint: string) => Promise<AlertLabels | undefined>;

/**
 * The escalation severity a label severity stands for. Sentinel-class alerts carry `page` and
 * `ticket` (2 and 14 of the 41 payloads retained on the live bot on 2026-12-15), not critical and
 * warning: a page is a critical, a ticket a warning. Anything else is not comparable.
 */
export function labelSeverity(raw: string | undefined): Severity | undefined {
  const value = raw?.trim().toLowerCase();
  if (value === "page") return "critical";
  if (value === "ticket") return "warning";
  return SEVERITIES.find((severity) => severity === value);
}

export interface AlertLabelLookupOptions {
  /** The payload store's directory (<data>/alert-payloads). */
  payloadDir: string;
  timeoutMs: number;
}

const FIRING_FILE = /^\d+-\d+-firing\.json$/;

function stringFields(value: unknown): Record<string, string> {
  if (typeof value !== "object" || value === null) return {};
  return Object.fromEntries(Object.entries(value).filter((entry): entry is [string, string] => typeof entry[1] === "string"));
}

/**
 * The newest retained firing of `fingerprint` as Alertmanager sent it, or undefined when none is
 * kept (never pushed, or past the 7 days). Rejects when the directory or the file cannot be read or
 * is not an alert: that is not the same as none being kept.
 */
function createNewestFiringReader(options: AlertLabelLookupOptions): (fingerprint: string) => Promise<Record<string, unknown> | undefined> {
  const { payloadDir, timeoutMs } = options;

  async function read(fingerprint: string): Promise<Record<string, unknown> | undefined> {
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
    if (typeof alert !== "object" || alert === null || !("labels" in alert) || typeof alert.labels !== "object" || alert.labels === null) {
      throw new Error(`${newest} holds no alert labels`);
    }
    return alert as Record<string, unknown>;
  }

  return (fingerprint) => withTimeout(read(fingerprint), timeoutMs, "reading the retained alert");
}

/**
 * The newest retained firing of `fingerprint` as Alertmanager sent it, or undefined when none is
 * kept. Rejects when it cannot be read or lacks what an issue needs (a startsAt).
 */
export function createRetainedAlertLookup(options: AlertLabelLookupOptions): (fingerprint: string) => Promise<AlertmanagerAlert | undefined> {
  const newest = createNewestFiringReader(options);
  return async (fingerprint) => {
    const raw = await newest(fingerprint);
    if (raw === undefined) return undefined;
    if (typeof raw.startsAt !== "string" || raw.startsAt === "") throw new Error(`the retained alert of ${fingerprint} has no startsAt`);
    return {
      status: "firing",
      labels: stringFields(raw.labels),
      annotations: stringFields(raw.annotations),
      startsAt: raw.startsAt,
      endsAt: typeof raw.endsAt === "string" ? raw.endsAt : "",
      ...(typeof raw.generatorURL === "string" ? { generatorURL: raw.generatorURL } : {}),
      fingerprint: typeof raw.fingerprint === "string" ? raw.fingerprint : fingerprint,
    };
  };
}

/** The labels of the newest retained firing of a fingerprint, or undefined when none is kept. Rejects on a read failure. */
export function createAlertLabelLookup(options: AlertLabelLookupOptions): LabelsOf {
  const newest = createNewestFiringReader(options);
  return async (fingerprint) => {
    const raw = await newest(fingerprint);
    if (raw === undefined) return undefined;
    const labels = stringFields(raw.labels);
    return { severity: labels.severity, environment: labels.environment, cluster: labels.k8s_cluster_name };
  };
}

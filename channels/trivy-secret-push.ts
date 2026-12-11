// The push of an exposed-secret finding to the session (trivy-webhook.ts).
//
// The agent investigates the finding and logs an incident for its trivy-secret-* fingerprint, and
// incidents.sh refuses a row without KEDB fields. So the finding is matched against the KEDB like
// a SigNoz alert is, and the result is recorded under that fingerprint before the session is told.

import type { KedbLookup } from "./kedb-index.js";
import { formatKedbBlock, kedbMeta } from "./kedb-index.js";
import { lookupAndRecord, type KedbTriageRecorder } from "./kedb-triage-record.js";
import type { SecretEscalation } from "./trivy-slack.js";

/** The KEDB entry for exposed secrets, which routes by this channel and matches no label. */
export const SECRET_KEDB_ENTRY = "trivy-exposed-secret/_family";
const MAX_LISTED = 10;

export type SecretPushParams = {
  content: string;
  meta: Record<string, string>;
};

export interface SecretPush {
  escalation: SecretEscalation;
  reportName: string;
  threadTs: string;
  channel: string;
  lookup: KedbLookup;
  recorder: KedbTriageRecorder;
  /** Sends the notification to the session. */
  notify: (params: SecretPushParams) => Promise<void>;
}

export function secretFingerprint(reportName: string): string {
  return `trivy-secret-${reportName}`;
}

/**
 * Records the KEDB result for the finding, then notifies. The entry is named by the channel
 * (kedb_id), never taken from the finding's own text, so what a registry or an image puts in its
 * names cannot select another entry.
 */
export async function pushSecretToSession(push: SecretPush): Promise<void> {
  const { escalation, reportName, threadTs, channel } = push;
  const { image, workload, namespace, secrets } = escalation;
  const fingerprint = secretFingerprint(reportName);
  const match = await lookupAndRecord(
    { labels: { alertname: "Trivy Exposed Secret", kedb_id: SECRET_KEDB_ENTRY }, annotations: {}, fingerprint },
    push.lookup,
    push.recorder
  );

  const criticalCount = secrets.filter((s) => s.severity === "CRITICAL").length;
  const highCount = secrets.filter((s) => s.severity === "HIGH").length;
  await push.notify({
    content: [
      `Exposed secret(s) in ${image} (${workload}, ${namespace}), already posted and paged once in thread ${threadTs}.`,
      ...secrets.slice(0, MAX_LISTED).map((s) => `- [${s.severity}] ${s.ruleID} (${s.category}): ${s.title} in ${s.target}`),
      formatKedbBlock(match),
    ].join("\n"),
    meta: {
      kind: "secret",
      severity: criticalCount > 0 ? "critical" : highCount > 0 ? "high" : "medium",
      namespace,
      image,
      workload,
      secret_count: String(secrets.length),
      fingerprint,
      thread_ts: threadTs,
      channel,
      ...kedbMeta(match),
    },
  });
}

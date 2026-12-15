// The escalate tool as the model sees it: arguments in, a tool result out.
//
// Kept out of slack-sre.ts, which runs the whole channel at import, so that the mapping is
// tested. Agentic tool rule (CLAUDE_ERROR_PATTERNS.md §15): every failure, a refusal included,
// is a result with `isError` that the model reads and acts on. Nothing here throws, because a
// throw aborts the turn and the model never learns why nothing was posted.

import { isTrivyEscalation, TRIVY_ESCALATION_REFUSED } from "./escalation-policy.js";
import { parseEscalateArgs, type EscalateOutcome, type EscalateRefusal, type Escalator } from "./escalator.js";
import { describePostFailure, SlackPostRejected } from "./slack-poster.js";

export interface EscalateToolResult {
  content: Array<{ type: "text"; text: string }>;
  isError: boolean;
}

export interface EscalateToolDeps {
  escalator: Pick<Escalator, "escalate">;
  log: (line: string) => void;
}

function result(text: string, isError: boolean): EscalateToolResult {
  return { content: [{ type: "text", text }], isError };
}

/** The escalate tool's answer, worded so the agent knows what the operators saw. */
export function describeEscalation(outcome: EscalateOutcome | EscalateRefusal): { text: string; isError: boolean } {
  if (outcome.kind === "refused") return { text: outcome.reason, isError: true };
  const thread = JSON.stringify({ channel: outcome.channel, thread_ts: outcome.ts });
  if (outcome.kind === "posted") {
    const how = outcome.recovered ? "an earlier attempt that timed out had landed; adopted it" : "posted a new top-level escalation";
    const replaced = outcome.superseded
      ? `, re-paging and superseding the waiting thread ${outcome.superseded.ts} (${outcome.superseded.reason}); a reply in either acknowledges`
      : "";
    return { text: `escalated: ${how}${replaced}. Post updates in ${thread} with the reply tool.`, isError: false };
  }
  switch (outcome.page.status) {
    case "not_needed":
      return {
        text: `already escalated and still waiting for the team, so nothing new was posted; post updates in that thread with the reply tool: ${thread}`,
        isError: false,
      };
    case "sent":
      return {
        text: `already escalated and still waiting: your message was posted in that thread with every operator mentioned and broadcast to the channel. Post updates there with the reply tool: ${thread}`,
        isError: false,
      };
    case "failed":
      return {
        text:
          `the escalation thread is waiting, but paging the operators in it failed: ${outcome.page.reason}. ` +
          `Call escalate again to retry the page (it can repeat a page, never a thread): ${thread}`,
        isError: true,
      };
  }
}

/** Runs one escalate call. Always resolves to a result. */
export async function runEscalateTool(args: unknown, deps: EscalateToolDeps): Promise<EscalateToolResult> {
  const parsed = parseEscalateArgs(args);
  if ("error" in parsed) return result(parsed.error, true);
  const { request } = parsed;

  // Trivy findings are posted, and paged at most once, by the Trivy channel itself
  if (isTrivyEscalation(request.alertFingerprint)) {
    deps.log(`[slack-sre] refused a Trivy escalation from the agent: ${request.alertFingerprint} (${request.alertName})`);
    return result(TRIVY_ESCALATION_REFUSED, true);
  }

  try {
    const outcome = await deps.escalator.escalate(request);
    const answer = describeEscalation(outcome);
    deps.log(`[slack-sre] escalate ${request.alertFingerprint} (${request.alertName}, ${request.severity}): ${answer.text}`);
    return result(answer.text, answer.isError);
  } catch (err) {
    const text =
      err instanceof SlackPostRejected
        ? `escalation failed, nothing was posted: ${err.message}`
        : `escalation outcome unknown: ${describePostFailure(err)}. Calling escalate again for this fingerprint is ` +
          `safe: it checks the channel first and never posts a second thread.`;
    deps.log(`[slack-sre] escalate ${request.alertFingerprint} (${request.alertName}, ${request.severity}) failed: ${text}`);
    return result(text, true);
  }
}

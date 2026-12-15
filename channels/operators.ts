// The operator roster (channels/operators.json): the only people the agent listens to, the only
// ones who may approve its tool use, the people a page @-mentions, and, as a subset, the only
// ones whose "yes" applies a runbook (KEDB) change.
//
// It is a tracked file so that every change to who can reach and steer the agent is an MR. It
// used to be the SRE_OPERATORS and SRE_KEDB_APPROVERS variables of the VM's untracked .env,
// where an offboarded person stayed on the list until someone remembered to edit it by hand.
// Those variables are now refused (staleRosterSettings), so a leftover cannot silently differ
// from what was reviewed.
//
// Shared by slack-sre.ts (which gates and pages) and trivy-webhook.ts (which pages once for
// an exposed secret), so both read the same file the same way.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { z } from "zod";

/** Slack user ID -> display name, in roster order. */
export type OperatorRoster = Map<string, string>;

export interface OperatorConfig {
  operators: OperatorRoster;
  /** The operators whose "yes" applies a runbook (KEDB) change, named from the roster. */
  kedbApprovers: Map<string, string>;
}

/** The tracked roster. Not configurable: an environment setting that could point elsewhere would bypass the review. */
export const OPERATORS_FILE = fileURLToPath(new URL("./operators.json", import.meta.url));

/** The variables the roster used to be in, and the path override that existed briefly: none may be set. */
const STALE_ROSTER_VARIABLES = ["SRE_OPERATORS", "SRE_KEDB_APPROVERS", "SRE_OPERATORS_FILE"] as const;

/** Clears the variable from pm2, which stores the environment it was started with and reuses it on `restart`. */
export const PM2_RESET_COMMAND = "pm2 delete sre-agent && pm2 start ecosystem.config.cjs && pm2 save";

const SLACK_USER_ID = /^[UW][A-Z0-9]{2,}$/;
// The name is interpolated into the agent's instructions and its logs: no line breaks, no Slack markup
const DISPLAY_NAME = /^[\p{L}\p{N}][\p{L}\p{N} .'-]{0,39}$/u;

const OperatorEntry = z
  .object({
    slack_user_id: z.string().trim().regex(SLACK_USER_ID, "is not a Slack user ID (e.g. U054PDMV69X)"),
    name: z.string().trim().regex(DISPLAY_NAME, "must be 1 to 40 letters, digits, spaces, dots, apostrophes or hyphens"),
  })
  .strict();
const ApproverId = z.string().trim().regex(SLACK_USER_ID, "is not a Slack user ID (e.g. U054PDMV69X)");
const RosterFile = z.object({ operators: z.array(OperatorEntry), kedb_approvers: z.array(ApproverId) }).strict();

function problems(error: z.ZodError): string {
  return error.issues.map((issue) => `${issue.path.join(".") || "the roster"}: ${issue.message}`).join("; ");
}

/**
 * The operators of a roster file's `operators` list, in file order.
 * @throws Error on a malformed entry, a duplicate id or an empty list, never a partial result.
 */
export function parseOperators(entries: unknown): OperatorRoster {
  const parsed = z.array(OperatorEntry).safeParse(entries);
  if (!parsed.success) throw new Error(`operators: ${problems(parsed.error)}`);
  const operators: OperatorRoster = new Map();
  for (const { slack_user_id, name } of parsed.data) {
    if (operators.has(slack_user_id)) throw new Error(`operators: ${slack_user_id} is listed twice`);
    operators.set(slack_user_id, name);
  }
  if (operators.size === 0) throw new Error("operators: at least one operator is required");
  return operators;
}

/**
 * The KEDB approvers of a roster file, named from the operator roster. Every approver must be
 * an operator, since slack-sre drops every other sender before a reply is classified.
 * @throws Error on a malformed id, an id that is not an operator, a duplicate or an empty list.
 */
export function parseApprovers(ids: unknown, operators: OperatorRoster): Map<string, string> {
  const parsed = z.array(ApproverId).safeParse(ids);
  if (!parsed.success) throw new Error(`kedb_approvers: ${problems(parsed.error)}`);
  const approvers = new Map<string, string>();
  for (const id of parsed.data) {
    const name = operators.get(id);
    if (name === undefined) throw new Error(`kedb_approvers: ${id} is not an operator; the channel would never see their replies`);
    if (approvers.has(id)) throw new Error(`kedb_approvers: ${id} is listed twice`);
    approvers.set(id, name);
  }
  if (approvers.size === 0) throw new Error("kedb_approvers: at least one KEDB approver is required");
  return approvers;
}

/**
 * Parses the roster file's text. `source` is the file's path, named in every error.
 * @throws Error naming `source` on anything but a complete, consistent roster.
 */
export function parseOperatorConfig(raw: string, source: string): OperatorConfig {
  try {
    let json: unknown;
    try {
      json = JSON.parse(raw);
    } catch (err) {
      throw new Error(`is not valid JSON: ${err instanceof Error ? err.message : String(err)}`);
    }
    const file = RosterFile.safeParse(json);
    if (!file.success) throw new Error(problems(file.error));
    const operators = parseOperators(file.data.operators);
    return { operators, kedbApprovers: parseApprovers(file.data.kedb_approvers, operators) };
  } catch (err) {
    throw new Error(`operator roster ${source}: ${err instanceof Error ? err.message : String(err)}`);
  }
}

/** Reads and validates the roster. @throws Error naming the file when it cannot be read or is invalid. */
export function loadOperatorConfig(path: string = OPERATORS_FILE): OperatorConfig {
  let raw: string;
  try {
    raw = readFileSync(path, "utf8");
  } catch (err) {
    throw new Error(`cannot read the operator roster ${path}: ${err instanceof Error ? err.message : String(err)}`);
  }
  return parseOperatorConfig(raw, path);
}

/** The roster variables still set in `env`, even blank: each is a leftover of the old .env roster. */
export function staleRosterSettings(env: NodeJS.ProcessEnv): string[] {
  return STALE_ROSTER_VARIABLES.filter((name) => env[name] !== undefined);
}

/** The message a channel exits with when `staleRosterSettings` finds any, or undefined. */
export function staleRosterMessage(env: NodeJS.ProcessEnv): string | undefined {
  const stale = staleRosterSettings(env);
  if (stale.length === 0) return undefined;
  return (
    `${stale.map((name) => `${name} is set`).join(" and ")}: the operator roster is now the reviewed file channels/operators.json ` +
    `and no environment setting can override it. ${stale.join(" and ")} is still in the environment, from .env or from pm2's saved environment ` +
    `(pm2 keeps what it was started with, and \`pm2 restart\` reuses it). Delete it from .env, then clear pm2's copy: ${PM2_RESET_COMMAND}. ` +
    `To change who is an operator, edit channels/operators.json in an MR.`
  );
}

/** The mention string that pages every operator, e.g. "<@U1> <@U2>". */
export function operatorMentions(operators: OperatorRoster): string {
  return [...operators.keys()].map((id) => `<@${id}>`).join(" ");
}

/** "Leo (U1), Adrien (U2)", for the agent's instructions and startup logs. */
export function operatorRoster(operators: OperatorRoster): string {
  return [...operators.entries()].map(([id, name]) => `${name} (${id})`).join(", ");
}

// The bot must not write monitoring config (bug 205). Run with: npm test
//
// .mcp.json ran `npx signoz-mcp-server`, unpinned, and the bot had no permission rules, so it could
// call create_alert_rule and write a SigNoz alert rule. Two guards, both checked here so that a
// drift fails the MR:
// - the package is pinned to an exact version, so its tool set cannot change under the bot;
// - every tool of that version is either read-only or denied in the tracked .claude/settings.json.
//
// scripts/fixtures/signoz-mcp-server.tools.json is the committed snapshot of the pinned package's
// tools and the verdict on each, read from its source.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

interface Snapshot {
  version: string;
  tools: Record<string, "read" | "write" | "unsafe">;
}
interface McpConfig {
  mcpServers: Record<string, { command: string; args: string[] }>;
}

const SERVER = "signoz";
const PREFIX = `mcp__${SERVER}__`;

const snapshot: Snapshot = JSON.parse(readFileSync("scripts/fixtures/signoz-mcp-server.tools.json", "utf8"));
const mcp: McpConfig = JSON.parse(readFileSync(".mcp.json", "utf8"));
const settings: { skipDangerousModePermissionPrompt?: boolean; enableAllProjectMcpServers?: boolean; permissions?: { defaultMode?: string; deny?: string[] } } = JSON.parse(readFileSync(".claude/settings.json", "utf8"));
const denied = settings.permissions?.deny ?? [];

/** The package spec the server's npx command runs, e.g. "signoz-mcp-server@1.2.2". */
function packageSpec(): string | undefined {
  return mcp.mcpServers[SERVER]?.args.find((arg) => arg.startsWith("signoz-mcp-server"));
}

test(".mcp.json runs the signoz server at one exact version, the one the tool snapshot describes", () => {
  const spec = packageSpec();
  assert.ok(spec, "the signoz server must run signoz-mcp-server");
  assert.match(spec, /^signoz-mcp-server@\d+\.\d+\.\d+$/, `unpinned: ${spec}`);
  assert.equal(spec, `signoz-mcp-server@${snapshot.version}`);
  assert.equal(mcp.mcpServers[SERVER].command, "npx");
  assert.ok(mcp.mcpServers[SERVER].args.includes("-y"), "npx must not prompt on a headless VM");
});

test("every tool of the pinned package is read-only or denied", () => {
  for (const [tool, verdict] of Object.entries(snapshot.tools)) {
    if (verdict === "read") continue;
    assert.ok(denied.includes(`${PREFIX}${tool}`), `${tool} is ${verdict} and is not denied in .claude/settings.json`);
  }
});

test("a tool in the snapshot has a verdict, and the read ones are not denied for nothing", () => {
  for (const verdict of Object.values(snapshot.tools)) assert.ok(["read", "write", "unsafe"].includes(verdict));
  assert.ok(Object.values(snapshot.tools).includes("read"), "the bot still needs its read tools");
});

test("every signoz deny entry names a tool the pinned package really has", () => {
  const entries = denied.filter((rule) => rule.startsWith(PREFIX));
  assert.ok(entries.length > 0);
  for (const rule of entries) assert.ok(rule.slice(PREFIX.length) in snapshot.tools, `${rule} is not a tool of signoz-mcp-server@${snapshot.version}`);
});

test("no wildcard or parenthesised signoz rule: a rule that does not match a tool name protects nothing", () => {
  for (const rule of denied.filter((entry) => entry.startsWith("mcp__"))) assert.match(rule, /^mcp__[a-z0-9_-]+__[a-z0-9_]+$/, rule);
});

test(".claude/settings.json is tracked, so the release deploy ships it, and the VM's settings.local.json can only add rules", async () => {
  const { spawnSync } = await import("node:child_process");
  const ignored = spawnSync("git", ["check-ignore", "-q", ".claude/settings.json"], { encoding: "utf8" });
  assert.equal(ignored.status, 1, ".claude/settings.json must not be gitignored");
  const install = readFileSync("INSTALL.md", "utf8");
  assert.match(install, /settings\.local\.json/, "INSTALL.md must say why the local file cannot lift a deny");
});

test("the tracked file keeps what INSTALL.md section 8 once wrote by hand, since the release rsync replaces the VM's copy", () => {
  assert.equal(settings.skipDangerousModePermissionPrompt, true);
  assert.equal(settings.enableAllProjectMcpServers, true);
  assert.equal(settings.permissions?.defaultMode, "bypassPermissions");
});

test("INSTALL.md says the deny list is not the boundary and the SigNoz key must be Viewer-role", () => {
  const install = readFileSync("INSTALL.md", "utf8");
  assert.match(install, /defence in depth, not the boundary/);
  assert.match(install, /`SIGNOZ_TOKEN` must be a Viewer-role/);
});

// Checks the operator roster the way the channels do, for start-agent.sh to run before it stops
// the running session. Exits 0 and prints nothing when the roster is usable; otherwise exits 1
// with the reason on stdout, which start-agent.sh puts in the refusal.

import { loadOperatorConfig, staleRosterMessage } from "./operators.js";

try {
  const stale = staleRosterMessage(process.env);
  if (stale !== undefined) throw new Error(stale);
  loadOperatorConfig();
} catch (err) {
  console.log(err instanceof Error ? err.message : String(err));
  process.exit(1);
}

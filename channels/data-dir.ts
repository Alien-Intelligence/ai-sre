// The directory the channel keeps its state in, and that scripts/incidents.sh reads some of it
// from (the KEDB triage records, the incidents database). One rule for both: SRE_DATA_DIR when
// set, else the repository's data/. incidents.sh refuses to run against a database outside it.

/** `env.SRE_DATA_DIR` when set and not empty, else `fallback`. */
export function dataDirFromEnv(env: Record<string, string | undefined>, fallback: string): string {
  const configured = env.SRE_DATA_DIR;
  return configured === undefined || configured === "" ? fallback : configured;
}

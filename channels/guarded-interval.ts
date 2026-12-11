// A timer whose runs never overlap and whose failures are reported, not thrown.
//
// For work that may take longer than its period and must not hold anything else up: it runs on
// its own timer, never inside another sweep (a slow stats run once sat in front of the critical
// escalation nags), and a run still going when the next tick comes simply skips that tick.

export interface GuardedInterval {
  stop(): void;
}

/**
 * Runs `work` every `periodMs`, one run at a time. A rejection goes to `onError`, which decides
 * what to log; the timer keeps going. The caller bounds `work` itself (every external wait in it
 * has a timeout), since a run that never ends would skip every later tick.
 */
export function startGuardedInterval(work: () => Promise<unknown>, periodMs: number, onError: (err: unknown) => void): GuardedInterval {
  let running = false;
  const timer = setInterval(() => {
    if (running) return;
    running = true;
    work()
      .catch(onError)
      .finally(() => {
        running = false;
      });
  }, periodMs);
  return { stop: () => clearInterval(timer) };
}

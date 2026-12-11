// The slots the digests go out in: once a day (Trivy, unacknowledged escalations), once a week (KEDB).

/** Whether today's slot at `hourUtc` has come and nothing went out since `lastAt`. */
export function isDailySlotDue(lastAt: number, now: number, hourUtc: number): boolean {
  const day = new Date(now);
  const slot = Date.UTC(day.getUTCFullYear(), day.getUTCMonth(), day.getUTCDate(), hourUtc);
  return now >= slot && lastAt < slot;
}

/** An hour of the day in UTC, from configuration: an integer 0-23, or an error naming `name`. */
export function parseHourUtc(name: string, raw: string): number {
  const hour = Number(raw);
  if (raw.trim() === "" || !Number.isInteger(hour) || hour < 0 || hour > 23) {
    throw new Error(`${name} must be an integer hour from 0 to 23, got "${raw}"`);
  }
  return hour;
}

const DAY_MS = 24 * 60 * 60 * 1000;

/**
 * Whether this week's slot (`weekdayUtc`, 0 = Sunday, at `hourUtc`) has come and nothing went
 * out since `lastAt`. The slot is the latest such moment not after `now`, so a digest missed by
 * a restart is still owed when the process is back.
 */
export function isWeeklySlotDue(lastAt: number, now: number, weekdayUtc: number, hourUtc: number): boolean {
  const day = new Date(now);
  const daysBack = (day.getUTCDay() - weekdayUtc + 7) % 7;
  let slot = Date.UTC(day.getUTCFullYear(), day.getUTCMonth(), day.getUTCDate() - daysBack, hourUtc);
  if (slot > now) slot -= 7 * DAY_MS;
  return lastAt < slot;
}

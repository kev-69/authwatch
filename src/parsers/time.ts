export const MONTHS: Readonly<Record<string, number>> = {
  Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5,
  Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11,
};

const formatters = new Map<string, Intl.DateTimeFormat>();

function formatterFor(timeZone: string): Intl.DateTimeFormat {
  let f = formatters.get(timeZone);
  if (!f) {
    f = new Intl.DateTimeFormat('en-US', {
      timeZone,
      hourCycle: 'h23',
      year: 'numeric', month: '2-digit', day: '2-digit',
      hour: '2-digit', minute: '2-digit', second: '2-digit',
    });
    formatters.set(timeZone, f);
  }
  return f;
}

/** Throws RangeError for an unknown IANA zone name. */
export function assertTimeZone(timeZone: string): void {
  formatterFor(timeZone);
}

/** Offset of `timeZone` from UTC at instant `utcMs`, in ms (local = utc + offset). */
export function zoneOffsetMs(utcMs: number, timeZone: string): number {
  const parts = formatterFor(timeZone).formatToParts(new Date(utcMs));
  const get = (type: Intl.DateTimeFormatPartTypes): number =>
    Number(parts.find((p) => p.type === type)?.value);
  const localAsUtc = Date.UTC(get('year'), get('month') - 1, get('day'), get('hour'), get('minute'), get('second'));
  return localAsUtc - Math.floor(utcMs / 1000) * 1000;
}

/**
 * Convert a wall-clock time in `timeZone` to a UTC Date.
 * Two passes, so a time close to a DST change uses the offset in force at that moment.
 */
export function localToUtc(
  year: number, month: number, day: number,
  hour: number, minute: number, second: number, ms: number,
  timeZone: string,
): Date {
  const naive = Date.UTC(year, month, day, hour, minute, second, ms);
  if (timeZone === 'UTC') return new Date(naive);
  const first = zoneOffsetMs(naive, timeZone);
  let utc = naive - first;
  const corrected = zoneOffsetMs(utc, timeZone);
  if (corrected !== first) utc = naive - corrected;
  return new Date(utc);
}

/**
 * BSD syslog timestamps ("Dec 10 06:55:46") have no year. Start from a given
 * year and move to the next one when the month jumps backwards by more than
 * half a year (Dec -> Jan). Small backwards steps are treated as out-of-order lines.
 */
export class SyslogYearResolver {
  #year: number;
  #lastMonth: number | null = null;

  constructor(startYear: number) {
    this.#year = startYear;
  }

  resolve(month: number): number {
    if (this.#lastMonth !== null && this.#lastMonth - month > 6) this.#year += 1;
    this.#lastMonth = month;
    return this.#year;
  }
}

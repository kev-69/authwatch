import type { NormalizedEvent } from '../events/schema.ts';
import { haversineKm, isNonRoutable, type GeoLocation, type GeoLookup } from '../geo/geo.ts';
import type { Detection, Detector } from './types.ts';

export interface TravelOptions {
  /** Faster than this between two successful logins is impossible. A commercial flight is about 900 km/h. */
  maxKmh: number;
  /**
   * Ignore moves shorter than this (after subtracting both locations' accuracy radii). GeoIP
   * places many ISP and mobile ranges at the country's capital or main hub, so nearby
   * "jumps" are mostly database noise.
   */
  minDistanceKm: number;
}

export const TRAVEL_DEFAULTS: TravelOptions = { maxKmh: 1000, minDistanceKm: 500 };

interface LastLogin {
  ts: number;
  ip: string;
  loc: GeoLocation;
}

const place = (l: GeoLocation): string => [l.city, l.country].filter(Boolean).join(', ') || `${l.lat.toFixed(1)},${l.lon.toFixed(1)}`;

/**
 * Impossible travel: two successful logins for the same account from places too far apart
 * to travel between in the time elapsed. Stolen credentials used from abroad are the classic
 * cause.
 *
 * The distance used is the great-circle distance minus both locations' accuracy radii: the
 * shortest distance the user could really have moved. That keeps imprecise GeoIP answers
 * (accuracy of hundreds of km for mobile ranges) from inventing impossible trips.
 *
 * Expected false positives, which an analyst should know: VPNs and corporate proxies (the
 * login exits in another country), cloud hosts, and mobile carriers whose whole address
 * space geolocates to one city.
 */
export function createImpossibleTravelDetector(geo: GeoLookup, options: Partial<TravelOptions> = {}): Detector {
  const opts = { ...TRAVEL_DEFAULTS, ...options };
  const last = new Map<string, LastLogin>();

  return {
    name: 'impossible_travel',
    stateSize: () => last.size,
    observe(event: NormalizedEvent): Detection[] {
      if (event.eventType !== 'auth.login' || event.outcome !== 'success' || !event.username || !event.srcIp) return [];
      if (isNonRoutable(event.srcIp)) return [];
      const loc = geo.lookup(event.srcIp);
      if (!loc) return [];

      const user = event.username;
      const tsMs = event.ts.getTime();
      const prev = last.get(user);
      // Remember the newest login; an older (out-of-order) one is compared but does not replace it.
      if (!prev || tsMs >= prev.ts) last.set(user, { ts: tsMs, ip: event.srcIp, loc });
      if (!prev || prev.ip === event.srcIp) return [];

      const distanceKm = haversineKm(prev.loc.lat, prev.loc.lon, loc.lat, loc.lon);
      const effectiveKm = Math.max(0, distanceKm - prev.loc.accuracyKm - loc.accuracyKm);
      if (effectiveKm < opts.minDistanceKm) return [];
      const hours = Math.abs(tsMs - prev.ts) / 3_600_000;
      const speedKmh = hours === 0 ? Infinity : effectiveKm / hours;
      if (speedKmh <= opts.maxKmh) return [];

      const [from, to] = tsMs >= prev.ts ? [prev, { ts: tsMs, ip: event.srcIp, loc }] : [{ ts: tsMs, ip: event.srcIp, loc }, prev];
      const minutes = Math.round(hours * 60);
      return [
        {
          rule: 'impossible_travel',
          ts: event.ts,
          severity: 'high',
          entity: `user=${user}`,
          srcIp: event.srcIp,
          username: user,
          summary: `${user} logged in from ${place(from.loc)} and ${place(to.loc)} ${minutes} min apart: ${Math.round(distanceKm)} km, needs ${Number.isFinite(speedKmh) ? `${Math.round(speedKmh)} km/h` : 'instant travel'}`,
          details: {
            from: { ip: from.ip, ts: new Date(from.ts).toISOString(), country: from.loc.country, city: from.loc.city },
            to: { ip: to.ip, ts: new Date(to.ts).toISOString(), country: to.loc.country, city: to.loc.city },
            distance_km: Math.round(distanceKm),
            min_distance_km: Math.round(effectiveKm),
            minutes,
            speed_kmh: Number.isFinite(speedKmh) ? Math.round(speedKmh) : null,
            max_kmh: opts.maxKmh,
          },
        },
      ];
    },
  };
}

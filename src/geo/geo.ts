import { BlockList, isIP } from 'node:net';
import { open, type CityResponse } from 'maxmind';

export interface GeoLocation {
  lat: number;
  lon: number;
  country: string | null;
  city: string | null;
  /** How far off the true location may be, in km. GeoIP for mobile and ISP ranges is often city- or country-level. */
  accuracyKm: number;
}

export interface GeoLookup {
  lookup(ip: string): GeoLocation | null;
}

/**
 * Addresses with no meaningful location: private networks, loopback, link-local, carrier-grade
 * NAT (100.64.0.0/10, used by mobile carriers, so very common in mobile-heavy countries) and
 * documentation ranges. Looking these up would at best return nothing and at worst a wrong
 * location from a stale database row.
 */
const NON_ROUTABLE = new BlockList();
for (const [net, prefix] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.2.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15],
  ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
] as const) NON_ROUTABLE.addSubnet(net, prefix, 'ipv4');
for (const [net, prefix] of [['::1', 128], ['fc00::', 7], ['fe80::', 10], ['2001:db8::', 32]] as const) {
  NON_ROUTABLE.addSubnet(net, prefix, 'ipv6');
}

export function isNonRoutable(ip: string): boolean {
  const family = isIP(ip);
  if (family === 0) return true;
  return NON_ROUTABLE.check(ip, family === 4 ? 'ipv4' : 'ipv6');
}

const EARTH_RADIUS_KM = 6371.0088;

/** Great-circle distance between two points on Earth (haversine formula), in km. */
export function haversineKm(lat1: number, lon1: number, lat2: number, lon2: number): number {
  const rad = Math.PI / 180;
  const dLat = (lat2 - lat1) * rad;
  const dLon = (lon2 - lon1) * rad;
  const a = Math.sin(dLat / 2) ** 2 + Math.cos(lat1 * rad) * Math.cos(lat2 * rad) * Math.sin(dLon / 2) ** 2;
  return 2 * EARTH_RADIUS_KM * Math.asin(Math.min(1, Math.sqrt(a)));
}

/**
 * GeoIP from a MaxMind-format .mmdb file: GeoLite2-City (free MaxMind account) or the
 * DB-IP "IP to City Lite" database (free, no account, CC BY 4.0). Lookups are in-memory and synchronous.
 */
export async function openMmdb(path: string): Promise<GeoLookup> {
  const reader = await open<CityResponse>(path);
  return {
    lookup(ip: string): GeoLocation | null {
      if (isNonRoutable(ip)) return null;
      const r = reader.get(ip);
      const loc = r?.location;
      if (!r || !loc || typeof loc.latitude !== 'number' || typeof loc.longitude !== 'number') return null;
      return {
        lat: loc.latitude,
        lon: loc.longitude,
        country: r.country?.iso_code ?? r.registered_country?.iso_code ?? null,
        city: r.city?.names?.en ?? null,
        // Some databases omit the radius; assume city-level uncertainty rather than pin-point accuracy.
        accuracyKm: loc.accuracy_radius ?? 50,
      };
    },
  };
}

/** A fixed IPv4 CIDR -> location table, longest prefix wins. For tests and demos without a database file. */
export function staticGeoLookup(entries: { cidr: string; location: GeoLocation }[]): GeoLookup {
  const toInt = (ip: string): number => ip.split('.').reduce((n, o) => (n << 8) + Number(o), 0) >>> 0;
  const table = entries
    .map(({ cidr, location }) => {
      const [base, bits] = cidr.split('/');
      const prefix = Number(bits ?? 32);
      const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
      return { net: (toInt(base!) & mask) >>> 0, mask, prefix, location };
    })
    .sort((a, b) => b.prefix - a.prefix);
  return {
    lookup(ip: string): GeoLocation | null {
      if (isIP(ip) !== 4) return null;
      const n = toInt(ip);
      return table.find((e) => ((n & e.mask) >>> 0) === e.net)?.location ?? null;
    },
  };
}

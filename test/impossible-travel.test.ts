import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { createImpossibleTravelDetector } from '../src/detectors/impossible-travel.ts';
import type { Detection } from '../src/detectors/types.ts';
import type { NormalizedEvent } from '../src/events/schema.ts';
import { haversineKm, isNonRoutable, staticGeoLookup, type GeoLocation } from '../src/geo/geo.ts';

const ACCRA: GeoLocation = { lat: 5.6037, lon: -0.187, country: 'GH', city: 'Accra', accuracyKm: 20 };
const KUMASI: GeoLocation = { lat: 6.6885, lon: -1.6244, country: 'GH', city: 'Kumasi', accuracyKm: 20 };
const LONDON: GeoLocation = { lat: 51.5072, lon: -0.1276, country: 'GB', city: 'London', accuracyKm: 20 };
const LAGOS: GeoLocation = { lat: 6.5244, lon: 3.3792, country: 'NG', city: 'Lagos', accuracyKm: 20 };
const GHANA_MOBILE: GeoLocation = { lat: 7.9465, lon: -1.0232, country: 'GH', city: null, accuracyKm: 500 };

// Public documentation-style ranges would be filtered as non-routable, so use ordinary public ranges.
const geo = staticGeoLookup([
  { cidr: '41.66.0.0/16', location: ACCRA },
  { cidr: '41.66.200.0/24', location: KUMASI },
  { cidr: '81.2.69.0/24', location: LONDON },
  { cidr: '105.112.0.0/16', location: LAGOS },
  { cidr: '154.160.0.0/16', location: GHANA_MOBILE },
]);

const T0 = Date.parse('2026-12-18T08:00:00Z');
function login(min: number, ip: string, user = 'kofi', outcome: 'success' | 'failure' = 'success'): NormalizedEvent {
  return {
    ts: new Date(T0 + min * 60_000),
    source: 'ssh',
    eventType: 'auth.login',
    outcome,
    srcIp: ip,
    srcPort: 1,
    username: user,
    host: 'vm',
    count: 1,
    http: null,
    attributes: {},
    raw: '',
    parserVersion: 1,
  };
}
const run = (events: NormalizedEvent[], opts = {}): Detection[] => {
  const d = createImpossibleTravelDetector(geo, opts);
  return events.flatMap((e) => d.observe(e));
};

describe('geo helpers', () => {
  it('computes great-circle distances', () => {
    // Accra to London is about 5,100 km; Accra to Kumasi about 200 km.
    assert.ok(Math.abs(haversineKm(ACCRA.lat, ACCRA.lon, LONDON.lat, LONDON.lon) - 5100) < 50);
    assert.ok(Math.abs(haversineKm(ACCRA.lat, ACCRA.lon, KUMASI.lat, KUMASI.lon) - 200) < 15);
    assert.equal(haversineKm(1, 2, 1, 2), 0);
  });

  it('recognises non-routable addresses, including carrier-grade NAT', () => {
    for (const ip of ['10.1.2.3', '192.168.0.1', '172.20.0.1', '100.64.5.5', '127.0.0.1', '::1', 'fe80::1', 'not-an-ip']) {
      assert.equal(isNonRoutable(ip), true, ip);
    }
    for (const ip of ['41.66.1.1', '8.8.8.8', '2a00:1450::1']) assert.equal(isNonRoutable(ip), false, ip);
  });

  it('static lookup uses the longest matching prefix', () => {
    assert.equal(geo.lookup('41.66.200.9')?.city, 'Kumasi');
    assert.equal(geo.lookup('41.66.1.9')?.city, 'Accra');
    assert.equal(geo.lookup('8.8.8.8'), null);
  });
});

describe('impossible travel detector', () => {
  it('flags Accra then London 30 minutes later', () => {
    const out = run([login(0, '41.66.1.1'), login(30, '81.2.69.10')]);
    assert.equal(out.length, 1);
    assert.equal(out[0]!.entity, 'user=kofi');
    assert.equal(out[0]!.severity, 'high');
    assert.equal((out[0]!.details['from'] as { city: string }).city, 'Accra');
    assert.equal((out[0]!.details['to'] as { city: string }).city, 'London');
    assert.equal(out[0]!.details['minutes'], 30);
    assert.ok((out[0]!.details['speed_kmh'] as number) > 9000);
  });

  it('allows the same trip when there was time to fly it', () => {
    assert.deepEqual(run([login(0, '41.66.1.1'), login(8 * 60, '81.2.69.10')]), []);
  });

  it('ignores short moves, which are mostly GeoIP noise (Accra to Kumasi)', () => {
    assert.deepEqual(run([login(0, '41.66.1.1'), login(1, '41.66.200.1')]), []);
  });

  it('subtracts accuracy radii, so a vague mobile location does not create a trip', () => {
    // Accra to the centre-of-Ghana mobile location is ~300 km, inside its 500 km radius.
    assert.deepEqual(run([login(0, '41.66.1.1'), login(1, '154.160.3.3')]), []);
  });

  it('tracks users separately and ignores failures, private IPs and unknown locations', () => {
    assert.deepEqual(run([login(0, '41.66.1.1', 'kofi'), login(5, '81.2.69.10', 'ama')]), []);
    assert.deepEqual(run([login(0, '41.66.1.1'), login(5, '81.2.69.10', 'kofi', 'failure')]), []);
    assert.deepEqual(run([login(0, '41.66.1.1'), login(5, '10.0.0.8'), login(6, '8.8.8.8')]), []);
  });

  it('handles an out-of-order login: compares it, keeps the newest as the reference', () => {
    const d = createImpossibleTravelDetector(geo);
    assert.equal(d.observe(login(60, '41.66.1.1')).length, 0);
    const out = d.observe(login(50, '105.112.1.1')); // Lagos, 10 min earlier: ~400 km... not far enough
    assert.equal(out.length, 0);
    const late = d.observe(login(40, '81.2.69.10')); // London, 20 min before the Accra login
    assert.equal(late.length, 1);
    assert.equal((late[0]!.details['from'] as { city: string }).city, 'London');
  });
});

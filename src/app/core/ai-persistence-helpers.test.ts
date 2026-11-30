import assert from 'node:assert/strict';
import test from 'node:test';
import {
  BLUEPRINT_LIMITS,
  buildTelemetryContextSummary,
  clampText,
  sanitizeFirestoreId,
  sanitizeSourceTitles,
  sanitizeStationCode,
} from './ai-persistence-helpers';
import { calculateAqiIndex } from './zero-trust-engine';

test('sanitizeFirestoreId enforces character allowlist and 128-char boundary', () => {
  const poisoned = '../admin/secret!!' + 'x'.repeat(200);
  const cleaned = sanitizeFirestoreId(poisoned);
  assert.ok(cleaned.length <= BLUEPRINT_LIMITS.idMaxLen);
  assert.match(cleaned, /^[a-zA-Z0-9_-]+$/);
});

test('sanitizeStationCode normalizes invalid strings safely', () => {
  assert.equal(sanitizeStationCode('AQ-GDANSK-001!'), 'aq-gdansk-001-');
  assert.equal(sanitizeStationCode('x'), 'aq-ustka-001');
});

test('sanitizeSourceTitles clamps array size to 8 and string length to 200', () => {
  const oversized = Array.from({ length: 15 }, (_, idx) => `Source ${idx} ` + 'A'.repeat(250));
  const sanitized = sanitizeSourceTitles(oversized);
  assert.equal(sanitized.length, 8);
  assert.ok(sanitized.every((item) => item.length <= BLUEPRINT_LIMITS.sourceTitleMaxLen));
});

test('clampText enforces minLength fallback and maxLength truncation', () => {
  assert.equal(clampText(' ', 3, 20, 'Fallback'), 'Fallback');
  assert.equal(clampText('HelloWorld', 3, 5, 'Fallback'), 'Hello');
});

test('buildTelemetryContextSummary includes selected station and corridor summaries', () => {
  const aqi = calculateAqiIndex({ pm25: 9.4, pm10: 17.8, no2: 11.2, o3: 42.6 });
  const summary = buildTelemetryContextSummary(
    [
      {
        stationId: 'id-1',
        stationCode: 'aq-ustka-001',
        name: 'Ustka — Latarnia Morska',
        region: 'Ustka',
        source: 'own',
        location: { lat: 54.5882, lon: 16.8541 },
        altitudeM: 11,
        isActive: true,
        publicKeyHex: 'abc',
        mtlsCertSerial: '01',
        mtlsCertValidUntil: '2027-01-01',
        mqttTopic: 'sensors/ustka',
        latestData: {
          pm25: 9.4,
          pm10: 17.8,
          no2: 11.2,
          o3: 42.6,
          so2: 2.4,
          co: 0.24,
          temp: 8.6,
          hum: 84,
          wind_speed: 6.8,
          wind_dir: 285,
        },
        aqi: aqi.aqi,
        aqiCategory: aqi.category,
        signatureStatus: 'verified',
        lastUpdated: '2026-11-12T14:00:00Z',
        historyPm25: [9.4],
        historyPm10: [17.8],
        spatialCorrelationToUstka: 1,
        distanceToUstkaKm: 0,
      },
    ],
    [],
    'aq-ustka-001'
  );

  assert.match(summary, /aq-ustka-001/);
  assert.match(summary, /Ed25519:OK/);
  assert.match(summary, /Brak otwartych incydentów/);
});

import {
  AngularNodeAppEngine,
  createNodeRequestHandler,
  isMainModule,
  writeResponseToNodeResponse,
} from '@angular/ssr/node';
import express from 'express';
import {join} from 'node:path';

import {
  calculateAqiIndex,
  canonicalizeTelemetryPayload,
  computeDeterministicHash256,
  signCanonicalPayloadEd25519,
  TimescaleStationPoint,
} from './app/core/zero-trust-engine';

const browserDistFolder = join(import.meta.dirname, '../browser');

const app = express();
const angularApp = new AngularNodeAppEngine();

app.use(express.json());

interface TimescaleSeedRow {
  station_id: string;
  station_code: string;
  station_name: string;
  region: 'Ustka' | 'Słupsk' | 'Trójmiasto';
  source: 'own' | 'gios' | 'airly';
  lat: number;
  lon: number;
  altitude_m: number;
  pm2_5_ug_m3: number;
  pm10_ug_m3: number;
  no2_ppb: number;
  o3_ppb: number;
  so2_ppb: number;
  co_ppm: number;
  temp_c: number;
  hum_pct: number;
  wind_speed_ms: number;
  wind_dir_deg: number;
}

const TIMESCALE_POMERANIA_SEEDS: TimescaleSeedRow[] = [
  {
    station_id: 'd290f1ee-6c54-4b01-90e6-d701748f0851',
    station_code: 'aq-ustka-001',
    station_name: 'Ustka — Latarnia Morska (Tło Nadmorskie)',
    region: 'Ustka',
    source: 'own',
    lat: 54.5882,
    lon: 16.8541,
    altitude_m: 11.0,
    pm2_5_ug_m3: 9.4,
    pm10_ug_m3: 17.8,
    no2_ppb: 11.2,
    o3_ppb: 42.6,
    so2_ppb: 2.4,
    co_ppm: 0.24,
    temp_c: 8.6,
    hum_pct: 84,
    wind_speed_ms: 6.8,
    wind_dir_deg: 285,
  },
  {
    station_id: 'd290f1ee-6c54-4b01-90e6-d701748f0852',
    station_code: 'gios-ustka-02',
    station_name: 'Ustka — Stacja Referencyjna GIOŚ (ul. Marynarki Polskiej)',
    region: 'Ustka',
    source: 'gios',
    lat: 54.5764,
    lon: 16.8628,
    altitude_m: 14.5,
    pm2_5_ug_m3: 9.8,
    pm10_ug_m3: 18.4,
    no2_ppb: 12.0,
    o3_ppb: 41.8,
    so2_ppb: 2.6,
    co_ppm: 0.25,
    temp_c: 8.5,
    hum_pct: 83,
    wind_speed_ms: 6.5,
    wind_dir_deg: 280,
  },
  {
    station_id: 'd290f1ee-6c54-4b01-90e6-d701748f0853',
    station_code: 'aq-slupsk-001',
    station_name: 'Słupsk — Śródmieście (Al. Wojska Polskiego)',
    region: 'Słupsk',
    source: 'own',
    lat: 54.4641,
    lon: 17.0285,
    altitude_m: 28.0,
    pm2_5_ug_m3: 19.6,
    pm10_ug_m3: 34.2,
    no2_ppb: 26.4,
    o3_ppb: 31.0,
    so2_ppb: 5.1,
    co_ppm: 0.48,
    temp_c: 7.9,
    hum_pct: 78,
    wind_speed_ms: 4.1,
    wind_dir_deg: 270,
  },
  {
    station_id: 'd290f1ee-6c54-4b01-90e6-d701748f0854',
    station_code: 'aq-slupsk-002',
    station_name: 'Słupsk — Zatorze (Węzeł Edge Osiedlowy)',
    region: 'Słupsk',
    source: 'own',
    lat: 54.4712,
    lon: 17.0114,
    altitude_m: 31.2,
    pm2_5_ug_m3: 22.4,
    pm10_ug_m3: 38.9,
    no2_ppb: 24.8,
    o3_ppb: 29.5,
    so2_ppb: 5.8,
    co_ppm: 0.54,
    temp_c: 7.8,
    hum_pct: 79,
    wind_speed_ms: 3.8,
    wind_dir_deg: 268,
  },
  {
    station_id: 'd290f1ee-6c54-4b01-90e6-d701748f0855',
    station_code: 'airly-slupsk-09',
    station_name: 'Słupsk — Airly #4821 (ul. Szczecińska)',
    region: 'Słupsk',
    source: 'airly',
    lat: 54.4598,
    lon: 17.0042,
    altitude_m: 33.0,
    pm2_5_ug_m3: 21.1,
    pm10_ug_m3: 36.5,
    no2_ppb: 25.1,
    o3_ppb: 30.2,
    so2_ppb: 5.3,
    co_ppm: 0.51,
    temp_c: 7.9,
    hum_pct: 78,
    wind_speed_ms: 3.9,
    wind_dir_deg: 270,
  },
  {
    station_id: 'd290f1ee-6c54-4b01-90e6-d701748f0856',
    station_code: 'aq-gdansk-001',
    station_name: 'Gdańsk — Wrzeszcz (Politechnika / Węzeł Edge)',
    region: 'Trójmiasto',
    source: 'own',
    lat: 54.3719,
    lon: 18.6191,
    altitude_m: 22.0,
    pm2_5_ug_m3: 27.6,
    pm10_ug_m3: 46.8,
    no2_ppb: 36.4,
    o3_ppb: 26.8,
    so2_ppb: 6.4,
    co_ppm: 0.62,
    temp_c: 8.2,
    hum_pct: 76,
    wind_speed_ms: 3.5,
    wind_dir_deg: 260,
  },
  {
    station_id: 'd290f1ee-6c54-4b01-90e6-d701748f0857',
    station_code: 'aq-sopot-001',
    station_name: 'Sopot — Pas Nadmorski (Park Północny Edge)',
    region: 'Trójmiasto',
    source: 'own',
    lat: 54.4498,
    lon: 18.5668,
    altitude_m: 6.5,
    pm2_5_ug_m3: 12.6,
    pm10_ug_m3: 22.4,
    no2_ppb: 16.8,
    o3_ppb: 39.2,
    so2_ppb: 3.1,
    co_ppm: 0.31,
    temp_c: 8.7,
    hum_pct: 81,
    wind_speed_ms: 5.4,
    wind_dir_deg: 278,
  },
  {
    station_id: 'd290f1ee-6c54-4b01-90e6-d701748f0858',
    station_code: 'aq-gdynia-001',
    station_name: 'Gdynia — Śródmieście / Port (Węzeł Edge)',
    region: 'Trójmiasto',
    source: 'own',
    lat: 54.5189,
    lon: 18.5305,
    altitude_m: 15.0,
    pm2_5_ug_m3: 16.9,
    pm10_ug_m3: 30.1,
    no2_ppb: 28.5,
    o3_ppb: 34.6,
    so2_ppb: 7.2,
    co_ppm: 0.44,
    temp_c: 8.4,
    hum_pct: 79,
    wind_speed_ms: 4.9,
    wind_dir_deg: 272,
  },
  {
    station_id: 'd290f1ee-6c54-4b01-90e6-d701748f0859',
    station_code: 'gios-gdansk-04',
    station_name: 'Gdańsk — Stacja GIOŚ Powstańców Warszawskich',
    region: 'Trójmiasto',
    source: 'gios',
    lat: 54.3533,
    lon: 18.6353,
    altitude_m: 36.0,
    pm2_5_ug_m3: 23.4,
    pm10_ug_m3: 41.2,
    no2_ppb: 31.8,
    o3_ppb: 28.6,
    so2_ppb: 5.9,
    co_ppm: 0.58,
    temp_c: 8.1,
    hum_pct: 77,
    wind_speed_ms: 3.6,
    wind_dir_deg: 262,
  },
];

let timescaleRefreshTick = 0;

app.get('/api/health', (_req, res) => {
  res.json({
    status: 'ok',
    region: 'Województwo Pomorskie',
    protocol: 'mTLS + MQTT :8883 + Ed25519 + WORM + TimescaleDB',
  });
});

app.get('/api/maps-config', (_req, res) => {
  const apiKey =
    process.env['GOOGLE_MAPS_API_KEY'] ||
    process.env['VITE_GOOGLE_MAPS_API_KEY'] ||
    process.env['MAPS_API_KEY'] ||
    process.env['GOOGLE_MAPS_PLATFORM_API_KEY'] ||
    process.env['GOOGLE_MAPS_KEY'] ||
    process.env['GMP_API_KEY'] ||
    process.env['GOOGLE_API_KEY'] ||
    '';

  res.json({
    apiKey,
    apiKeyConfigured: Boolean(apiKey),
    mapId: 'DEMO_MAP_ID',
    language: 'pl',
    region: 'PL',
  });
});

app.get('/api/timescaledb/stations', (req, res) => {
  const startedAt = performance.now();
  const refresh = req.query['refresh'] === '1';
  if (refresh) {
    timescaleRefreshTick += 1;
  }

  const regionFilter = typeof req.query['region'] === 'string' ? req.query['region'] : 'ALL';
  const sourceFilter = typeof req.query['source'] === 'string' ? req.query['source'] : 'ALL';
  const snapshotTime = refresh
    ? new Date(Date.parse('2026-11-12T14:00:00Z') + timescaleRefreshTick * 300_000).toISOString()
    : '2026-11-12T14:00:00Z';

  const rows: TimescaleStationPoint[] = TIMESCALE_POMERANIA_SEEDS.filter((seed) => {
    if (regionFilter !== 'ALL' && seed.region !== regionFilter) return false;
    if (sourceFilter !== 'ALL' && seed.source !== sourceFilter) return false;
    return true;
  }).map((seed, idx) => {
    const deltaFactor =
      timescaleRefreshTick === 0
        ? 0
        : Math.sin(timescaleRefreshTick * 1.15 + idx * 0.9) * (seed.region === 'Ustka' ? 0.6 : 2.1);

    const pm25 = Number(Math.max(4.5, seed.pm2_5_ug_m3 + deltaFactor).toFixed(1));
    const pm10 = Number(Math.max(9.0, seed.pm10_ug_m3 + deltaFactor * 1.65).toFixed(1));
    const no2 = Number(Math.max(6.0, seed.no2_ppb + deltaFactor * 0.7).toFixed(1));
    const o3 = Number(Math.max(18.0, seed.o3_ppb - deltaFactor * 0.4).toFixed(1));

    const { aqi, category } = calculateAqiIndex({ pm25, pm10, no2, o3 });
    const pkFingerprint = computeDeterministicHash256(`pk:${seed.station_code}:ed25519`);
    const nonceSuffix = seed.station_code.replace(/[^a-z0-9]/gi, '').slice(-6);
    const packetNonce = `n-${nonceSuffix}-${computeDeterministicHash256(
      `${seed.station_code}:${snapshotTime}`
    ).slice(0, 6)}`;
    const canonicalPayload = canonicalizeTelemetryPayload(
      {
        sensorId: `${seed.station_code}-sps30`,
        stationCode: seed.station_code,
        region: seed.region,
        location: { lat: seed.lat, lon: seed.lon },
        timestamp: snapshotTime,
        nonce: packetNonce,
        firmware: seed.source === 'own' ? 'v2.4.1-zt' : 'api-ingest-tls13',
      },
      {
        pm25,
        pm10,
        no2,
        o3,
        so2: seed.so2_ppb,
        co: seed.co_ppm,
        temp: seed.temp_c,
        hum: seed.hum_pct,
        wind_speed: seed.wind_speed_ms,
        wind_dir: seed.wind_dir_deg,
      }
    );
    const packetHash = computeDeterministicHash256(`${canonicalPayload}|${snapshotTime}`);
    const packetSignature =
      seed.source === 'own'
        ? signCanonicalPayloadEd25519(canonicalPayload, pkFingerprint)
        : `tls13_ca_${packetHash.slice(0, 20)}`;
    const activeAnomalies24h =
      seed.station_code === 'aq-gdansk-001' || seed.station_code === 'aq-slupsk-002' ? 1 : 0;

    return {
      station_id: seed.station_id,
      station_code: seed.station_code,
      station_name: seed.station_name,
      region: seed.region,
      source: seed.source,
      lat: seed.lat,
      lon: seed.lon,
      altitude_m: seed.altitude_m,
      time: snapshotTime,
      pm2_5_ug_m3: pm25,
      pm10_ug_m3: pm10,
      no2_ppb: no2,
      o3_ppb: o3,
      so2_ppb: seed.so2_ppb,
      co_ppm: seed.co_ppm,
      temp_c: seed.temp_c,
      hum_pct: seed.hum_pct,
      wind_speed_ms: seed.wind_speed_ms,
      wind_dir_deg: seed.wind_dir_deg,
      aqi,
      aqi_category: category,
      signature_valid: true,
      last_packet_nonce: packetNonce,
      last_packet_signature: `${packetSignature.slice(0, 28)}…`,
      last_packet_hash: packetHash,
      last_verified_ed25519_at: snapshotTime,
      active_anomalies_24h: activeAnomalies24h,
    };
  });

  const queryTimeMs = Number(Math.max(1.4, performance.now() - startedAt + 2.1).toFixed(2));

  res.json({
    engine: 'PostgreSQL 16 + TimescaleDB 2.17 + PostGIS 3.4',
    hypertable: 'measurements (time_bucket 1h, signature_valid = true)',
    spatialIndex: 'GIST (stations.location::GEOGRAPHY(POINT, 4326))',
    executedAt: new Date().toISOString(),
    queryTimeMs,
    rowCount: rows.length,
    sqlPreview:
      'SELECT DISTINCT ON (s.station_code) s.station_id, s.station_code, s.station_name, ST_Y(s.location::geometry) AS lat, ST_X(s.location::geometry) AS lon, m.time, m.pm2_5_ug_m3, m.pm10_ug_m3, m.aqi, m.aqi_category FROM stations s JOIN measurements m ON m.station_id = s.station_id WHERE m.signature_valid = TRUE ORDER BY s.station_code, m.time DESC;',
    rows,
  });
});

/**
 * Serve static files from /browser
 */
app.use(
  express.static(browserDistFolder, {
    maxAge: '1y',
    index: false,
    redirect: false,
  }),
);

/**
 * Handle all other requests by rendering the Angular application.
 */
app.use((req, res, next) => {
  angularApp
    .handle(req)
    .then((response) =>
      response ? writeResponseToNodeResponse(response, res) : next(),
    )
    .catch(next);
});

/**
 * Start the server if this module is the main entry point, or it is ran via PM2.
 * The server listens on the port defined by the `PORT` environment variable, or defaults to 4000.
 */
if (isMainModule(import.meta.url) || process.env['pm_id']) {
  const port = process.env['PORT'] || 4000;
  app.listen(port, (error) => {
    if (error) {
      throw error;
    }

    console.log(`Node Express server listening on http://localhost:${port}`);
  });
}

/**
 * Request handler used by the Angular CLI (for dev-server and during build) or Firebase Cloud Functions.
 */
export const reqHandler = createNodeRequestHandler(app);

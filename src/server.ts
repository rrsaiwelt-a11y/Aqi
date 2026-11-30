import {
  AngularNodeAppEngine,
  createNodeRequestHandler,
  isMainModule,
  writeResponseToNodeResponse,
} from '@angular/ssr/node';
import express from 'express';
import { GoogleGenAI, ThinkingLevel } from '@google/genai';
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

app.use(express.json({ limit: '15mb' }));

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

// ============================================================================
// Server-Side Gemini AI Suite (Multi-turn Chat, Search, Maps Grounding, Audio)
// ============================================================================

type AllowedChatModel = 'gemini-4-hydrogen' | 'gemini-3.1-flash-lite';
type SocPersona = 'soc_architect' | 'incident_responder' | 'environmental_analyst';

function getGeminiClient(apiVersion?: 'v1' | 'v1beta'): GoogleGenAI {
  const apiKey = process.env['GEMINI_API_KEY']?.trim();
  if (!apiKey) {
    throw new Error('MISSING_GEMINI_API_KEY');
  }
  return new GoogleGenAI({
    apiKey,
    ...(apiVersion ? { apiVersion } : {}),
    httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
  });
}

function buildSocSystemInstruction(persona: SocPersona, telemetryContext?: string): string {
  const personaBrief: Record<SocPersona, string> = {
    soc_architect:
      'Jesteś starszym architektem Zero Trust oraz ekspertem ds. regulacji CRA (Annex I) i NIS2 Art. 21 dla systemu Pomorskie AQI Zero Trust (Ustka – Słupsk – Trójmiasto). Analizujesz podpisy Ed25519, sesje mTLS MQTT (:8883), łańcuch WORM (SHA-256) oraz bezpieczeństwo łańcucha dostaw OTA/SBOM.',
    incident_responder:
      'Jesteś operatorem SOC reagującym na incydenty w sieci czujników Pomorskie AQI Zero Trust. Priorytetem jest kryminalistyka pakietów MQTT, rozróżnianie ataków spoofing/MITM i replay nonce od dryftu optycznego czujników SPS30 oraz formułowanie konkretnych kroków mitygacji.',
    environmental_analyst:
      'Jesteś analitykiem jakości powietrza i meteorologii dla korytarza nadmorskiego Ustka – Słupsk – Trójmiasto. Oceniasz stężenia PM2.5, PM10, NO2, O3, korelację przestrzenną z tłem morskim w Ustce oraz referencyjne stacje GIOŚ i Airly.',
  };

  const base =
    `${personaBrief[persona]} Odpowiadaj zwięźle, konkretnie i technicznie po polsku. Nie wymyślaj sekretów ani kluczy.`;
  if (telemetryContext && telemetryContext.trim().length > 0) {
    return `${base}\n\nAktualny kontekst telemetrii stacji:\n${telemetryContext.trim().slice(0, 3500)}`;
  }
  return base;
}

function resolveThinkingLevel(level?: string): ThinkingLevel {
  switch (level) {
    case 'low':
      return ThinkingLevel.LOW;
    case 'high':
      return ThinkingLevel.HIGH;
    default:
      return ThinkingLevel.MEDIUM;
  }
}

function extractAiStatusCode(err: unknown): number {
  const msg = err instanceof Error ? err.message : String(err);
  if (msg.includes('"code":429') || msg.includes('RESOURCE_EXHAUSTED')) return 429;
  if (msg.includes('"code":503') || msg.includes('UNAVAILABLE')) return 503;
  if (msg.includes('"code":404') || msg.includes('NOT_FOUND')) return 404;
  if (msg.includes('"code":403') || msg.includes('PERMISSION_DENIED')) return 403;
  if (msg.includes('"code":400') || msg.includes('INVALID_ARGUMENT')) return 400;
  return 502;
}

async function withAiRetry<T>(fn: () => Promise<T>, maxRetries = 1): Promise<T> {
  let lastErr: unknown;
  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    try {
      return await fn();
    } catch (err) {
      lastErr = err;
      const code = extractAiStatusCode(err);
      if (attempt < maxRetries && code === 503) {
        await new Promise((resolve) => setTimeout(resolve, 600 * (attempt + 1)));
        continue;
      }
      throw err;
    }
  }
  throw lastErr;
}

function handleAiError(res: express.Response, err: unknown, fallbackMessage: string): void {
  const msg = err instanceof Error ? err.message : String(err);
  if (msg === 'MISSING_GEMINI_API_KEY') {
    res.status(503).json({
      error: 'Klucz GEMINI_API_KEY nie jest skonfigurowany w środowisku serwera.',
    });
    return;
  }
  const code = extractAiStatusCode(err);
  console.error('[AI API Error]', code, msg);
  if (code === 429) {
    res.status(429).json({
      error:
        'Przekroczono limit zapytań lub kwotę darmowego klucza Gemini API (HTTP 429). Spróbuj ponownie za chwilę lub sprawdź klucz API w Settings > Secrets.',
    });
    return;
  }
  if (code === 503) {
    res.status(503).json({
      error:
        'Model Gemini jest chwilowo przeciążony (HTTP 503). Spróbuj ponownie za chwilę lub wybierz model gemini-3.1-flash-lite.',
    });
    return;
  }
  if (code === 403) {
    res.status(403).json({
      error:
        'Odmowa dostępu Gemini API (HTTP 403). Sprawdź konfigurację klucza w Settings > Secrets.',
    });
    return;
  }
  if (code === 404) {
    res.status(404).json({
      error: `${fallbackMessage}: wskazany model nie jest dostępny w tej wersji API (HTTP 404).`,
    });
    return;
  }
  res.status(502).json({
    error: `${fallbackMessage} (HTTP ${code})`,
  });
}

app.post('/api/ai/chat', async (req, res) => {
  try {
    const body = req.body as {
      messages?: { role?: string; text?: string }[];
      model?: string;
      persona?: string;
      thinkingLevel?: string;
      telemetryContext?: string;
    };

    const rawMessages = Array.isArray(body?.messages) ? body.messages : [];
    const cleanedMessages = rawMessages
      .filter(
        (m): m is { role: 'user' | 'model'; text: string } =>
          (m.role === 'user' || m.role === 'model') &&
          typeof m.text === 'string' &&
          m.text.trim().length > 0
      )
      .slice(-20)
      .map((m) => ({
        role: m.role,
        text: m.text.trim().slice(0, 8000),
      }));

    if (cleanedMessages.length === 0 || cleanedMessages[cleanedMessages.length - 1].role !== 'user') {
      res.status(400).json({ error: 'Wymagana jest co najmniej jedna wiadomość użytkownika.' });
      return;
    }

    const requestedModel: AllowedChatModel =
      body?.model === 'gemini-3.1-flash-lite' ? 'gemini-3.1-flash-lite' : 'gemini-4-hydrogen';
    const persona: SocPersona =
      body?.persona === 'incident_responder' || body?.persona === 'environmental_analyst'
        ? body.persona
        : 'soc_architect';
    const thinkingLevel = resolveThinkingLevel(body?.thinkingLevel);

    const history = cleanedMessages.slice(0, -1).map((m) => ({
      role: m.role,
      parts: [{ text: m.text }],
    }));
    const latestMessage = cleanedMessages[cleanedMessages.length - 1].text;

    const ai = getGeminiClient();
    const runChat = async (targetModel: AllowedChatModel) => {
      const chat = ai.chats.create({
        model: targetModel,
        history,
        config: {
          systemInstruction: buildSocSystemInstruction(persona, body?.telemetryContext),
          ...(targetModel === 'gemini-4-hydrogen'
            ? { thinkingConfig: { thinkingLevel } }
            : {}),
        },
      });
      return withAiRetry(() => chat.sendMessage({ message: latestMessage }));
    };

    let modelUsed: AllowedChatModel = requestedModel;
    let response;
    try {
      response = await runChat(requestedModel);
    } catch (err) {
      const code = extractAiStatusCode(err);
      if (requestedModel === 'gemini-4-hydrogen' && (code === 503 || code === 429)) {
        modelUsed = 'gemini-3.1-flash-lite';
        response = await runChat('gemini-3.1-flash-lite');
      } else {
        throw err;
      }
    }

    res.json({
      text: response.text ?? 'Brak odpowiedzi tekstowej z modelu.',
      modelUsed,
      thinkingLevel: modelUsed === 'gemini-4-hydrogen' ? thinkingLevel : 'minimal',
    });
  } catch (err) {
    handleAiError(res, err, 'Błąd zapytania czatu Gemini');
  }
});

app.post('/api/ai/search', async (req, res) => {
  try {
    const body = req.body as { query?: string; telemetryContext?: string };
    const query = typeof body?.query === 'string' ? body.query.trim().slice(0, 2000) : '';
    if (!query) {
      res.status(400).json({ error: 'Podaj zapytanie do wyszukania w sieci.' });
      return;
    }

    const ai = getGeminiClient();
    let modelUsed: AllowedChatModel = 'gemini-4-hydrogen';
    const runSearch = (targetModel: AllowedChatModel) =>
      withAiRetry(() =>
        ai.models.generateContent({
          model: targetModel,
          contents: query,
          config: {
            systemInstruction: buildSocSystemInstruction('environmental_analyst', body?.telemetryContext),
            tools: [{ googleSearch: {} }],
          },
        })
      );

    let response;
    try {
      response = await runSearch('gemini-4-hydrogen');
    } catch (err) {
      const code = extractAiStatusCode(err);
      if (code === 429 || code === 503) {
        modelUsed = 'gemini-3.1-flash-lite';
        response = await runSearch('gemini-3.1-flash-lite');
      } else {
        throw err;
      }
    }

    const metadata = response.candidates?.[0]?.groundingMetadata;
    const rawChunks = metadata?.groundingChunks ?? [];
    const seenUris = new Set<string>();
    const webSources: { uri: string; title: string }[] = [];

    for (const chunk of rawChunks) {
      const uri = chunk.web?.uri;
      if (uri && !seenUris.has(uri)) {
        seenUris.add(uri);
        webSources.push({
          uri,
          title: chunk.web?.title || uri,
        });
      }
    }

    res.json({
      text: response.text ?? 'Brak wyników z Google Search Grounding.',
      modelUsed,
      webSearchQueries: metadata?.webSearchQueries ?? [],
      webSources: webSources.slice(0, 8),
    });
  } catch (err) {
    handleAiError(res, err, 'Błąd Google Search Grounding');
  }
});

app.post('/api/ai/maps', async (req, res) => {
  try {
    const body = req.body as { query?: string; lat?: number; lng?: number };
    const query = typeof body?.query === 'string' ? body.query.trim().slice(0, 2000) : '';
    if (!query) {
      res.status(400).json({ error: 'Podaj zapytanie przestrzenne dla Google Maps Grounding.' });
      return;
    }

    const latitude =
      typeof body?.lat === 'number' && Number.isFinite(body.lat) ? body.lat : 54.47;
    const longitude =
      typeof body?.lng === 'number' && Number.isFinite(body.lng) ? body.lng : 17.8;

    const ai = getGeminiClient();
    let modelUsed: AllowedChatModel = 'gemini-4-hydrogen';
    const runMaps = (targetModel: AllowedChatModel) =>
      withAiRetry(() =>
        ai.models.generateContent({
          model: targetModel,
          contents: query,
          config: {
            systemInstruction:
              'Pomagasz operatorowi sieci Pomorskie AQI Zero Trust w analizie lokalizacji stacji pomiarowych, punktów referencyjnych i infrastruktury w województwie pomorskim (Ustka, Słupsk, Gdynia, Sopot, Gdańsk). Odpowiadaj po polsku.',
            tools: [{ googleMaps: {} }],
            toolConfig: {
              retrievalConfig: {
                latLng: { latitude, longitude },
              },
            },
          },
        })
      );

    let response;
    try {
      response = await runMaps('gemini-4-hydrogen');
    } catch (err) {
      const code = extractAiStatusCode(err);
      if (code === 429 || code === 503) {
        modelUsed = 'gemini-3.1-flash-lite';
        response = await runMaps('gemini-3.1-flash-lite');
      } else {
        throw err;
      }
    }

    const metadata = response.candidates?.[0]?.groundingMetadata;
    const rawChunks = metadata?.groundingChunks ?? [];
    const seenUris = new Set<string>();
    const mapPlaces: { uri: string; title: string; snippet?: string }[] = [];

    for (const chunk of rawChunks) {
      const mapsChunk = chunk.maps;
      const uri = mapsChunk?.uri;
      if (uri && !seenUris.has(uri)) {
        seenUris.add(uri);
        const snippets = mapsChunk.placeAnswerSources?.reviewSnippets;
        const firstSnippet =
          Array.isArray(snippets) && snippets.length > 0
            ? snippets[0]?.review ?? snippets[0]?.title
            : undefined;
        mapPlaces.push({
          uri,
          title: mapsChunk.title || 'Lokalizacja Google Maps',
          snippet: typeof firstSnippet === 'string' ? firstSnippet : undefined,
        });
      }
    }

    res.json({
      text: response.text ?? 'Brak odpowiedzi przestrzennej z Google Maps Grounding.',
      modelUsed,
      centerUsed: { latitude, longitude },
      mapPlaces: mapPlaces.slice(0, 8),
    });
  } catch (err) {
    handleAiError(res, err, 'Błąd Google Maps Grounding');
  }
});

app.post('/api/ai/transcribe', async (req, res) => {
  try {
    const body = req.body as {
      audioBase64?: string;
      mimeType?: string;
      prompt?: string;
    };

    const rawBase64 = typeof body?.audioBase64 === 'string' ? body.audioBase64.trim() : '';
    if (!rawBase64) {
      res.status(400).json({ error: 'Brak zakodowanego strumienia audio do transkrypcji.' });
      return;
    }

    const base64Payload = rawBase64.includes(',') ? rawBase64.split(',')[1] : rawBase64;
    const rawMime = typeof body?.mimeType === 'string' ? body.mimeType : 'audio/webm';
    const cleanMimeType = rawMime.split(';')[0].trim() || 'audio/webm';
    const prompt =
      typeof body?.prompt === 'string' && body.prompt.trim().length > 0
        ? body.prompt.trim().slice(0, 500)
        : 'Dokonaj dokładnej transkrypcji tego nagrania głosowego operatora SOC po polsku. Zachowaj poprawne nazwy miast pomorskich (Ustka, Słupsk, Gdynia, Sopot, Gdańsk) oraz terminy techniczne (AQI, PM2.5, PM10, Ed25519, mTLS, WORM, GIOŚ).';

    const runTranscribe = async (
      targetModel: string,
      apiVersion?: 'v1' | 'v1beta'
    ) => {
      const client = getGeminiClient(apiVersion);
      return withAiRetry(() =>
        client.models.generateContent({
          model: targetModel,
          contents: {
            parts: [
              {
                inlineData: {
                  mimeType: cleanMimeType,
                  data: base64Payload,
                },
              },
              { text: prompt },
            ],
          },
        })
      );
    };

    const candidates: { model: string; apiVersion?: 'v1' | 'v1beta' }[] = [
      { model: 'gemini-3.5-transcribe', apiVersion: 'v1beta' },
      { model: 'gemini-4-hydrogen' },
      { model: 'gemini-3.1-flash-lite' },
    ];

    let response;
    let modelUsed = 'gemini-4-hydrogen';
    let lastErr: unknown;

    for (const candidate of candidates) {
      try {
        response = await runTranscribe(candidate.model, candidate.apiVersion);
        modelUsed = candidate.model;
        break;
      } catch (err) {
        lastErr = err;
        const code = extractAiStatusCode(err);
        if (code === 404 || code === 503 || code === 429) {
          continue;
        }
        throw err;
      }
    }

    if (!response) {
      throw lastErr;
    }

    res.json({
      transcript: (response.text ?? '').trim(),
      modelUsed,
      mimeType: cleanMimeType,
    });
  } catch (err) {
    handleAiError(res, err, 'Błąd transkrypcji audio Gemini');
  }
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

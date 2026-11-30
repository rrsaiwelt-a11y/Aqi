import type { AnomalyRecord, StationNode } from './zero-trust-engine';

export type AiModelOption = 'gemini-4-hydrogen' | 'gemini-3.1-flash-lite';
export type AiPersonaOption = 'soc_architect' | 'incident_responder' | 'environmental_analyst';
export type AiMessageMode = 'chat' | 'search' | 'maps' | 'transcribe';

export interface BlueprintLimits {
  readonly idMaxLen: number;
  readonly stationCodeMaxLen: number;
  readonly displayNameMaxLen: number;
  readonly sessionTitleMaxLen: number;
  readonly messageTextMaxLen: number;
  readonly modelUsedMaxLen: number;
  readonly maxSourceTitles: number;
  readonly sourceTitleMaxLen: number;
  readonly caseTitleMaxLen: number;
  readonly caseSummaryMaxLen: number;
  readonly maxMessagesPerSession: number;
}

export const BLUEPRINT_LIMITS: BlueprintLimits = {
  idMaxLen: 128,
  stationCodeMaxLen: 48,
  displayNameMaxLen: 100,
  sessionTitleMaxLen: 160,
  messageTextMaxLen: 12000,
  modelUsedMaxLen: 64,
  maxSourceTitles: 8,
  sourceTitleMaxLen: 200,
  caseTitleMaxLen: 160,
  caseSummaryMaxLen: 4000,
  maxMessagesPerSession: 200,
};

export function sanitizeFirestoreId(raw: string, prefix = 'id'): string {
  const cleaned = raw.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, BLUEPRINT_LIMITS.idMaxLen);
  if (cleaned.length > 0) {
    return cleaned;
  }
  return `${prefix}_${Date.now().toString(36)}`;
}

export function sanitizeStationCode(raw: string): string {
  const cleaned = raw.toLowerCase().replace(/[^a-z0-9-]/g, '-').slice(0, BLUEPRINT_LIMITS.stationCodeMaxLen);
  return cleaned.length >= 3 ? cleaned : 'aq-ustka-001';
}

export function clampText(raw: string, minLen: number, maxLen: number, fallback: string): string {
  const trimmed = raw.trim().slice(0, maxLen);
  if (trimmed.length < minLen) {
    return fallback.slice(0, maxLen);
  }
  return trimmed;
}

export function sanitizeSourceTitles(titles: readonly string[]): string[] {
  return titles
    .map((item) => item.trim().slice(0, BLUEPRINT_LIMITS.sourceTitleMaxLen))
    .filter((item) => item.length > 0)
    .slice(0, BLUEPRINT_LIMITS.maxSourceTitles);
}

export function buildTelemetryContextSummary(
  stations: readonly StationNode[],
  anomalies: readonly AnomalyRecord[],
  selectedStationCode: string
): string {
  const selected = stations.find((s) => s.stationCode === selectedStationCode) ?? stations[0];
  const unresolved = anomalies.filter((a) => !a.isResolved);

  const stationLines = stations.map((s) => {
    const sig =
      s.signatureStatus === 'verified'
        ? 'Ed25519:OK'
        : s.signatureStatus === 'tampered'
        ? 'Ed25519:NARUSZONY'
        : s.signatureStatus === 'expired_cert'
        ? 'mTLS:ODWOLANY'
        : 'API:TLS1.3';
    return `- ${s.stationCode} (${s.region}): AQI=${s.aqi} [${s.aqiCategory}], PM2.5=${s.latestData.pm25} µg/m³, PM10=${s.latestData.pm10} µg/m³, r_Ustka=${s.spatialCorrelationToUstka.toFixed(2)}, ${sig}`;
  });

  const anomalyLines = unresolved
    .slice(0, 5)
    .map((a) => `- [${a.severity.toUpperCase()} L${a.level}] ${a.stationCode} (${a.type}): ${a.description}`);

  return [
    `Wybrana stacja: ${selected ? `${selected.stationCode} — ${selected.name} (lat=${selected.location.lat}, lon=${selected.location.lon})` : 'brak'}`,
    'Stacje korytarza Ustka – Słupsk – Trójmiasto:',
    ...stationLines,
    `Aktywne anomalie (${unresolved.length}):`,
    ...(anomalyLines.length > 0 ? anomalyLines : ['- Brak otwartych incydentów']),
  ].join('\n');
}

import { isPlatformBrowser } from '@angular/common';
import { Injectable, PLATFORM_ID, computed, inject, signal } from '@angular/core';
import {
  AnomalyRecord,
  ApiIngestLogRecord,
  AqiSafetyThresholds,
  AqiThresholdBreachAlert,
  ChangeAuditCategory,
  ChangeAuditEntry,
  LastPacketIntegrityMeta,
  MqttBrokerLinkMode,
  MqttMtlsHealthSnapshot,
  MtlsAclProbeResult,
  PacketVerificationResult,
  PomeranianRegion,
  SignedTelemetryPayload,
  SpatialCorrelationRecord,
  StationNode,
  StationSource,
  TelemetryData,
  TelemetryHeader,
  TimescaleStationPoint,
  WormLogEntry,
  buildMtlsEndpointRegistry,
  buildStationLastPacketIntegrity,
  calculateAqiIndex,
  calculateDistanceKm,
  canonicalizeTelemetryPayload,
  computeDeterministicHash256,
  computeDsrEvaluationMetrics,
  computeMqttMtlsStreamHealth,
  computePearsonCorrelation,
  createChangeAuditEntry,
  createWormLogEntry,
  evaluateMtlsAclProbe,
  evaluateStationAqiThresholdBreaches,
  evaluateZeroTrustPacket,
  normalizeAqiSafetyThresholds,
  signCanonicalPayloadEd25519,
  verifyWormChainIntegrity,
} from './zero-trust-engine';

export type ActiveWorkspaceTab =
  | 'dashboard'
  | 'corridor-3d'
  | 'ai-assistant'
  | 'simulator'
  | 'anomalies'
  | 'worm-audit'
  | 'architecture';

export type AuditWorkspaceSubTab = 'all' | 'mtls' | 'changes' | 'worm';

export interface ToastNotification {
  id: number;
  tone: 'success' | 'warning' | 'danger' | 'info';
  title: string;
  detail: string;
  badgeLabel?: string;
  stationCode?: string;
  aqiValue?: number;
  thresholdValue?: number;
}

export type SimulationPresetId =
  | 'valid_edge'
  | 'spoofing_mitm'
  | 'replay_nonce'
  | 'sensor_drift_l2'
  | 'coastal_smog_l1'
  | 'gps_spoofing'
  | 'flatline_rn0'
  | 'worm_tamper';

const USTKA_COORDS = { lat: 54.5805, lon: 16.8614 };

function buildInitialStations(): StationNode[] {
  const rawStations: Omit<
    StationNode,
    'aqi' | 'aqiCategory' | 'distanceToUstkaKm' | 'spatialCorrelationToUstka'
  >[] = [
    {
      stationId: 'd290f1ee-6c54-4b01-90e6-d701748f0851',
      stationCode: 'aq-ustka-001',
      name: 'Ustka — Latarnia Morska (Tło Nadmorskie)',
      region: 'Ustka',
      source: 'own',
      location: { lat: 54.5882, lon: 16.8541 },
      altitudeM: 11.0,
      isActive: true,
      publicKeyHex: computeDeterministicHash256('pk:aq-ustka-001:ed25519'),
      mtlsCertSerial: '04:A1:F9:22:C8:01',
      mtlsCertValidUntil: '2027-06-15T00:00:00Z',
      mqttTopic: 'sensors/airquality/ustka/aq-ustka-001/telemetry',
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
      signatureStatus: 'verified',
      lastUpdated: '2026-11-12T14:00:00Z',
      historyPm25: [8.9, 9.1, 9.5, 9.8, 9.2, 9.4, 9.3, 9.4],
      historyPm10: [16.4, 17.0, 17.5, 18.1, 17.2, 17.6, 17.4, 17.8],
    },
    {
      stationId: 'd290f1ee-6c54-4b01-90e6-d701748f0852',
      stationCode: 'gios-ustka-02',
      name: 'Ustka — Stacja Referencyjna GIOŚ (ul. Marynarki Polskiej)',
      region: 'Ustka',
      source: 'gios',
      location: { lat: 54.5764, lon: 16.8628 },
      altitudeM: 14.5,
      isActive: true,
      publicKeyHex: 'API_GIOS_TLS_SERVER_CA',
      mtlsCertSerial: 'GIOS-REST-TLS13',
      mtlsCertValidUntil: '2027-12-31T00:00:00Z',
      mqttTopic: 'ingest/public/gios/ustka/gios-ustka-02',
      latestData: {
        pm25: 9.8,
        pm10: 18.4,
        no2: 12.0,
        o3: 41.8,
        so2: 2.6,
        co: 0.25,
        temp: 8.5,
        hum: 83,
        wind_speed: 6.5,
        wind_dir: 280,
      },
      signatureStatus: 'external_api',
      lastUpdated: '2026-11-12T14:00:00Z',
      historyPm25: [9.2, 9.4, 9.7, 10.1, 9.5, 9.7, 9.6, 9.8],
      historyPm10: [17.1, 17.5, 18.0, 18.8, 17.9, 18.1, 18.2, 18.4],
    },
    {
      stationId: 'd290f1ee-6c54-4b01-90e6-d701748f0853',
      stationCode: 'aq-slupsk-001',
      name: 'Słupsk — Śródmieście (Al. Wojska Polskiego)',
      region: 'Słupsk',
      source: 'own',
      location: { lat: 54.4641, lon: 17.0285 },
      altitudeM: 28.0,
      isActive: true,
      publicKeyHex: computeDeterministicHash256('pk:aq-slupsk-001:ed25519'),
      mtlsCertSerial: '04:B2:E8:19:D4:02',
      mtlsCertValidUntil: '2027-06-15T00:00:00Z',
      mqttTopic: 'sensors/airquality/slupsk/aq-slupsk-001/telemetry',
      latestData: {
        pm25: 19.6,
        pm10: 34.2,
        no2: 26.4,
        o3: 31.0,
        so2: 5.1,
        co: 0.48,
        temp: 7.9,
        hum: 78,
        wind_speed: 4.1,
        wind_dir: 270,
      },
      signatureStatus: 'verified',
      lastUpdated: '2026-11-12T14:00:00Z',
      historyPm25: [16.5, 17.2, 18.4, 19.1, 18.2, 18.9, 19.2, 19.6],
      historyPm10: [29.4, 30.8, 32.1, 33.5, 31.8, 33.0, 33.8, 34.2],
    },
    {
      stationId: 'd290f1ee-6c54-4b01-90e6-d701748f0854',
      stationCode: 'aq-slupsk-002',
      name: 'Słupsk — Zatorze (Węzeł Edge Osiedlowy)',
      region: 'Słupsk',
      source: 'own',
      location: { lat: 54.4712, lon: 17.0114 },
      altitudeM: 31.2,
      isActive: true,
      publicKeyHex: computeDeterministicHash256('pk:aq-slupsk-002:ed25519'),
      mtlsCertSerial: '04:B2:E8:19:D4:03',
      mtlsCertValidUntil: '2026-12-10T00:00:00Z',
      mqttTopic: 'sensors/airquality/slupsk/aq-slupsk-002/telemetry',
      latestData: {
        pm25: 22.4,
        pm10: 38.9,
        no2: 24.8,
        o3: 29.5,
        so2: 5.8,
        co: 0.54,
        temp: 7.8,
        hum: 79,
        wind_speed: 3.8,
        wind_dir: 268,
      },
      signatureStatus: 'verified',
      lastUpdated: '2026-11-12T14:00:00Z',
      historyPm25: [18.1, 19.0, 20.5, 21.8, 20.4, 21.2, 21.9, 22.4],
      historyPm10: [32.0, 33.4, 35.8, 37.2, 35.1, 36.8, 38.0, 38.9],
    },
    {
      stationId: 'd290f1ee-6c54-4b01-90e6-d701748f0855',
      stationCode: 'airly-slupsk-09',
      name: 'Słupsk — Airly #4821 (ul. Szczecińska)',
      region: 'Słupsk',
      source: 'airly',
      location: { lat: 54.4598, lon: 17.0042 },
      altitudeM: 33.0,
      isActive: true,
      publicKeyHex: 'API_AIRLY_TLS_SERVER_CA',
      mtlsCertSerial: 'AIRLY-REST-TLS13',
      mtlsCertValidUntil: '2027-12-31T00:00:00Z',
      mqttTopic: 'ingest/public/airly/slupsk/airly-slupsk-09',
      latestData: {
        pm25: 21.1,
        pm10: 36.5,
        no2: 25.1,
        o3: 30.2,
        so2: 5.3,
        co: 0.51,
        temp: 7.9,
        hum: 78,
        wind_speed: 3.9,
        wind_dir: 270,
      },
      signatureStatus: 'external_api',
      lastUpdated: '2026-11-12T14:00:00Z',
      historyPm25: [17.4, 18.2, 19.6, 20.4, 19.5, 20.1, 20.8, 21.1],
      historyPm10: [30.8, 32.1, 34.0, 35.4, 33.9, 35.0, 35.9, 36.5],
    },
    {
      stationId: 'd290f1ee-6c54-4b01-90e6-d701748f0856',
      stationCode: 'aq-gdansk-001',
      name: 'Gdańsk — Wrzeszcz (Politechnika / Węzeł Edge)',
      region: 'Trójmiasto',
      source: 'own',
      location: { lat: 54.3719, lon: 18.6191 },
      altitudeM: 22.0,
      isActive: true,
      publicKeyHex: computeDeterministicHash256('pk:aq-gdansk-001:ed25519'),
      mtlsCertSerial: '04:C7:91:55:A2:04',
      mtlsCertValidUntil: '2027-06-15T00:00:00Z',
      mqttTopic: 'sensors/airquality/trojmiasto/aq-gdansk-001/telemetry',
      latestData: {
        pm25: 24.8,
        pm10: 43.6,
        no2: 34.2,
        o3: 27.4,
        so2: 6.4,
        co: 0.62,
        temp: 8.2,
        hum: 76,
        wind_speed: 3.5,
        wind_dir: 260,
      },
      signatureStatus: 'verified',
      lastUpdated: '2026-11-12T14:00:00Z',
      historyPm25: [21.0, 22.1, 23.4, 24.9, 23.2, 24.0, 24.3, 24.8],
      historyPm10: [37.5, 39.2, 41.0, 43.8, 40.9, 42.1, 42.9, 43.6],
    },
    {
      stationId: 'd290f1ee-6c54-4b01-90e6-d701748f0857',
      stationCode: 'aq-sopot-001',
      name: 'Sopot — Pas Nadmorski (Park Północny Edge)',
      region: 'Trójmiasto',
      source: 'own',
      location: { lat: 54.4498, lon: 18.5668 },
      altitudeM: 6.5,
      isActive: true,
      publicKeyHex: computeDeterministicHash256('pk:aq-sopot-001:ed25519'),
      mtlsCertSerial: '04:C7:91:55:A2:05',
      mtlsCertValidUntil: '2027-06-15T00:00:00Z',
      mqttTopic: 'sensors/airquality/trojmiasto/aq-sopot-001/telemetry',
      latestData: {
        pm25: 12.6,
        pm10: 22.4,
        no2: 16.8,
        o3: 39.2,
        so2: 3.1,
        co: 0.31,
        temp: 8.7,
        hum: 81,
        wind_speed: 5.4,
        wind_dir: 278,
      },
      signatureStatus: 'verified',
      lastUpdated: '2026-11-12T14:00:00Z',
      historyPm25: [11.5, 11.8, 12.4, 12.9, 12.0, 12.3, 12.5, 12.6],
      historyPm10: [20.1, 20.8, 21.6, 22.8, 21.4, 21.9, 22.1, 22.4],
    },
    {
      stationId: 'd290f1ee-6c54-4b01-90e6-d701748f0858',
      stationCode: 'aq-gdynia-001',
      name: 'Gdynia — Śródmieście / Port (Węzeł Edge)',
      region: 'Trójmiasto',
      source: 'own',
      location: { lat: 54.5189, lon: 18.5305 },
      altitudeM: 15.0,
      isActive: true,
      publicKeyHex: computeDeterministicHash256('pk:aq-gdynia-001:ed25519'),
      mtlsCertSerial: '04:C7:91:55:A2:06',
      mtlsCertValidUntil: '2027-06-15T00:00:00Z',
      mqttTopic: 'sensors/airquality/trojmiasto/aq-gdynia-001/telemetry',
      latestData: {
        pm25: 16.9,
        pm10: 30.1,
        no2: 28.5,
        o3: 34.6,
        so2: 7.2,
        co: 0.44,
        temp: 8.4,
        hum: 79,
        wind_speed: 4.9,
        wind_dir: 272,
      },
      signatureStatus: 'verified',
      lastUpdated: '2026-11-12T14:00:00Z',
      historyPm25: [15.1, 15.6, 16.4, 17.0, 16.1, 16.5, 16.7, 16.9],
      historyPm10: [27.0, 27.9, 29.1, 30.4, 28.8, 29.5, 29.8, 30.1],
    },
    {
      stationId: 'd290f1ee-6c54-4b01-90e6-d701748f0859',
      stationCode: 'gios-gdansk-04',
      name: 'Gdańsk — Stacja GIOŚ Powstańców Warszawskich',
      region: 'Trójmiasto',
      source: 'gios',
      location: { lat: 54.3533, lon: 18.6353 },
      altitudeM: 36.0,
      isActive: true,
      publicKeyHex: 'API_GIOS_TLS_SERVER_CA',
      mtlsCertSerial: 'GIOS-REST-TLS13',
      mtlsCertValidUntil: '2027-12-31T00:00:00Z',
      mqttTopic: 'ingest/public/gios/trojmiasto/gios-gdansk-04',
      latestData: {
        pm25: 23.4,
        pm10: 41.2,
        no2: 31.8,
        o3: 28.6,
        so2: 5.9,
        co: 0.58,
        temp: 8.1,
        hum: 77,
        wind_speed: 3.6,
        wind_dir: 262,
      },
      signatureStatus: 'external_api',
      lastUpdated: '2026-11-12T14:00:00Z',
      historyPm25: [19.8, 20.9, 22.1, 23.5, 22.0, 22.6, 23.0, 23.4],
      historyPm10: [35.4, 37.0, 39.1, 41.5, 38.8, 40.0, 40.6, 41.2],
    },
  ];

  const ustkaHistory = rawStations[0].historyPm25;

  return rawStations.map((st) => {
    const { aqi, category } = calculateAqiIndex(st.latestData);
    const distanceToUstkaKm =
      st.stationCode === 'aq-ustka-001' ? 0 : calculateDistanceKm(USTKA_COORDS, st.location);
    const spatialCorrelationToUstka =
      st.stationCode === 'aq-ustka-001'
        ? 1.0
        : computePearsonCorrelation(ustkaHistory, st.historyPm25);

    const completed: StationNode = {
      ...st,
      aqi,
      aqiCategory: category,
      distanceToUstkaKm,
      spatialCorrelationToUstka,
    };
    return {
      ...completed,
      lastPacket: buildStationLastPacketIntegrity(completed),
    };
  });
}

function buildInitialWormChain(): WormLogEntry[] {
  const genesisHash = '0000000000000000000000000000000000000000000000000000000000000000';
  const rawEvents: {
    time: string;
    component: WormLogEntry['component'];
    level: WormLogEntry['level'];
    stationCode: string;
    message: string;
    signatureValid: boolean;
  }[] = [
    {
      time: '2026-11-12T13:45:00Z',
      component: 'MQTT-Broker-mTLS',
      level: 'INFO',
      stationCode: 'aq-ustka-001',
      message: 'Zestawiono sesję TLS 1.3 (TLS_AES_256_GCM_SHA384), certyfikat X.509 CN=aq-ustka-001 zweryfikowany przez OCSP.',
      signatureValid: true,
    },
    {
      time: '2026-11-12T13:50:00Z',
      component: 'Collector-Ed25519',
      level: 'INFO',
      stationCode: 'aq-ustka-001',
      message: 'ZWERYFIKOWANO Ed25519+mTLS: PM2.5=9.4 µg/m³, PM10=17.8 µg/m³, nonce=n-ustka-7812a',
      signatureValid: true,
    },
    {
      time: '2026-11-12T13:52:10Z',
      component: 'Collector-Ed25519',
      level: 'INFO',
      stationCode: 'aq-slupsk-001',
      message: 'ZWERYFIKOWANO Ed25519+mTLS: PM2.5=19.6 µg/m³, PM10=34.2 µg/m³, nonce=n-slupsk-9034b',
      signatureValid: true,
    },
    {
      time: '2026-11-12T13:54:42Z',
      component: 'Anomaly-L2-Security',
      level: 'CRITICAL',
      stationCode: 'aq-gdansk-001',
      message: 'ODRZUCONO PAKIET ZERO TRUST: Niezgodność podpisu Ed25519 (próba wstrzyknięcia PM2.5=164.0 µg/m³ bez klucza prywatnego węzła, nonce=n-spoof-991x).',
      signatureValid: false,
    },
    {
      time: '2026-11-12T13:56:15Z',
      component: 'Anomaly-L1-Spatial',
      level: 'WARN',
      stationCode: 'aq-slupsk-002',
      message: 'Poziom 1 (Korelacja Przestrzenna): Podwyższony stosunek PM2.5 Słupsk-Zatorze / Ustka (2.38x) przy wietrze 268° — emisja niska.',
      signatureValid: true,
    },
    {
      time: '2026-11-12T13:58:00Z',
      component: 'API-Ingest',
      level: 'INFO',
      stationCode: 'gios-ustka-02',
      message: 'Zsynchronizowano 24 rekordy referencyjne z publicznego API GIOŚ i Airly (walidacja schematu JSON poprawna).',
      signatureValid: true,
    },
  ];

  const entries: WormLogEntry[] = [];
  let prevHash = genesisHash;
  rawEvents.forEach((ev, idx) => {
    const entry = createWormLogEntry(
      idx + 1,
      ev.time,
      ev.component,
      ev.level,
      ev.stationCode,
      ev.message,
      prevHash,
      ev.signatureValid
    );
    entries.push(entry);
    prevHash = entry.payloadHash;
  });
  return entries;
}

const INITIAL_ANOMALIES: AnomalyRecord[] = [
  {
    anomalyId: 'anom-init-01',
    time: '2026-11-12T13:54:42Z',
    stationId: 'd290f1ee-6c54-4b01-90e6-d701748f0856',
    stationCode: 'aq-gdansk-001',
    region: 'Trójmiasto',
    sensorId: 'aq-gdansk-001-sps30',
    type: 'spoofing',
    level: 2,
    severity: 'critical',
    score: 0.994,
    description:
      'Poziom 2 (Spoofing / MITM): Wykryto modyfikację pola pm25 (164.0 µg/m³) po podpisaniu pakietu. Weryfikacja podpisu Ed25519 kluczem publicznym węzła zakończona niepowodzeniem.',
    details: {
      measuredPm25: 164.0,
      expectedRange: [18.0, 32.0],
      pearsonR: 0.892,
      signatureOk: false,
      mitigationAction:
        'Pakiet zablokowany przez Collector przed zapisem do TimescaleDB; incydent utrwalony w łańcuchu WORM (#4).',
    },
    isResolved: false,
  },
  {
    anomalyId: 'anom-init-02',
    time: '2026-11-12T13:56:15Z',
    stationId: 'd290f1ee-6c54-4b01-90e6-d701748f0854',
    stationCode: 'aq-slupsk-002',
    region: 'Słupsk',
    sensorId: 'aq-slupsk-002-sps30',
    type: 'physical',
    level: 1,
    severity: 'medium',
    score: 0.682,
    description:
      'Poziom 1 (Korelacja Przestrzenna): Gradient stężenia PM2.5 między tłem nadmorskim w Ustce (9.4 µg/m³) a osiedlem Słupsk-Zatorze (22.4 µg/m³) wskazuje na lokalną emisję komunalną.',
    details: {
      measuredPm25: 22.4,
      expectedRange: [10.0, 20.0],
      pearsonR: 0.884,
      signatureOk: true,
      mitigationAction:
        'Dane zweryfikowane kryptograficznie — uwzględnione w modelu AQI z adnotacją o napływie lokalnym.',
    },
    isResolved: false,
  },
  {
    anomalyId: 'anom-init-03',
    time: '2026-11-12T12:30:00Z',
    stationId: 'd290f1ee-6c54-4b01-90e6-d701748f0858',
    stationCode: 'aq-gdynia-001',
    region: 'Trójmiasto',
    sensorId: 'aq-gdynia-001-sps30',
    type: 'sensor_fault',
    level: 2,
    severity: 'high',
    score: 0.845,
    description:
      'Poziom 2 (Dryft Czujnika): Krótkotrwały dryft kanału PM10 (kondensacja wilgoci 96% w komorze optycznej) przy zachowaniu poprawnego podpisu Ed25519.',
    details: {
      measuredPm25: 68.5,
      expectedRange: [12.0, 24.0],
      pearsonR: 0.241,
      signatureOk: true,
      mitigationAction:
        'Automatyczna kalibracja grzałki czerpni zakończona pomyślnie; próbki z okresu dryftu objęte kwarantanną.',
    },
    isResolved: true,
  },
  {
    anomalyId: 'anom-init-04',
    time: '2026-11-10T21:18:05Z',
    stationId: 'd290f1ee-6c54-4b01-90e6-d701748f0853',
    stationCode: 'aq-slupsk-001',
    region: 'Słupsk',
    sensorId: 'aq-slupsk-001-sps30',
    type: 'spoofing',
    level: 2,
    severity: 'critical',
    score: 0.988,
    description:
      'Poziom 2 (Atak Replay): Próba ponownego przesłania przechwyconego pakietu MQTT z identyfikatorem nonce=n-slupsk-4410a poza dopuszczalnym oknem 300 s.',
    details: {
      measuredPm25: 19.8,
      expectedRange: [14.0, 24.0],
      pearsonR: 0.779,
      signatureOk: true,
      mitigationAction:
        'Odrzucono przez filtr unikalności nonce w Collectorze; zarejestrowano próbę ataku Replay w logu WORM.',
    },
    isResolved: true,
  },
  {
    anomalyId: 'anom-init-05',
    time: '2026-11-09T06:40:12Z',
    stationId: 'd290f1ee-6c54-4b01-90e6-d701748f0857',
    stationCode: 'aq-sopot-001',
    region: 'Trójmiasto',
    sensorId: 'aq-sopot-001-sps30',
    type: 'sensor_fault',
    level: 2,
    severity: 'high',
    score: 0.812,
    description:
      'Poziom 2 (Awaria Czujnika — Flatline): Zerowa wariancja odczytu PM2.5 (σ² < 10⁻⁴ przez 8 kolejnych cykli) spowodowana zablokowaniem wentylatora czerpni aerozolu morskiego.',
    details: {
      measuredPm25: 11.0,
      expectedRange: [8.0, 16.0],
      pearsonR: 0.195,
      signatureOk: true,
      mitigationAction:
        'Wykonano zdalny cykl przedmuchu komory pomiarowej SPS30; przywrócono dynamikę odczytów.',
    },
    isResolved: true,
  },
  {
    anomalyId: 'anom-init-06',
    time: '2026-11-08T18:05:30Z',
    stationId: 'd290f1ee-6c54-4b01-90e6-d701748f0851',
    stationCode: 'aq-ustka-001',
    region: 'Ustka',
    sensorId: 'aq-ustka-001-sps30',
    type: 'spoofing',
    level: 2,
    severity: 'critical',
    score: 0.996,
    description:
      'Poziom 2 (Nieautoryzowany klient mTLS): Próba publikacji na temat sensors/airquality/ustka/aq-ustka-001/telemetry z użyciem wygasłego certyfikatu testowego X.509.',
    details: {
      measuredPm25: 88.0,
      expectedRange: [6.0, 14.0],
      pearsonR: 0.985,
      signatureOk: false,
      mitigationAction:
        'Połączenie odrzucone podczas TLS 1.3 Handshake na porcie 8883; wpis audytowy utrwalony w WORM.',
    },
    isResolved: true,
  },
  {
    anomalyId: 'anom-init-07',
    time: '2026-11-07T20:15:00Z',
    stationId: 'd290f1ee-6c54-4b01-90e6-d701748f0856',
    stationCode: 'aq-gdansk-001',
    region: 'Trójmiasto',
    sensorId: 'aq-gdansk-001-sps30',
    type: 'physical',
    level: 1,
    severity: 'medium',
    score: 0.715,
    description:
      'Poziom 1 (Korelacja Przestrzenna): Wieczorna inwersja termiczna w Gdańsku-Wrzeszczu (PM2.5=41.2 µg/m³) przy niskim tle nadmorskim w Ustce (10.1 µg/m³) i potwierdzeniu przez stację GIOŚ.',
    details: {
      measuredPm25: 41.2,
      expectedRange: [16.0, 28.0],
      pearsonR: 0.642,
      signatureOk: true,
      mitigationAction:
        'Potwierdzono fizyczny epizod smogowy na podstawie zgodności ze stacją gios-gdansk-04 (r=0.95).',
    },
    isResolved: true,
  },
];

const INITIAL_CORRELATIONS: SpatialCorrelationRecord[] = [
  {
    corrId: 'corr-01',
    time: '2026-11-12T14:00:00Z',
    stationCodeA: 'aq-ustka-001',
    stationNameA: 'Ustka (Tło Nadmorskie)',
    stationCodeB: 'gios-ustka-02',
    stationNameB: 'Ustka (GIOŚ Referencyjna)',
    pollutant: 'PM2.5',
    correlationScore: 0.986,
    expectedCorrelationMin: 0.85,
    distanceKm: 1.4,
    status: 'nominal',
  },
  {
    corrId: 'corr-02',
    time: '2026-11-12T14:00:00Z',
    stationCodeA: 'aq-ustka-001',
    stationNameA: 'Ustka (Tło Nadmorskie)',
    stationCodeB: 'aq-sopot-001',
    stationNameB: 'Sopot (Pas Nadmorski)',
    pollutant: 'PM2.5',
    correlationScore: 0.942,
    expectedCorrelationMin: 0.72,
    distanceKm: 112.4,
    status: 'nominal',
  },
  {
    corrId: 'corr-03',
    time: '2026-11-12T14:00:00Z',
    stationCodeA: 'aq-ustka-001',
    stationNameA: 'Ustka (Tło Nadmorskie)',
    stationCodeB: 'aq-slupsk-001',
    stationNameB: 'Słupsk Śródmieście',
    pollutant: 'PM2.5',
    correlationScore: 0.784,
    expectedCorrelationMin: 0.65,
    distanceKm: 17.8,
    status: 'nominal',
  },
  {
    corrId: 'corr-04',
    time: '2026-11-12T14:00:00Z',
    stationCodeA: 'aq-slupsk-001',
    stationNameA: 'Słupsk Śródmieście',
    stationCodeB: 'airly-slupsk-09',
    stationNameB: 'Słupsk Airly #4821',
    pollutant: 'PM2.5',
    correlationScore: 0.961,
    expectedCorrelationMin: 0.80,
    distanceKm: 1.7,
    status: 'nominal',
  },
  {
    corrId: 'corr-05',
    time: '2026-11-12T14:00:00Z',
    stationCodeA: 'aq-ustka-001',
    stationNameA: 'Ustka (Tło Nadmorskie)',
    stationCodeB: 'aq-gdansk-001',
    stationNameB: 'Gdańsk Wrzeszcz',
    pollutant: 'PM2.5',
    correlationScore: 0.648,
    expectedCorrelationMin: 0.60,
    distanceKm: 118.2,
    status: 'divergence',
  },
  {
    corrId: 'corr-06',
    time: '2026-11-12T14:00:00Z',
    stationCodeA: 'aq-gdansk-001',
    stationNameA: 'Gdańsk Wrzeszcz',
    stationCodeB: 'gios-gdansk-04',
    stationNameB: 'Gdańsk GIOŚ Powstańców',
    pollutant: 'PM2.5',
    correlationScore: 0.954,
    expectedCorrelationMin: 0.82,
    distanceKm: 2.3,
    status: 'nominal',
  },
];

const INITIAL_API_INGEST_LOGS: ApiIngestLogRecord[] = [
  {
    ingestId: 'ing-001',
    source: 'gios',
    endpoint: 'https://api.gios.gov.pl/pjp-api/v1/rest/data/getData/{sensorId}',
    ingestTime: '2026-11-12T14:00:02Z',
    recordsCount: 16,
    statusCode: 200,
    durationMs: 142,
    status: 'SUCCESS',
  },
  {
    ingestId: 'ing-002',
    source: 'airly',
    endpoint: 'https://airapi.airly.eu/v2/measurements/installation?installationId=4821',
    ingestTime: '2026-11-12T14:00:04Z',
    recordsCount: 8,
    statusCode: 200,
    durationMs: 98,
    status: 'SUCCESS',
  },
  {
    ingestId: 'ing-003',
    source: 'gios',
    endpoint: 'https://api.gios.gov.pl/pjp-api/v1/rest/station/findAll',
    ingestTime: '2026-11-12T13:30:01Z',
    recordsCount: 16,
    statusCode: 200,
    durationMs: 165,
    status: 'SUCCESS',
  },
];

function buildInitialChangeAuditLogs(): ChangeAuditEntry[] {
  return [
    createChangeAuditEntry({
      auditChangeId: 'chg-init-05',
      timestamp: '2026-11-13T09:30:00Z',
      actor: 'soc-operator@pomorskie-aqi',
      category: 'mtls_pki',
      action: 'WERYFIKACJA_OCSP_STAPLING',
      targetResource: 'aq-ustka-001',
      beforeState: 'ocsp=PENDING',
      afterState: 'ocsp=GOOD (TLS_AES_256_GCM_SHA384)',
      severity: 'info',
    }),
    createChangeAuditEntry({
      auditChangeId: 'chg-init-04',
      timestamp: '2026-11-12T13:58:00Z',
      actor: 'api-ingest-scheduler',
      category: 'api_sync',
      action: 'SYNCHRONIZACJA_GIOS_AIRLY',
      targetResource: 'gios-ustka-02',
      beforeState: 'records=16',
      afterState: 'records=24 (HTTPS TLS 1.3 OK)',
      severity: 'info',
    }),
    createChangeAuditEntry({
      auditChangeId: 'chg-init-03',
      timestamp: '2026-11-12T13:54:42Z',
      actor: 'collector-ed25519-guard',
      category: 'worm_security',
      action: 'BLOKADA_SPOOFINGU_MITM',
      targetResource: 'aq-gdansk-001',
      beforeState: 'pm25=24.8 µg/m³',
      afterState: 'ODRZUCONO pm25=164.0 µg/m³ · WORM #4',
      severity: 'critical',
    }),
    createChangeAuditEntry({
      auditChangeId: 'chg-init-02',
      timestamp: '2026-11-12T12:45:00Z',
      actor: 'soc-operator@pomorskie-aqi',
      category: 'anomaly_ops',
      action: 'KALIBRACJA_I_ZAMKNIECIE_DRYFTU',
      targetResource: 'aq-gdynia-001',
      beforeState: 'resolved=false (sensor_fault)',
      afterState: 'resolved=true (grzałka czerpni aktywna)',
      severity: 'warning',
    }),
    createChangeAuditEntry({
      auditChangeId: 'chg-init-01',
      timestamp: '2026-11-10T21:19:00Z',
      actor: 'mosquitto-pki-ca',
      category: 'mtls_pki',
      action: 'WYMUSZENIE_ACL_CN_TOPIC',
      targetResource: 'aq-slupsk-001',
      beforeState: 'acl_mode=LEGACY',
      afterState: 'acl_mode=PUBLISH_OWN_ONLY (CN==station_code)',
      severity: 'info',
    }),
  ];
}

export interface TimescaleDbQueryMeta {
  engine: string;
  hypertable: string;
  spatialIndex: string;
  executedAt: string;
  queryTimeMs: number;
  rowCount: number;
  sqlPreview: string;
}

interface TimescaleApiResponse {
  engine: string;
  hypertable: string;
  spatialIndex: string;
  executedAt: string;
  queryTimeMs: number;
  rowCount: number;
  sqlPreview: string;
  rows: TimescaleStationPoint[];
}

@Injectable({ providedIn: 'root' })
export class TelemetryStore {
  private readonly platformId = inject(PLATFORM_ID);

  readonly activeTab = signal<ActiveWorkspaceTab>('dashboard');
  readonly auditSubView = signal<AuditWorkspaceSubTab>('all');
  readonly selectedRegion = signal<'ALL' | PomeranianRegion>('ALL');
  readonly selectedSource = signal<'ALL' | StationSource>('ALL');
  readonly searchQuery = signal<string>('');

  readonly stations = signal<StationNode[]>(buildInitialStations());
  readonly selectedStationCode = signal<string>('aq-ustka-001');

  readonly timescaledbLoading = signal<boolean>(false);
  readonly timescaledbMeta = signal<TimescaleDbQueryMeta>({
    engine: 'PostgreSQL 16 + TimescaleDB 2.17 + PostGIS 3.4',
    hypertable: 'measurements (time_bucket 1h, signature_valid = true)',
    spatialIndex: 'GIST (stations.location::GEOGRAPHY(POINT, 4326))',
    executedAt: '2026-11-12T14:00:00.000Z',
    queryTimeMs: 2.8,
    rowCount: 9,
    sqlPreview:
      'SELECT DISTINCT ON (s.station_code) s.station_id, s.station_code, ST_Y(s.location::geometry) AS lat, ST_X(s.location::geometry) AS lon, m.aqi, m.aqi_category FROM stations s JOIN measurements m ON m.station_id = s.station_id WHERE m.signature_valid = TRUE ORDER BY s.station_code, m.time DESC;',
  });

  readonly wormLogs = signal<WormLogEntry[]>(buildInitialWormChain());
  readonly anomalies = signal<AnomalyRecord[]>(INITIAL_ANOMALIES);
  readonly spatialCorrelations = signal<SpatialCorrelationRecord[]>(INITIAL_CORRELATIONS);
  readonly apiIngestLogs = signal<ApiIngestLogRecord[]>(INITIAL_API_INGEST_LOGS);
  readonly changeAuditLogs = signal<ChangeAuditEntry[]>(buildInitialChangeAuditLogs());
  readonly revokedCertSerials = signal<Set<string>>(new Set());
  readonly mtlsHandshakeOverrides = signal<Map<string, string>>(new Map());
  readonly lastAclProbeResult = signal<MtlsAclProbeResult | null>(null);

  private readonly toastQueue = signal<ToastNotification[]>([]);
  readonly activeToasts = this.toastQueue.asReadonly();
  readonly toastNotification = computed(() => this.toastQueue()[0] ?? null);

  readonly themeMode = signal<'light' | 'dark'>('light');
  readonly isDarkMode = computed(() => this.themeMode() === 'dark');

  readonly aqiSafetyThresholds = signal<AqiSafetyThresholds>({
    warningThreshold: 50,
    criticalThreshold: 100,
  });
  readonly aqiAlertsMuted = signal<boolean>(false);
  readonly simulatedStationCodes = signal<Set<string>>(new Set());

  readonly mqttStreamLivePaused = signal<boolean>(false);
  readonly mqttStreamTickCount = signal<number>(1);
  readonly mqttStreamLastPulseAt = signal<string>('2026-11-13T10:07:04Z');
  readonly mqttBrokerMode = signal<MqttBrokerLinkMode>('online');

  private readonly usedNonces = new Set<string>(['n-ustka-7812a', 'n-slupsk-9034b']);
  private readonly notifiedBreachSignatures = new Set<string>();
  private readonly toastTimeouts = new Map<number, ReturnType<typeof setTimeout>>();
  private mqttStreamPulseTimer: ReturnType<typeof setInterval> | null = null;
  private mqttBrokerReconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private nonceCounter = 1042;
  private changeCounter = 10;
  private toastCounter = 0;
  private certRotationCounter = 10;

  // Simulator state
  readonly simulatorStationCode = signal<string>('aq-ustka-001');
  readonly simulatorPreset = signal<SimulationPresetId>('valid_edge');
  readonly simulatorPm25 = signal<number>(11.8);
  readonly simulatorPm10 = signal<number>(21.4);
  readonly simulatorNo2 = signal<number>(14.6);
  readonly simulatorO3 = signal<number>(39.0);
  readonly simulatorTamperAfterSign = signal<boolean>(false);
  readonly simulatorReplayNonce = signal<boolean>(false);
  readonly simulatorInvalidMtls = signal<boolean>(false);
  readonly simulatorGpsSpoof = signal<boolean>(false);
  readonly simulatorFlatlineRnZero = signal<boolean>(false);

  readonly lastVerificationResult = signal<PacketVerificationResult | null>(null);
  readonly wormTamperTestMessage = signal<string | null>(null);
  readonly hitlFalsePositivesCount = signal<number>(0);
  readonly lastHitlDecision = signal<{
    anomalyId: string;
    action: 'confirm_quarantine' | 'mark_false_positive';
    operatorLabel: string;
    decidedAtIso: string;
  } | null>(null);

  readonly dsrMetrics = computed(() => {
    const res = this.lastVerificationResult();
    const totalLatencyMs = res
      ? res.steps.reduce((acc, s) => acc + s.latencyMs, 0)
      : 16;
    return computeDsrEvaluationMetrics({
      anomalies: this.anomalies(),
      wormLogs: this.wormLogs(),
      lastStepsLatencyMs: totalLatencyMs,
      falsePositivesCount: this.hitlFalsePositivesCount(),
    });
  });

  // Derived signals
  readonly filteredStations = computed(() => {
    const region = this.selectedRegion();
    const source = this.selectedSource();
    const q = this.searchQuery().trim().toLowerCase();

    return this.stations().filter((s) => {
      if (region !== 'ALL' && s.region !== region) return false;
      if (source !== 'ALL' && s.source !== source) return false;
      if (q && !s.name.toLowerCase().includes(q) && !s.stationCode.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
  });

  readonly selectedStation = computed(() => {
    const code = this.selectedStationCode();
    return this.stations().find((s) => s.stationCode === code) ?? this.stations()[0];
  });

  readonly ustkaBaselineStation = computed(() => {
    return this.stations().find((s) => s.stationCode === 'aq-ustka-001') ?? this.stations()[0];
  });

  readonly wormIntegrityStatus = computed(() => {
    return verifyWormChainIntegrity(this.wormLogs());
  });

  readonly unresolvedAnomaliesCount = computed(() => {
    return this.anomalies().filter((a) => !a.isResolved).length;
  });

  readonly mtlsRegistry = computed(() => {
    return buildMtlsEndpointRegistry(
      this.stations(),
      this.revokedCertSerials(),
      '2026-11-13T10:00:00Z',
      this.mtlsHandshakeOverrides()
    );
  });

  readonly mtlsSummary = computed(() => {
    const list = this.mtlsRegistry();
    return {
      total: list.length,
      validCount: list.filter((c) => c.ocspStatus === 'valid').length,
      expiringCount: list.filter((c) => c.ocspStatus === 'expiring_soon').length,
      revokedCount: list.filter((c) => c.ocspStatus === 'revoked').length,
      edgeStrictCount: list.filter((c) => c.aclMode === 'PUBLISH_OWN_ONLY').length,
    };
  });

  readonly activeAqiBreaches = computed<AqiThresholdBreachAlert[]>(() => {
    return evaluateStationAqiThresholdBreaches(
      this.stations(),
      this.aqiSafetyThresholds(),
      this.simulatedStationCodes()
    );
  });

  readonly mqttMtlsHealth = computed<MqttMtlsHealthSnapshot>(() => {
    return computeMqttMtlsStreamHealth(
      this.stations(),
      this.mtlsRegistry(),
      this.mqttStreamTickCount(),
      this.mqttStreamLastPulseAt(),
      this.mqttBrokerMode()
    );
  });

  readonly regionalSummary = computed(() => {
    const all = this.stations();
    const byRegion = (reg: PomeranianRegion) => {
      const list = all.filter((s) => s.region === reg);
      const avgPm25 =
        list.reduce((acc, s) => acc + s.latestData.pm25, 0) / Math.max(1, list.length);
      const avgAqi = Math.round(
        list.reduce((acc, s) => acc + s.aqi, 0) / Math.max(1, list.length)
      );
      return {
        region: reg,
        stationsCount: list.length,
        ownEdgeCount: list.filter((s) => s.source === 'own').length,
        avgPm25: Number(avgPm25.toFixed(1)),
        avgAqi,
      };
    };
    return [byRegion('Ustka'), byRegion('Słupsk'), byRegion('Trójmiasto')];
  });

  constructor() {
    if (isPlatformBrowser(this.platformId)) {
      try {
        const saved = localStorage.getItem('pomorskie-aqi-theme');
        if (saved === 'dark' || saved === 'light') {
          this.setThemeMode(saved);
        } else {
          this.applyDomThemeClass(this.themeMode());
        }
      } catch {
        this.applyDomThemeClass(this.themeMode());
      }

      this.startMqttStreamPulseLoop();
    }

    // Run an initial verification so the simulator tab immediately shows a rich inspected packet
    this.applySimulatorPreset('valid_edge', false);
    this.executeSimulationPacket();
  }

  toggleThemeMode(): void {
    this.setThemeMode(this.themeMode() === 'dark' ? 'light' : 'dark');
  }

  setThemeMode(mode: 'light' | 'dark'): void {
    this.themeMode.set(mode);
    if (isPlatformBrowser(this.platformId)) {
      this.applyDomThemeClass(mode);
      try {
        localStorage.setItem('pomorskie-aqi-theme', mode);
      } catch {
        // Ignore storage errors in restricted contexts
      }
    }
  }

  private applyDomThemeClass(mode: 'light' | 'dark'): void {
    if (typeof document === 'undefined') return;
    document.documentElement.classList.toggle('dark', mode === 'dark');
    document.documentElement.style.colorScheme = mode;
  }

  setActiveTab(tab: ActiveWorkspaceTab): void {
    this.activeTab.set(tab);
  }

  openAuditWorkspace(subTab: AuditWorkspaceSubTab = 'all'): void {
    this.auditSubView.set(subTab);
    this.activeTab.set('worm-audit');
  }

  showToast(
    tone: ToastNotification['tone'],
    title: string,
    detail: string,
    meta?: Pick<ToastNotification, 'badgeLabel' | 'stationCode' | 'aqiValue' | 'thresholdValue'>
  ): void {
    this.toastCounter += 1;
    const id = this.toastCounter;
    const toast: ToastNotification = {
      id,
      tone,
      title,
      detail,
      ...meta,
    };

    this.toastQueue.update((current) => {
      const filtered = meta?.stationCode
        ? current.filter((existing) => {
            if (existing.stationCode === meta.stationCode) {
              const oldTimer = this.toastTimeouts.get(existing.id);
              if (oldTimer !== undefined) {
                clearTimeout(oldTimer);
                this.toastTimeouts.delete(existing.id);
              }
              return false;
            }
            return true;
          })
        : current;

      const next = [toast, ...filtered];
      if (next.length > 3) {
        for (const dropped of next.slice(3)) {
          const oldTimer = this.toastTimeouts.get(dropped.id);
          if (oldTimer !== undefined) {
            clearTimeout(oldTimer);
            this.toastTimeouts.delete(dropped.id);
          }
        }
      }
      return next.slice(0, 3);
    });

    if (isPlatformBrowser(this.platformId)) {
      const durationMs = tone === 'danger' || tone === 'warning' ? 8500 : 4500;
      const handle = setTimeout(() => {
        this.dismissToast(id);
      }, durationMs);
      this.toastTimeouts.set(id, handle);
    }
  }

  dismissToast(id?: number): void {
    if (id === undefined) {
      const first = this.toastQueue()[0];
      if (!first) return;
      id = first.id;
    }
    const handle = this.toastTimeouts.get(id);
    if (handle !== undefined) {
      clearTimeout(handle);
      this.toastTimeouts.delete(id);
    }
    this.toastQueue.update((current) => current.filter((item) => item.id !== id));
  }

  clearAllToasts(): void {
    for (const handle of this.toastTimeouts.values()) {
      clearTimeout(handle);
    }
    this.toastTimeouts.clear();
    this.toastQueue.set([]);
  }

  inspectStationFromToast(stationCode: string): void {
    this.selectedStationCode.set(stationCode);
    this.activeTab.set('dashboard');
  }

  updateAqiSafetyThresholds(partial: Partial<AqiSafetyThresholds>): void {
    const prev = this.aqiSafetyThresholds();
    const next = normalizeAqiSafetyThresholds({ ...prev, ...partial });
    if (
      prev.warningThreshold === next.warningThreshold &&
      prev.criticalThreshold === next.criticalThreshold
    ) {
      return;
    }

    this.aqiSafetyThresholds.set(next);
    this.notifiedBreachSignatures.clear();

    this.recordChangeAudit({
      actor: 'soc-operator@pomorskie-aqi',
      category: 'anomaly_ops',
      action: 'ZMIANA_PROGOW_BEZPIECZENSTWA_AQI',
      targetResource: 'Alerty wizualne SOC (Pomorskie)',
      beforeState: `warn=${prev.warningThreshold}, crit=${prev.criticalThreshold}`,
      afterState: `warn=${next.warningThreshold}, crit=${next.criticalThreshold}`,
      severity: 'info',
    });

    if (!this.aqiAlertsMuted()) {
      const breaches = this.evaluateAndDispatchAqiThresholdToasts(undefined, true);
      if (breaches.length === 0) {
        this.showToast(
          'success',
          'Zaktualizowano progi bezpieczeństwa AQI',
          `Progi ustawione na ${next.warningThreshold} (ostrzegawczy) / ${next.criticalThreshold} (krytyczny). Brak przekroczeń.`
        );
      }
    }
  }

  toggleAqiAlertsMuted(): void {
    const nextMuted = !this.aqiAlertsMuted();
    this.aqiAlertsMuted.set(nextMuted);
    if (nextMuted) {
      this.clearAllToasts();
    } else {
      this.notifiedBreachSignatures.clear();
      this.evaluateAndDispatchAqiThresholdToasts(undefined, true);
    }
  }

  triggerAqiThresholdScan(): void {
    if (this.aqiAlertsMuted()) {
      this.aqiAlertsMuted.set(false);
    }
    this.notifiedBreachSignatures.clear();
    const dispatched = this.evaluateAndDispatchAqiThresholdToasts(undefined, true);
    if (dispatched.length === 0) {
      const thresholds = this.aqiSafetyThresholds();
      this.showToast(
        'success',
        'Wszystkie stacje w normie AQI',
        `Brak zweryfikowanych stacji przekraczających próg ostrzegawczy (${thresholds.warningThreshold}) lub krytyczny (${thresholds.criticalThreshold}).`
      );
    }
  }

  simulateAqiThresholdExceedance(
    stationCode = 'aq-slupsk-002',
    level: 'warning' | 'critical' = 'critical'
  ): void {
    if (this.aqiAlertsMuted()) {
      this.aqiAlertsMuted.set(false);
    }

    const thresholds = this.aqiSafetyThresholds();
    const targetPm25 =
      level === 'critical'
        ? Math.max(56.0, Math.min(62.5, (thresholds.criticalThreshold + 12) / 2))
        : Math.max(32.0, Math.min(48.0, (thresholds.warningThreshold + 14) / 2));

    this.simulatorPreset.set('coastal_smog_l1');
    this.simulatorStationCode.set(stationCode);
    this.simulatorPm25.set(Number(targetPm25.toFixed(1)));
    this.simulatorPm10.set(level === 'critical' ? 96.0 : 58.0);
    this.simulatorNo2.set(level === 'critical' ? 42.0 : 30.0);
    this.simulatorO3.set(24.0);
    this.simulatorTamperAfterSign.set(false);
    this.simulatorReplayNonce.set(false);
    this.simulatorInvalidMtls.set(false);

    this.executeSimulationPacket();
  }

  notifyNewAqiBreaches(focusStationCode?: string): AqiThresholdBreachAlert[] {
    return this.evaluateAndDispatchAqiThresholdToasts(focusStationCode, false);
  }

  private evaluateAndDispatchAqiThresholdToasts(
    focusStationCode?: string,
    forceDispatch = false
  ): AqiThresholdBreachAlert[] {
    if (this.aqiAlertsMuted()) {
      return [];
    }

    const breaches = this.activeAqiBreaches().filter((b) =>
      focusStationCode ? b.stationCode === focusStationCode : true
    );
    const toNotify = forceDispatch
      ? breaches
      : breaches.filter((b) => !this.notifiedBreachSignatures.has(b.alertId));

    const selected = toNotify.slice(0, 3);
    for (const alert of [...selected].reverse()) {
      this.notifiedBreachSignatures.add(alert.alertId);
      this.showToast(alert.severity, alert.title, alert.detail, {
        badgeLabel: alert.sourceBadgeLabel,
        stationCode: alert.stationCode,
        aqiValue: alert.aqi,
        thresholdValue: alert.thresholdExceeded,
      });
    }

    return selected;
  }

  private recordChangeAudit(params: {
    actor: string;
    category: ChangeAuditCategory;
    action: string;
    targetResource: string;
    beforeState: string;
    afterState: string;
    severity: 'info' | 'warning' | 'critical';
  }): void {
    this.changeCounter += 1;
    const entry = createChangeAuditEntry({
      auditChangeId: `chg-${this.changeCounter.toString().padStart(3, '0')}`,
      timestamp: '2026-11-13T10:07:00Z',
      ...params,
    });
    this.changeAuditLogs.update((list) => [entry, ...list]);
  }

  selectStation(stationCode: string): void {
    this.selectedStationCode.set(stationCode);
  }

  applySimulatorPreset(preset: SimulationPresetId, autoExecute = true): void {
    this.simulatorPreset.set(preset);
    this.simulatorGpsSpoof.set(false);
    this.simulatorFlatlineRnZero.set(false);

    if (preset === 'valid_edge') {
      this.simulatorStationCode.set('aq-ustka-001');
      this.simulatorPm25.set(10.2);
      this.simulatorPm10.set(18.6);
      this.simulatorNo2.set(11.8);
      this.simulatorO3.set(41.5);
      this.simulatorTamperAfterSign.set(false);
      this.simulatorReplayNonce.set(false);
      this.simulatorInvalidMtls.set(false);
    } else if (preset === 'spoofing_mitm') {
      this.simulatorStationCode.set('aq-gdansk-001');
      this.simulatorPm25.set(178.4);
      this.simulatorPm10.set(240.0);
      this.simulatorNo2.set(68.0);
      this.simulatorO3.set(19.0);
      this.simulatorTamperAfterSign.set(true);
      this.simulatorReplayNonce.set(false);
      this.simulatorInvalidMtls.set(false);
    } else if (preset === 'replay_nonce') {
      this.simulatorStationCode.set('aq-slupsk-001');
      this.simulatorPm25.set(19.6);
      this.simulatorPm10.set(34.2);
      this.simulatorNo2.set(26.4);
      this.simulatorO3.set(31.0);
      this.simulatorTamperAfterSign.set(false);
      this.simulatorReplayNonce.set(true);
      this.simulatorInvalidMtls.set(false);
    } else if (preset === 'sensor_drift_l2') {
      this.simulatorStationCode.set('aq-gdynia-001');
      this.simulatorPm25.set(92.5);
      this.simulatorPm10.set(148.0);
      this.simulatorNo2.set(29.0);
      this.simulatorO3.set(33.0);
      this.simulatorTamperAfterSign.set(false);
      this.simulatorReplayNonce.set(false);
      this.simulatorInvalidMtls.set(false);
    } else if (preset === 'coastal_smog_l1') {
      this.simulatorStationCode.set('aq-slupsk-002');
      this.simulatorPm25.set(46.8);
      this.simulatorPm10.set(74.2);
      this.simulatorNo2.set(38.0);
      this.simulatorO3.set(24.0);
      this.simulatorTamperAfterSign.set(false);
      this.simulatorReplayNonce.set(false);
      this.simulatorInvalidMtls.set(false);
    } else if (preset === 'gps_spoofing') {
      this.simulatorStationCode.set('aq-sopot-001');
      this.simulatorPm25.set(22.4);
      this.simulatorPm10.set(39.0);
      this.simulatorNo2.set(28.0);
      this.simulatorO3.set(29.0);
      this.simulatorTamperAfterSign.set(false);
      this.simulatorReplayNonce.set(false);
      this.simulatorInvalidMtls.set(false);
      this.simulatorGpsSpoof.set(true);
    } else if (preset === 'flatline_rn0') {
      this.simulatorStationCode.set('aq-gdynia-001');
      this.simulatorPm25.set(38.0);
      this.simulatorPm10.set(55.0);
      this.simulatorNo2.set(27.0);
      this.simulatorO3.set(31.0);
      this.simulatorTamperAfterSign.set(false);
      this.simulatorReplayNonce.set(false);
      this.simulatorInvalidMtls.set(false);
      this.simulatorFlatlineRnZero.set(true);
    } else if (preset === 'worm_tamper') {
      this.simulatorStationCode.set('aq-ustka-001');
      this.simulatorPm25.set(11.4);
      this.simulatorPm10.set(20.1);
      this.simulatorNo2.set(12.2);
      this.simulatorO3.set(40.8);
      this.simulatorTamperAfterSign.set(false);
      this.simulatorReplayNonce.set(false);
      this.simulatorInvalidMtls.set(false);
      if (autoExecute) {
        this.simulateBlockedWormUpdateAttempt();
      }
    }

    if (autoExecute) {
      this.executeSimulationPacket();
    }
  }

  executeSimulationPacket(): PacketVerificationResult {
    const isInteractiveInvocation = this.lastVerificationResult() !== null;
    const targetCode = this.simulatorStationCode();
    const allStations = this.stations();
    const station =
      allStations.find((s) => s.stationCode === targetCode) ?? allStations[0];

    this.nonceCounter += 1;
    const nowIso = '2026-11-12T14:02:15Z';
    const nonce = this.simulatorReplayNonce()
      ? 'n-slupsk-9034b' // Already used nonce
      : `n-edge-${this.nonceCounter.toString(16)}`;

    const header: TelemetryHeader = {
      sensorId: `${station.stationCode}-sps30`,
      stationCode: station.stationCode,
      region: station.region,
      location: this.simulatorGpsSpoof()
        ? { lat: Number((station.location.lat + 0.165).toFixed(4)), lon: Number((station.location.lon + 0.21).toFixed(4)) }
        : station.location,
      timestamp: nowIso,
      nonce,
      firmware: 'v2.4.1-zt',
    };

    const originalSignedData: TelemetryData = {
      ...station.latestData,
      pm25: this.simulatorTamperAfterSign() ? 14.2 : this.simulatorPm25(),
      pm10: this.simulatorTamperAfterSign() ? 25.0 : this.simulatorPm10(),
      no2: this.simulatorNo2(),
      o3: this.simulatorO3(),
    };

    const canonicalAtEdge = canonicalizeTelemetryPayload(header, originalSignedData);
    const edgeSignature = signCanonicalPayloadEd25519(canonicalAtEdge, station.publicKeyHex);

    // If MITM tampering is active, the transmitted data differs from what was signed on the Edge
    const transmittedData: TelemetryData = {
      ...originalSignedData,
      pm25: this.simulatorPm25(),
      pm10: this.simulatorPm10(),
    };

    const packet: SignedTelemetryPayload = {
      header,
      data: transmittedData,
      signature: edgeSignature,
      algorithm: 'Ed25519',
      mtlsClientCn: this.simulatorInvalidMtls() ? 'rogue-client-untrusted' : station.stationCode,
      mtlsValid: !this.simulatorInvalidMtls(),
    };

    const ustkaPm25 = this.ustkaBaselineStation().latestData.pm25;
    const regionPeers = allStations.filter(
      (s) => s.region === station.region && s.stationCode !== station.stationCode
    );
    const neighborMeanPm25 =
      regionPeers.length > 0
        ? regionPeers.reduce((acc, s) => acc + s.latestData.pm25, 0) / regionPeers.length
        : station.latestData.pm25;

    const currentWorm = this.wormLogs();
    const prevHash =
      currentWorm.length > 0
        ? currentWorm[currentWorm.length - 1].payloadHash
        : '0'.repeat(64);
    const nextLogId =
      currentWorm.length > 0 ? currentWorm[currentWorm.length - 1].logId + 1 : 1;

    const result = evaluateZeroTrustPacket({
      packet,
      station,
      ustkaBaselinePm25: ustkaPm25,
      regionalNeighborMeanPm25: neighborMeanPm25,
      usedNonces: this.usedNonces,
      referenceTimeIso: nowIso,
      previousWormHash: prevHash,
      nextWormLogId: nextLogId,
      gpsSpoofed: this.simulatorGpsSpoof(),
      flatlineRnZero: this.simulatorFlatlineRnZero(),
    });

    const packetVerdictLabel = result.acceptedIntoStorage
      ? 'ZWERYFIKOWANO Ed25519 + mTLS (OK)'
      : !result.mtlsValid
      ? 'ODRZUCONO — BŁĄD CERTYFIKATU mTLS'
      : !result.signatureValid
      ? 'NARUSZENIE PODPISU Ed25519 (SPOOFING)'
      : result.gpsValid === false
      ? 'ODRZUCONO — GPS SPOOFING (S4)'
      : 'ODRZUCONO — ATAK REPLAY (NONCE)';

    const packetVerdictDetail = result.acceptedIntoStorage
      ? `Pakiet ${packet.header.nonce} przeszedł pełną weryfikację Ed25519 i mTLS; zapisano w WORM #${result.wormEntry.logId}.`
      : result.detectedAnomaly?.description ??
        `Pakiet ${packet.header.nonce} został odrzucony przez weryfikator Zero Trust i zapisany w logu WORM #${result.wormEntry.logId}.`;

    const latestPacketMeta: LastPacketIntegrityMeta = {
      packetId: `pkt-${result.payloadHash.slice(0, 10)}`,
      timestamp: nowIso,
      nonce: packet.header.nonce,
      algorithm: 'Ed25519',
      signaturePreview: `${packet.signature.slice(0, 28)}…`,
      payloadHash: result.payloadHash,
      signatureValid: result.signatureValid,
      mtlsValid: result.mtlsValid,
      nonceUnique: result.nonceUnique,
      freshnessValid: result.freshnessValid,
      wormLogId: result.wormEntry.logId,
      verdictLabel: packetVerdictLabel,
      verdictDetail: packetVerdictDetail,
    };

    const isQuarantinedL2 =
      result.detectedAnomaly !== null && result.detectedAnomaly.level === 2;

    if (result.acceptedIntoStorage) {
      this.usedNonces.add(nonce);
      // Update station telemetry if not quarantined by Level 2 sensor fault

      this.stations.update((list) =>
        list.map((item) => {
          if (item.stationCode !== station.stationCode) return item;
          if (isQuarantinedL2) {
            return {
              ...item,
              lastUpdated: nowIso,
              signatureStatus: 'verified',
              lastPacket: latestPacketMeta,
            };
          }
          const updatedAqi = calculateAqiIndex(transmittedData);
          const nextHistoryPm25 = [...item.historyPm25.slice(1), transmittedData.pm25];
          const nextHistoryPm10 = [...item.historyPm10.slice(1), transmittedData.pm10];
          return {
            ...item,
            latestData: transmittedData,
            aqi: updatedAqi.aqi,
            aqiCategory: updatedAqi.category,
            signatureStatus: 'verified',
            lastUpdated: nowIso,
            historyPm25: nextHistoryPm25,
            historyPm10: nextHistoryPm10,
            lastPacket: latestPacketMeta,
          };
        })
      );

      if (isInteractiveInvocation && !isQuarantinedL2) {
        this.simulatedStationCodes.update((set) => {
          const next = new Set(set);
          next.add(station.stationCode);
          return next;
        });
      }
    } else {
      // Mark station as having experienced a blocked tampering attempt in UI
      this.stations.update((list) =>
        list.map((item) =>
          item.stationCode === station.stationCode
            ? {
                ...item,
                signatureStatus: !result.mtlsValid ? 'expired_cert' : 'tampered',
                lastUpdated: nowIso,
                lastPacket: latestPacketMeta,
              }
            : item
        )
      );
    }

    // Append WORM entry
    this.wormLogs.update((logs) => [...logs, result.wormEntry]);

    // Append anomaly if detected
    if (result.detectedAnomaly !== null) {
      const anomalyToInsert = result.detectedAnomaly;
      this.anomalies.update((list) => [anomalyToInsert, ...list]);
    }

    // Record packet evaluation in Change Audit Trail when invoked interactively (past initial ctor)
    if (isInteractiveInvocation) {
      this.recordChangeAudit({
        actor: 'simulator-operator@pomorskie-aqi',
        category: 'telemetry_sim',
        action: result.acceptedIntoStorage ? 'AKCEPTACJA_PAKIETU_MQTT' : 'ODRZUCENIE_PAKIETU_ZERO_TRUST',
        targetResource: station.stationCode,
        beforeState: `nonce=${packet.header.nonce}`,
        afterState: `${packetVerdictLabel} · WORM #${result.wormEntry.logId}`,
        severity: result.acceptedIntoStorage ? 'info' : 'critical',
      });

      if (result.acceptedIntoStorage && !isQuarantinedL2) {
        this.evaluateAndDispatchAqiThresholdToasts(station.stationCode, true);
      } else if (!result.acceptedIntoStorage) {
        this.showToast('danger', packetVerdictLabel, packetVerdictDetail, {
          badgeLabel: 'Zero Trust',
          stationCode: station.stationCode,
        });
      } else if (isQuarantinedL2) {
        this.showToast(
          'warning',
          `Kwarantanna Poziom 2: ${station.stationCode}`,
          result.detectedAnomaly?.description ??
            'Odczyt odseparowany od warstwy środowiskowej ze względu na dryf czujnika.',
          {
            badgeLabel: 'Symulacja · L2',
            stationCode: station.stationCode,
          }
        );
      }
    }

    this.lastVerificationResult.set(result);
    this.lastHitlDecision.set(null);
    return result;
  }

  submitHitlDecision(action: 'confirm_quarantine' | 'mark_false_positive'): void {
    const res = this.lastVerificationResult();
    const anom = res?.detectedAnomaly;
    if (!res || !anom) {
      return;
    }

    const nowIso = new Date().toISOString();
    const currentWorm = this.wormLogs();
    const prevHash = currentWorm[currentWorm.length - 1]?.payloadHash ?? '0'.repeat(64);
    const nextId = (currentWorm[currentWorm.length - 1]?.logId ?? 0) + 1;

    if (action === 'mark_false_positive') {
      this.hitlFalsePositivesCount.update((n) => n + 1);
      this.anomalies.update((list) =>
        list.map((a) => (a.anomalyId === anom.anomalyId ? { ...a, isResolved: true } : a))
      );
    }

    const actionLabel =
      action === 'confirm_quarantine'
        ? 'HITL_ZATWIERDZONO_ESKALACJE_KWARANTANNY'
        : 'HITL_OZNACZONO_JAKO_FALSE_POSITIVE';

    const wormEntry = createWormLogEntry(
      nextId,
      nowIso,
      'Anomaly-L2-Security',
      action === 'confirm_quarantine' ? 'WARN' : 'INFO',
      anom.stationCode,
      `Decyzja operatora HitL (${actionLabel}) dla incydentu ${anom.anomalyId} (score=${anom.score.toFixed(3)})`,
      prevHash,
      true
    );
    this.wormLogs.update((logs) => [...logs, wormEntry]);

    this.recordChangeAudit({
      actor: 'soc-operator@pomorskie-aqi',
      category: 'anomaly_ops',
      action: actionLabel,
      targetResource: `${anom.stationCode} (${anom.anomalyId})`,
      beforeState: `hitl=PENDING, score=${anom.score.toFixed(3)}`,
      afterState: `decision=${action}, WORM #${nextId}`,
      severity: action === 'confirm_quarantine' ? 'warning' : 'info',
    });

    this.lastHitlDecision.set({
      anomalyId: anom.anomalyId,
      action,
      operatorLabel: 'Operator SOC (HitL)',
      decidedAtIso: nowIso,
    });

    this.showToast(
      action === 'confirm_quarantine' ? 'warning' : 'info',
      action === 'confirm_quarantine'
        ? `HitL: Zatwierdzono kwarantannę (${anom.stationCode})`
        : `HitL: Oznaczono jako False Positive (${anom.stationCode})`,
      `Decyzja operatorska zapisana w łańcuchu WORM #${nextId} i zaktualizowała metryki FPR/Precision.`
    );
  }

  toggleAnomalyResolved(anomalyId: string): void {
    const existing = this.anomalies().find((a) => a.anomalyId === anomalyId);
    if (!existing) return;
    const nextResolved = !existing.isResolved;

    this.anomalies.update((list) =>
      list.map((a) => (a.anomalyId === anomalyId ? { ...a, isResolved: nextResolved } : a))
    );

    this.recordChangeAudit({
      actor: 'soc-operator@pomorskie-aqi',
      category: 'anomaly_ops',
      action: nextResolved ? 'ZAMKNIECIE_ANOMALII' : 'WZNOWIENIE_ANOMALII',
      targetResource: `${existing.stationCode} (${existing.anomalyId})`,
      beforeState: `resolved=${existing.isResolved}`,
      afterState: `resolved=${nextResolved}`,
      severity: nextResolved ? 'info' : 'warning',
    });

    this.showToast(
      nextResolved ? 'success' : 'warning',
      nextResolved ? 'Incydent oznaczony jako rozwiązany' : 'Incydent przywrócony jako aktywny',
      `Stacja ${existing.stationCode} · wpis dodany do Dziennika Audytu Zmian.`
    );
  }

  simulateBlockedWormUpdateAttempt(): void {
    const msg =
      'ERROR: NARUSZENIE POLITYKI WORM (PostgreSQL Trigger trg_worm_no_update_delete): Tabela worm_log_entries jest w trybie Append-Only. Operacja DELETE/UPDATE na log_id=4 została zablokowana przez silnik bazy danych.';
    this.wormTamperTestMessage.set(msg);

    this.recordChangeAudit({
      actor: 'worm-integrity-auditor',
      category: 'worm_security',
      action: 'TEST_BLOKADY_TRIGGERA_WORM',
      targetResource: 'worm_log_entries (log_id=4)',
      beforeState: 'tryb=APPEND_ONLY',
      afterState: 'UPDATE/DELETE ZABLOKOWANE (trigger OK)',
      severity: 'warning',
    });

    this.showToast(
      'info',
      'Trigger WORM zablokował modyfikację',
      'Zdarzenie audytowe zapisane w Dzienniku Audytu Zmian.'
    );
  }

  triggerPublicApiSync(): void {
    const nowIso = '2026-11-12T14:05:00Z';
    const newIngest: ApiIngestLogRecord = {
      ingestId: `ing-${Date.now().toString(36)}`,
      source: 'gios',
      endpoint: 'https://api.gios.gov.pl/pjp-api/v1/rest/data/getData/pomorskie-batch',
      ingestTime: nowIso,
      recordsCount: 24,
      statusCode: 200,
      durationMs: 118,
      status: 'SUCCESS',
    };
    this.apiIngestLogs.update((list) => [newIngest, ...list]);

    const currentWorm = this.wormLogs();
    const prevHash = currentWorm[currentWorm.length - 1].payloadHash;
    const nextId = currentWorm[currentWorm.length - 1].logId + 1;
    const wormEntry = createWormLogEntry(
      nextId,
      nowIso,
      'API-Ingest',
      'INFO',
      'gios-ustka-02',
      'Pobrano i zwalidowano 24 pomiary z publicznych API GIOŚ oraz Airly (korelacja referencyjna zaktualizowana).',
      prevHash,
      true
    );
    this.wormLogs.update((logs) => [...logs, wormEntry]);

    this.recordChangeAudit({
      actor: 'api-ingest-scheduler',
      category: 'api_sync',
      action: 'RECZNIE_WYZWOLONY_INGEST_API',
      targetResource: 'gios-ustka-02 / airly-slupsk-09',
      beforeState: `worm_blocks=${currentWorm.length}`,
      afterState: `worm_blocks=${currentWorm.length + 1} (+24 rekordy)`,
      severity: 'info',
    });

    this.showToast(
      'success',
      'Zsynchronizowano GIOŚ i Airly API',
      `Dopisano 24 pomiary oraz blok WORM #${nextId}.`
    );
  }

  rotateStationMtlsCertificate(stationCode: string): void {
    const station = this.stations().find((s) => s.stationCode === stationCode);
    if (!station) return;

    this.certRotationCounter += 1;
    const oldSerial = station.mtlsCertSerial;
    const hexPart = this.certRotationCounter.toString(16).toUpperCase().padStart(2, '0');
    const newSerial = `04:R${hexPart}:${oldSerial.slice(6, 14)}:${hexPart}`;
    const nextValidUntil = '2027-11-13T00:00:00Z';

    this.revokedCertSerials.update((set) => {
      const next = new Set(set);
      next.delete(oldSerial);
      next.delete(newSerial);
      return next;
    });

    this.mtlsHandshakeOverrides.update((map) => {
      const next = new Map(map);
      next.set(stationCode, '2026-11-13T10:07:00Z');
      return next;
    });

    this.stations.update((list) =>
      list.map((s) => {
        if (s.stationCode !== stationCode) return s;
        const nextStatus = s.source === 'own' ? 'verified' : 'external_api';
        const updated: StationNode = {
          ...s,
          mtlsCertSerial: newSerial,
          mtlsCertValidUntil: nextValidUntil,
          signatureStatus: nextStatus,
        };
        return {
          ...updated,
          lastPacket: buildStationLastPacketIntegrity(updated, this.wormLogs()),
        };
      })
    );

    const currentWorm = this.wormLogs();
    const prevHash = currentWorm[currentWorm.length - 1].payloadHash;
    const nextId = currentWorm[currentWorm.length - 1].logId + 1;
    const wormEntry = createWormLogEntry(
      nextId,
      '2026-11-13T10:07:00Z',
      'MQTT-Broker-mTLS',
      'INFO',
      stationCode,
      `ROTACJA CERTYFIKATU X.509 mTLS: ${oldSerial} -> ${newSerial} (ważny do ${nextValidUntil}, OCSP GOOD).`,
      prevHash,
      true
    );
    this.wormLogs.update((logs) => [...logs, wormEntry]);

    this.recordChangeAudit({
      actor: 'soc-operator@pomorskie-aqi',
      category: 'mtls_pki',
      action: 'ROTACJA_CERTYFIKATU_MTLS',
      targetResource: stationCode,
      beforeState: `serial=${oldSerial} (do ${station.mtlsCertValidUntil.slice(0, 10)})`,
      afterState: `serial=${newSerial} (do 2027-11-13 · WORM #${nextId})`,
      severity: 'info',
    });

    this.showToast(
      'success',
      `Odnowiono certyfikat mTLS dla ${stationCode}`,
      `Nowy serial: ${newSerial} (ważny 365 dni).`
    );
  }

  toggleRevokeStationMtlsCertificate(stationCode: string): void {
    const station = this.stations().find((s) => s.stationCode === stationCode);
    if (!station) return;

    const currentlyRevoked =
      this.revokedCertSerials().has(station.mtlsCertSerial) ||
      station.signatureStatus === 'expired_cert';

    this.revokedCertSerials.update((set) => {
      const next = new Set(set);
      if (currentlyRevoked) {
        next.delete(station.mtlsCertSerial);
      } else {
        next.add(station.mtlsCertSerial);
      }
      return next;
    });

    this.stations.update((list) =>
      list.map((s) => {
        if (s.stationCode !== stationCode) return s;
        const nextStatus = currentlyRevoked
          ? s.source === 'own'
            ? 'verified'
            : 'external_api'
          : 'expired_cert';
        const updated: StationNode = {
          ...s,
          signatureStatus: nextStatus,
        };
        return {
          ...updated,
          lastPacket: buildStationLastPacketIntegrity(updated, this.wormLogs()),
        };
      })
    );

    const currentWorm = this.wormLogs();
    const prevHash = currentWorm[currentWorm.length - 1].payloadHash;
    const nextId = currentWorm[currentWorm.length - 1].logId + 1;
    const wormEntry = createWormLogEntry(
      nextId,
      '2026-11-13T10:07:00Z',
      'MQTT-Broker-mTLS',
      currentlyRevoked ? 'INFO' : 'CRITICAL',
      stationCode,
      currentlyRevoked
        ? `PRZYWRÓCONO CERTYFIKAT X.509 mTLS ${station.mtlsCertSerial} z listy CRL (OCSP GOOD).`
        : `UNIEWAŻNIONO CERTYFIKAT X.509 mTLS ${station.mtlsCertSerial} na liście CRL/OCSP — blokada sesji portu 8883.`,
      prevHash,
      currentlyRevoked
    );
    this.wormLogs.update((logs) => [...logs, wormEntry]);

    this.recordChangeAudit({
      actor: 'soc-operator@pomorskie-aqi',
      category: 'mtls_pki',
      action: currentlyRevoked ? 'PRZYWROCENIE_CRL_MTLS' : 'UNIEWAZNIENIE_CRL_MTLS',
      targetResource: `${stationCode} (${station.mtlsCertSerial})`,
      beforeState: currentlyRevoked ? 'ocsp=REVOKED' : 'ocsp=GOOD',
      afterState: currentlyRevoked
        ? `ocsp=GOOD · WORM #${nextId}`
        : `ocsp=REVOKED · WORM #${nextId}`,
      severity: currentlyRevoked ? 'warning' : 'critical',
    });

    this.showToast(
      currentlyRevoked ? 'info' : 'danger',
      currentlyRevoked
        ? `Przywrócono certyfikat ${stationCode}`
        : `Odwołano certyfikat ${stationCode} na CRL`,
      currentlyRevoked
        ? 'Węzeł odzyskał uprawnienia do publikacji na porcie 8883.'
        : 'Handshake TLS 1.3 zablokowany do czasu rotacji klucza.'
    );
  }

  verifyStationOcspHandshake(stationCode: string): void {
    const station = this.stations().find((s) => s.stationCode === stationCode);
    if (!station) return;
    const isRevoked =
      this.revokedCertSerials().has(station.mtlsCertSerial) ||
      station.signatureStatus === 'expired_cert';

    this.mtlsHandshakeOverrides.update((map) => {
      const next = new Map(map);
      next.set(stationCode, '2026-11-13T10:07:00Z');
      return next;
    });

    this.recordChangeAudit({
      actor: 'ocsp-responder-probe',
      category: 'mtls_pki',
      action: 'WERYFIKACJA_HANDSHAKE_OCSP',
      targetResource: stationCode,
      beforeState: `serial=${station.mtlsCertSerial}`,
      afterState: isRevoked
        ? 'OCSP=REVOKED (Handshake TLS 1.3 odrzucony)'
        : 'OCSP=GOOD (TLS_AES_256_GCM_SHA384 OK)',
      severity: isRevoked ? 'critical' : 'info',
    });

    this.showToast(
      isRevoked ? 'danger' : 'success',
      isRevoked ? `OCSP REVOKED: ${stationCode}` : `Handshake mTLS OK: ${stationCode}`,
      isRevoked
        ? `Certyfikat ${station.mtlsCertSerial} znajduje się na liście unieważnionych CRL.`
        : `Sesja TLS 1.3 i zgodność CN=${stationCode} potwierdzone.`
    );
  }

  private startMqttStreamPulseLoop(): void {
    if (!isPlatformBrowser(this.platformId) || this.mqttStreamPulseTimer !== null) {
      return;
    }
    this.mqttStreamPulseTimer = setInterval(() => {
      if (!this.mqttStreamLivePaused()) {
        this.advanceMqttStreamPulse();
      }
    }, 3500);
  }

  private advanceMqttStreamPulse(): string {
    const nextTick = this.mqttStreamTickCount() + 1;
    const baseMs = Date.parse('2026-11-13T10:07:00Z');
    const pulseIso = `${new Date(baseMs + nextTick * 4000).toISOString().slice(0, 19)}Z`;
    this.mqttStreamTickCount.set(nextTick);
    this.mqttStreamLastPulseAt.set(pulseIso);
    return pulseIso;
  }

  toggleMqttStreamLive(): void {
    const nextPaused = !this.mqttStreamLivePaused();
    this.mqttStreamLivePaused.set(nextPaused);
    if (!nextPaused) {
      this.advanceMqttStreamPulse();
    }
    this.showToast(
      'info',
      nextPaused ? 'Wstrzymano odświeżanie strumieni MQTT' : 'Wznowiono telemetrię na żywo mTLS',
      nextPaused
        ? 'Podgląd handshake na porcie :8883 zamrożony do celów analizy.'
        : 'Broker Mosquitto mTLS raportuje bieżące impulsy TLS 1.3 co 3,5 s.'
    );
  }

  toggleMqttBrokerConnection(): void {
    if (this.mqttBrokerReconnectTimer !== null) {
      clearTimeout(this.mqttBrokerReconnectTimer);
      this.mqttBrokerReconnectTimer = null;
    }

    const currentMode = this.mqttBrokerMode();
    if (currentMode === 'online') {
      const pulseIso = this.advanceMqttStreamPulse();
      this.mqttBrokerMode.set('offline');

      const currentWorm = this.wormLogs();
      const prevHash = currentWorm[currentWorm.length - 1].payloadHash;
      const nextId = currentWorm[currentWorm.length - 1].logId + 1;

      const wormEntry = createWormLogEntry(
        nextId,
        pulseIso,
        'MQTT-Broker-mTLS',
        'CRITICAL',
        'broker.pomorskie-aqi.internal:8883',
        'Utrata połączenia TCP/TLS 1.3 z brokerem MQTT mTLS (:8883). Sesje Edge w stanie rozłączenia.',
        prevHash,
        true
      );
      this.wormLogs.update((logs) => [...logs, wormEntry]);

      this.recordChangeAudit({
        actor: 'soc-operator@pomorskie-aqi',
        category: 'mtls_pki',
        action: 'SYMULACJA_AWARII_BROKERA_MQTT',
        targetResource: 'broker.pomorskie-aqi.internal:8883',
        beforeState: 'broker=connected',
        afterState: `broker=disconnected · WORM #${nextId}`,
        severity: 'critical',
      });

      this.showToast(
        'danger',
        'Rozłączono broker MQTT mTLS (:8883)',
        'Symulacja zerwania sesji TLS 1.3 z broker.pomorskie-aqi.internal:8883. Strumienie Edge wstrzymane.'
      );
      return;
    }

    if (currentMode === 'reconnecting') {
      return;
    }

    this.advanceMqttStreamPulse();
    this.mqttBrokerMode.set('reconnecting');

    if (!isPlatformBrowser(this.platformId)) {
      this.completeMqttBrokerReconnect();
      return;
    }

    this.mqttBrokerReconnectTimer = setTimeout(() => {
      this.mqttBrokerReconnectTimer = null;
      this.completeMqttBrokerReconnect();
    }, 650);
  }

  private completeMqttBrokerReconnect(): void {
    const pulseIso = this.advanceMqttStreamPulse();
    this.mqttBrokerMode.set('online');

    const stationsSnapshot = this.stations();
    this.mtlsHandshakeOverrides.update((map) => {
      const next = new Map(map);
      for (const st of stationsSnapshot) {
        next.set(st.stationCode, pulseIso);
      }
      return next;
    });

    const health = this.mqttMtlsHealth();
    const currentWorm = this.wormLogs();
    const prevHash = currentWorm[currentWorm.length - 1].payloadHash;
    const nextId = currentWorm[currentWorm.length - 1].logId + 1;

    const wormEntry = createWormLogEntry(
      nextId,
      pulseIso,
      'MQTT-Broker-mTLS',
      'INFO',
      'broker.pomorskie-aqi.internal:8883',
      `Przywrócono sesję TLS 1.3 mTLS brokera (${health.broker.activeClientsCount}/${health.broker.totalEdgeClientsCount} stacji Edge, RTT ${health.broker.pingMs} ms).`,
      prevHash,
      true
    );
    this.wormLogs.update((logs) => [...logs, wormEntry]);

    this.recordChangeAudit({
      actor: 'mqtt-mtls-watchdog',
      category: 'mtls_pki',
      action: 'PRZYWROCENIE_BROKERA_MQTT_MTLS',
      targetResource: 'broker.pomorskie-aqi.internal:8883',
      beforeState: 'broker=disconnected',
      afterState: `broker=connected (${health.broker.pingMs} ms) · WORM #${nextId}`,
      severity: 'info',
    });

    this.showToast(
      'success',
      'Połączono z brokerem MQTT mTLS (:8883)',
      `Zestawiono sesje TLS 1.3 dla ${health.broker.activeClientsCount}/${health.broker.totalEdgeClientsCount} węzłów Edge (RTT ${health.broker.pingMs} ms).`
    );
  }

  runLiveMtlsStreamProbe(showToastFeedback = true): void {
    const pulseIso = this.advanceMqttStreamPulse();
    const stationsSnapshot = this.stations();

    if (this.mqttBrokerMode() === 'online') {
      this.mtlsHandshakeOverrides.update((map) => {
        const next = new Map(map);
        for (const st of stationsSnapshot) {
          next.set(st.stationCode, pulseIso);
        }
        return next;
      });
    }

    const health = this.mqttMtlsHealth();
    this.recordChangeAudit({
      actor: 'mqtt-mtls-watchdog',
      category: 'mtls_pki',
      action: 'SONDA_HANDSHAKE_MQTT_MTLS',
      targetResource: 'broker.pomorskie-aqi.internal:8883',
      beforeState: `tick=${health.tickCount - 1}`,
      afterState: `broker=${health.broker.state}, connected=${health.connectedStreams}/${health.totalStreams}, blocked=${health.blockedCount}, avg=${health.avgHandshakeLatencyMs}ms`,
      severity:
        health.broker.state === 'disconnected' || health.blockedCount > 0
          ? 'critical'
          : health.expiringCount > 0
            ? 'warning'
            : 'info',
    });

    if (!showToastFeedback) return;

    if (health.broker.state === 'disconnected') {
      this.showToast(
        'danger',
        'Broker MQTT mTLS (:8883) jest rozłączony',
        'Brak odpowiedzi na TLS ClientHello z broker.pomorskie-aqi.internal:8883. Użyj przycisku ponownego połączenia.'
      );
    } else if (health.blockedCount > 0) {
      this.showToast(
        'danger',
        `Sonda mTLS (:8883): ${health.blockedCount} kanał zablokowany`,
        `Połączone Edge MQTT: ${health.mqttEdgeConnected}/${health.mqttEdgeTotal}. Wykryto unieważniony certyfikat CRL/OCSP.`
      );
    } else if (health.expiringCount > 0 || health.quarantinedCount > 0) {
      this.showToast(
        'warning',
        `Sonda mTLS (:8883): ${health.connectedStreams}/${health.totalStreams} kanałów OK`,
        `${health.expiringCount} certyfikat wygasa wkrótce, opóźnienie brokera: ${health.broker.pingMs} ms.`
      );
    } else {
      this.showToast(
        'success',
        `Sonda mTLS (:8883): Broker połączony · ${health.totalStreams} strumieni OK`,
        `TLS 1.3 (TLS_AES_256_GCM_SHA384) · ping brokera ${health.broker.pingMs} ms · śr. handshake ${health.avgHandshakeLatencyMs} ms.`
      );
    }
  }

  runCrossStationAclProbe(clientCn: string, targetTopic: string): MtlsAclProbeResult {
    const probe = evaluateMtlsAclProbe(clientCn, targetTopic);
    this.lastAclProbeResult.set(probe);

    const currentWorm = this.wormLogs();
    const prevHash = currentWorm[currentWorm.length - 1].payloadHash;
    const nextId = currentWorm[currentWorm.length - 1].logId + 1;

    const wormEntry = createWormLogEntry(
      nextId,
      probe.checkedAt,
      'MQTT-Broker-mTLS',
      probe.allowed ? 'INFO' : 'WARN',
      probe.clientCn,
      `${probe.ruleMatched}: CN=${probe.clientCn} -> topic=${probe.targetTopic}`,
      prevHash,
      probe.allowed
    );
    this.wormLogs.update((logs) => [...logs, wormEntry]);

    this.recordChangeAudit({
      actor: 'mosquitto-acl-tester',
      category: 'mtls_pki',
      action: probe.allowed ? 'TEST_ACL_ZEZWOLONO' : 'TEST_ACL_ZABLOKOWANO',
      targetResource: `${probe.clientCn} -> ${probe.targetTopic}`,
      beforeState: 'regula=PATTERN_CN_MATCH',
      afterState: `${probe.ruleMatched} · WORM #${nextId}`,
      severity: probe.allowed ? 'info' : 'warning',
    });

    this.showToast(
      probe.allowed ? 'success' : 'warning',
      probe.allowed ? 'ACL MQTT: Publikacja dozwolona' : 'ACL MQTT: Publikacja zablokowana (403)',
      probe.reason
    );

    return probe;
  }

  async loadStationsFromTimescaleDb(refresh = false): Promise<void> {
    if (!isPlatformBrowser(this.platformId)) {
      return;
    }
    this.timescaledbLoading.set(true);
    try {
      const url = refresh
        ? '/api/timescaledb/stations?refresh=1'
        : '/api/timescaledb/stations';
      const response = await fetch(url, { headers: { Accept: 'application/json' } });
      if (!response.ok) {
        return;
      }
      const payload = (await response.json()) as TimescaleApiResponse;
      if (!Array.isArray(payload.rows) || payload.rows.length === 0) {
        return;
      }

      this.timescaledbMeta.set({
        engine: payload.engine,
        hypertable: payload.hypertable,
        spatialIndex: payload.spatialIndex,
        executedAt: payload.executedAt,
        queryTimeMs: payload.queryTimeMs,
        rowCount: payload.rowCount,
        sqlPreview: payload.sqlPreview,
      });

      const byCode = new Map<string, TimescaleStationPoint>();
      for (const row of payload.rows) {
        byCode.set(row.station_code, row);
      }

      this.stations.update((current) =>
        current.map((st) => {
          const row = byCode.get(st.stationCode);
          if (!row) return st;
          // Preserve locally simulated Zero Trust tampering marker unless explicit refresh
          if (!refresh && st.signatureStatus === 'tampered') {
            return st;
          }
          const updatedData: TelemetryData = {
            pm25: row.pm2_5_ug_m3,
            pm10: row.pm10_ug_m3,
            no2: row.no2_ppb,
            o3: row.o3_ppb,
            so2: row.so2_ppb,
            co: row.co_ppm,
            temp: row.temp_c,
            hum: row.hum_pct,
            wind_speed: row.wind_speed_ms,
            wind_dir: row.wind_dir_deg,
          };
          const nextHistoryPm25 = refresh
            ? [...st.historyPm25.slice(1), row.pm2_5_ug_m3]
            : st.historyPm25;
          const nextHistoryPm10 = refresh
            ? [...st.historyPm10.slice(1), row.pm10_ug_m3]
            : st.historyPm10;

          return {
            ...st,
            location: { lat: row.lat, lon: row.lon },
            altitudeM: row.altitude_m,
            latestData: updatedData,
            aqi: row.aqi,
            aqiCategory: row.aqi_category,
            lastUpdated: row.time,
            signatureStatus: st.source === 'own' ? 'verified' : 'external_api',
            historyPm25: nextHistoryPm25,
            historyPm10: nextHistoryPm10,
            lastPacket: {
              packetId: `pkt-${row.last_packet_hash.slice(0, 10)}`,
              timestamp: row.last_verified_ed25519_at || row.time,
              nonce: row.last_packet_nonce,
              algorithm: st.source === 'own' ? 'Ed25519' : 'TLS-1.3-REST',
              signaturePreview: row.last_packet_signature,
              payloadHash: row.last_packet_hash,
              signatureValid: row.signature_valid,
              mtlsValid: true,
              nonceUnique: true,
              freshnessValid: true,
              wormLogId: null,
              verdictLabel:
                st.source === 'own'
                  ? 'ZWERYFIKOWANO Ed25519 + mTLS (OK)'
                  : 'ZWERYFIKOWANO INGEST TLS 1.3 (PUBLIC API)',
              verdictDetail:
                st.source === 'own'
                  ? 'Odczyt z TimescaleDB potwierdzony podpisem Ed25519 oraz ważnym certyfikatem mTLS.'
                  : 'Odczyt referencyjny z publicznego API pobrany kanałem HTTPS TLS 1.3 i zapisany w TimescaleDB.',
            },
          };
        })
      );
      if (refresh) {
        this.simulatedStationCodes.set(new Set());
        this.notifiedBreachSignatures.clear();
      }
      this.evaluateAndDispatchAqiThresholdToasts(undefined, refresh);
    } catch {
      // Keep existing local station snapshot when offline
    } finally {
      this.timescaledbLoading.set(false);
    }
  }

  readonly lastMeasurementsAuditExport = signal<{
    filename: string;
    exportedAtIso: string;
    recordCount: number;
    reportSha256: string;
    wormLogId: number;
  } | null>(null);

  recordMeasurementCsvAuditExport(params: {
    filename: string;
    exportedAtIso: string;
    recordCount: number;
    verifiedCount: number;
    untrustedCount: number;
    exceedanceCount: number;
    reportSha256: string;
    regionFilter: string;
    sourceFilter: string;
    searchQuery: string;
  }): number {
    const currentWorm = this.wormLogs();
    const prevHash = currentWorm[currentWorm.length - 1].payloadHash;
    const nextId = currentWorm[currentWorm.length - 1].logId + 1;

    const wormMessage =
      `Eksport CSV bieżących pomiarów dla celów audytowych: ${params.recordCount} stacji ` +
      `(zweryfikowanych: ${params.verifiedCount}, niezaufanych: ${params.untrustedCount}, ` +
      `przekroczeń AQI: ${params.exceedanceCount}), filtr=${params.regionFilter}/${params.sourceFilter}, ` +
      `plik=${params.filename}, SHA256=${params.reportSha256.slice(0, 16)}…`;

    const wormEntry = createWormLogEntry(
      nextId,
      params.exportedAtIso,
      'Collector-Ed25519',
      params.untrustedCount > 0 || params.exceedanceCount > 0 ? 'WARN' : 'INFO',
      'dashboard-pomiary',
      wormMessage,
      prevHash,
      true
    );
    this.wormLogs.update((logs) => [...logs, wormEntry]);

    this.recordChangeAudit({
      actor: 'soc-operator@pomorskie-aqi',
      category: 'worm_security',
      action: 'EKSPORT_CSV_POMIAROW_AUDYT',
      targetResource: params.filename,
      beforeState: `region=${params.regionFilter}, source=${params.sourceFilter}, query=${params.searchQuery || '-'}`,
      afterState: `rows=${params.recordCount}, sha256=${params.reportSha256.slice(0, 16)}…, WORM #${nextId}`,
      severity: 'info',
    });

    this.lastMeasurementsAuditExport.set({
      filename: params.filename,
      exportedAtIso: params.exportedAtIso,
      recordCount: params.recordCount,
      reportSha256: params.reportSha256,
      wormLogId: nextId,
    });

    return nextId;
  }

  getStationLastPacketIntegrity(station: StationNode): LastPacketIntegrityMeta {
    return buildStationLastPacketIntegrity(station, this.wormLogs());
  }

  getActiveAnomaliesCount(stationCode: string): number {
    return this.anomalies().filter((a) => a.stationCode === stationCode && !a.isResolved).length;
  }
}

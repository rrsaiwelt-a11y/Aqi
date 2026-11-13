import { isPlatformBrowser } from '@angular/common';
import { Injectable, PLATFORM_ID, computed, inject, signal } from '@angular/core';
import {
  AnomalyRecord,
  ApiIngestLogRecord,
  LastPacketIntegrityMeta,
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
  buildStationLastPacketIntegrity,
  calculateAqiIndex,
  calculateDistanceKm,
  canonicalizeTelemetryPayload,
  computeDeterministicHash256,
  computePearsonCorrelation,
  createWormLogEntry,
  evaluateZeroTrustPacket,
  signCanonicalPayloadEd25519,
  verifyWormChainIntegrity,
} from './zero-trust-engine';

export type ActiveWorkspaceTab =
  | 'dashboard'
  | 'simulator'
  | 'anomalies'
  | 'worm-audit'
  | 'architecture';

export type SimulationPresetId =
  | 'valid_edge'
  | 'spoofing_mitm'
  | 'replay_nonce'
  | 'sensor_drift_l2'
  | 'coastal_smog_l1';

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
      mtlsCertValidUntil: '2027-06-15T00:00:00Z',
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

  private readonly usedNonces = new Set<string>(['n-ustka-7812a', 'n-slupsk-9034b']);
  private nonceCounter = 1042;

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

  readonly lastVerificationResult = signal<PacketVerificationResult | null>(null);
  readonly wormTamperTestMessage = signal<string | null>(null);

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
    // Run an initial verification so the simulator tab immediately shows a rich inspected packet
    this.applySimulatorPreset('valid_edge', false);
    this.executeSimulationPacket();
  }

  setActiveTab(tab: ActiveWorkspaceTab): void {
    this.activeTab.set(tab);
  }

  selectStation(stationCode: string): void {
    this.selectedStationCode.set(stationCode);
  }

  applySimulatorPreset(preset: SimulationPresetId, autoExecute = true): void {
    this.simulatorPreset.set(preset);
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
    }

    if (autoExecute) {
      this.executeSimulationPacket();
    }
  }

  executeSimulationPacket(): PacketVerificationResult {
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
      location: station.location,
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
    });

    const packetVerdictLabel = result.acceptedIntoStorage
      ? 'ZWERYFIKOWANO Ed25519 + mTLS (OK)'
      : !result.mtlsValid
      ? 'ODRZUCONO — BŁĄD CERTYFIKATU mTLS'
      : !result.signatureValid
      ? 'NARUSZENIE PODPISU Ed25519 (SPOOFING)'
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

    if (result.acceptedIntoStorage) {
      this.usedNonces.add(nonce);
      // Update station telemetry if not quarantined by Level 2 sensor fault
      const isQuarantinedL2 =
        result.detectedAnomaly && result.detectedAnomaly.level === 2;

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

    this.lastVerificationResult.set(result);
    return result;
  }

  toggleAnomalyResolved(anomalyId: string): void {
    this.anomalies.update((list) =>
      list.map((a) => (a.anomalyId === anomalyId ? { ...a, isResolved: !a.isResolved } : a))
    );
  }

  simulateBlockedWormUpdateAttempt(): void {
    this.wormTamperTestMessage.set(
      'ERROR: NARUSZENIE POLITYKI WORM (PostgreSQL Trigger trg_worm_no_update_delete): Tabela worm_log_entries jest w trybie Append-Only. Operacja DELETE/UPDATE na log_id=4 została zablokowana przez silnik bazy danych.'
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
    } catch {
      // Keep existing local station snapshot when offline
    } finally {
      this.timescaledbLoading.set(false);
    }
  }

  getStationLastPacketIntegrity(station: StationNode): LastPacketIntegrityMeta {
    return buildStationLastPacketIntegrity(station, this.wormLogs());
  }

  getActiveAnomaliesCount(stationCode: string): number {
    return this.anomalies().filter((a) => a.stationCode === stationCode && !a.isResolved).length;
  }
}

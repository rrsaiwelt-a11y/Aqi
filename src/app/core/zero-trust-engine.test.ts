import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildStationLastPacketIntegrity,
  calculateAqiIndex,
  calculateDistanceKm,
  canonicalizeTelemetryPayload,
  computeAnomalyWeeklySummary,
  computeMonthlyAnomalyTimeline,
  computePearsonCorrelation,
  computeStationCorrelationScatter,
  createWormLogEntry,
  evaluateZeroTrustPacket,
  filterAnomalies,
  getAqiMapVisualStyle,
  signCanonicalPayloadEd25519,
  verifyCanonicalPayloadEd25519,
  verifyWormChainIntegrity,
  StationNode,
  TelemetryData,
  TelemetryHeader,
} from './zero-trust-engine';

const sampleHeader: TelemetryHeader = {
  sensorId: 'sensor-ustka-pm25-01',
  stationCode: 'aq-ustka-001',
  region: 'Ustka',
  location: { lat: 54.5805, lon: 16.8614 },
  timestamp: '2026-11-12T14:00:00Z',
  nonce: 'n-8f3a2b7c-0001',
  firmware: 'v2.4.1-zt',
};

const sampleData: TelemetryData = {
  pm25: 11.4,
  pm10: 21.8,
  no2: 14.2,
  o3: 38.5,
  so2: 3.1,
  co: 0.32,
  temp: 8.5,
  hum: 82,
  wind_speed: 6.4,
  wind_dir: 275,
};

const sampleStation: StationNode = {
  stationId: 'st-001',
  stationCode: 'aq-ustka-001',
  name: 'Ustka — Latarnia Morska (Tło Nadmorskie)',
  region: 'Ustka',
  source: 'own',
  location: { lat: 54.5805, lon: 16.8614 },
  altitudeM: 12.5,
  isActive: true,
  publicKeyHex: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
  mtlsCertSerial: '04:A1:F9:22:C8:11',
  mtlsCertValidUntil: '2027-05-01T00:00:00Z',
  mqttTopic: 'sensors/airquality/ustka/aq-ustka-001/telemetry',
  latestData: sampleData,
  aqi: 23,
  aqiCategory: 'Bardzo dobry',
  signatureStatus: 'verified',
  lastUpdated: '2026-11-12T13:55:00Z',
  historyPm25: [10.2, 10.8, 11.1, 11.5, 11.2, 11.4],
  historyPm10: [19.5, 20.1, 21.0, 22.0, 21.4, 21.8],
  spatialCorrelationToUstka: 1.0,
  distanceToUstkaKm: 0,
};

test('Ed25519 canonical signing and verification accepts authentic payload and rejects tampered PM2.5', () => {
  const canonical = canonicalizeTelemetryPayload(sampleHeader, sampleData);
  const sig = signCanonicalPayloadEd25519(canonical, sampleStation.publicKeyHex);

  assert.equal(verifyCanonicalPayloadEd25519(canonical, sig, sampleStation.publicKeyHex), true);

  // Tamper PM2.5 after signing (MITM / Spoofing attack)
  const tamperedCanonical = canonicalizeTelemetryPayload(sampleHeader, {
    ...sampleData,
    pm25: 145.0,
  });
  assert.equal(verifyCanonicalPayloadEd25519(tamperedCanonical, sig, sampleStation.publicKeyHex), false);
});

test('WORM append-only log chain verifies valid chain and detects tampered entry', () => {
  const genesisHash = '0000000000000000000000000000000000000000000000000000000000000000';
  const entry1 = createWormLogEntry(
    1,
    '2026-11-12T13:50:00Z',
    'Collector-Ed25519',
    'INFO',
    'aq-ustka-001',
    'Pakiet #1 zweryfikowany',
    genesisHash,
    true
  );
  const entry2 = createWormLogEntry(
    2,
    '2026-11-12T13:55:00Z',
    'Collector-Ed25519',
    'INFO',
    'aq-slupsk-001',
    'Pakiet #2 zweryfikowany',
    entry1.payloadHash,
    true
  );

  const checkOk = verifyWormChainIntegrity([entry1, entry2]);
  assert.equal(checkOk.valid, true);
  assert.equal(checkOk.checkedCount, 2);
  assert.equal(checkOk.brokenAtLogId, null);

  // Tamper message in entry1
  const tamperedEntry1 = { ...entry1, message: 'Pakiet #1 ZMODYFIKOWANY' };
  const checkBroken = verifyWormChainIntegrity([tamperedEntry1, entry2]);
  assert.equal(checkBroken.valid, false);
  assert.equal(checkBroken.brokenAtLogId, 1);
});

test('Zero Trust pipeline accepts valid packet, blocks replay nonce, and detects Level 2 drift', () => {
  const canonical = canonicalizeTelemetryPayload(sampleHeader, sampleData);
  const signature = signCanonicalPayloadEd25519(canonical, sampleStation.publicKeyHex);
  const usedNonces = new Set<string>();

  const validResult = evaluateZeroTrustPacket({
    packet: {
      header: sampleHeader,
      data: sampleData,
      signature,
      algorithm: 'Ed25519',
      mtlsClientCn: 'aq-ustka-001',
      mtlsValid: true,
    },
    station: sampleStation,
    ustkaBaselinePm25: 11.4,
    regionalNeighborMeanPm25: 12.0,
    usedNonces,
    referenceTimeIso: '2026-11-12T14:00:05Z',
    previousWormHash: '0'.repeat(64),
    nextWormLogId: 10,
  });

  assert.equal(validResult.acceptedIntoStorage, true);
  assert.equal(validResult.detectedAnomaly, null);

  // Replay attack with same nonce
  usedNonces.add(sampleHeader.nonce);
  const replayResult = evaluateZeroTrustPacket({
    packet: {
      header: sampleHeader,
      data: sampleData,
      signature,
      algorithm: 'Ed25519',
      mtlsClientCn: 'aq-ustka-001',
      mtlsValid: true,
    },
    station: sampleStation,
    ustkaBaselinePm25: 11.4,
    regionalNeighborMeanPm25: 12.0,
    usedNonces,
    referenceTimeIso: '2026-11-12T14:00:10Z',
    previousWormHash: validResult.payloadHash,
    nextWormLogId: 11,
  });

  assert.equal(replayResult.acceptedIntoStorage, false);
  assert.equal(replayResult.nonceUnique, false);
  assert.equal(replayResult.detectedAnomaly?.type, 'spoofing');
});

test('Pearson correlation, Haversine distance, and AQI calculation work accurately', () => {
  const r = computePearsonCorrelation([10, 12, 14, 16, 18], [11, 13, 15, 17, 19]);
  assert.equal(r, 1);

  const distUstkaSlupsk = calculateDistanceKm(
    { lat: 54.5805, lon: 16.8614 },
    { lat: 54.4641, lon: 17.0285 }
  );
  assert.equal(distUstkaSlupsk > 15 && distUstkaSlupsk < 20, true);

  const aqiGood = calculateAqiIndex({ pm25: 11.0, pm10: 20.0, no2: 15.0, o3: 30.0 });
  assert.equal(aqiGood.category, 'Bardzo dobry');
});

test('computeAnomalyWeeklySummary calculates spoofing vs sensor fault counts, percentages, and SVG pie paths', () => {
  const summary = computeAnomalyWeeklySummary([
    {
      anomalyId: 'a1',
      time: '2026-11-12T13:54:42Z',
      stationId: 'st-1',
      stationCode: 'aq-gdansk-001',
      region: 'Trójmiasto',
      sensorId: 's-1',
      type: 'spoofing',
      level: 2,
      severity: 'critical',
      score: 0.99,
      description: 'Spoofing 1',
      details: { measuredPm25: 160, expectedRange: [10, 25], signatureOk: false, mitigationAction: 'Blocked' },
      isResolved: false,
    },
    {
      anomalyId: 'a2',
      time: '2026-11-11T10:12:00Z',
      stationId: 'st-2',
      stationCode: 'aq-slupsk-001',
      region: 'Słupsk',
      sensorId: 's-2',
      type: 'spoofing',
      level: 2,
      severity: 'critical',
      score: 0.97,
      description: 'Spoofing 2',
      details: { measuredPm25: 140, expectedRange: [12, 24], signatureOk: false, mitigationAction: 'Blocked' },
      isResolved: true,
    },
    {
      anomalyId: 'a3',
      time: '2026-11-10T08:30:00Z',
      stationId: 'st-3',
      stationCode: 'aq-gdynia-001',
      region: 'Trójmiasto',
      sensorId: 's-3',
      type: 'sensor_fault',
      level: 2,
      severity: 'high',
      score: 0.85,
      description: 'Sensor fault 1',
      details: { measuredPm25: 75, expectedRange: [10, 22], signatureOk: true, mitigationAction: 'Quarantined' },
      isResolved: true,
    },
    {
      anomalyId: 'a4',
      time: '2026-11-09T19:00:00Z',
      stationId: 'st-4',
      stationCode: 'aq-slupsk-002',
      region: 'Słupsk',
      sensorId: 's-4',
      type: 'physical',
      level: 1,
      severity: 'medium',
      score: 0.68,
      description: 'Physical smog 1',
      details: { measuredPm25: 38, expectedRange: [10, 20], signatureOk: true, mitigationAction: 'Logged' },
      isResolved: false,
    },
  ]);

  assert.equal(summary.totalCount, 4);
  assert.equal(summary.spoofingCount, 2);
  assert.equal(summary.sensorFaultCount, 1);
  assert.equal(summary.physicalCount, 1);
  assert.equal(summary.spoofingVsFaultLabel, '2 : 1');

  const spoofingSlice = summary.slices.find((s) => s.type === 'spoofing');
  assert.equal(spoofingSlice?.percentage, 50);
  assert.equal(spoofingSlice?.startAngleDeg, 0);
  assert.equal(spoofingSlice?.endAngleDeg, 180);
  assert.equal((spoofingSlice?.svgPiePath.length ?? 0) > 10, true);

  const byStation = filterAnomalies(
    [
      {
        anomalyId: 'a1',
        time: '2026-11-12T13:54:42Z',
        stationId: 'st-gdansk',
        stationCode: 'aq-gdansk-001',
        region: 'Trójmiasto',
        sensorId: 's-1',
        type: 'spoofing',
        level: 2,
        severity: 'critical',
        score: 0.99,
        description: 'Spoofing 1',
        details: { measuredPm25: 160, expectedRange: [10, 25], signatureOk: false, mitigationAction: 'Blocked' },
        isResolved: false,
      },
      {
        anomalyId: 'a2',
        time: '2026-11-10T08:30:00Z',
        stationId: 'st-gdynia',
        stationCode: 'aq-gdynia-001',
        region: 'Trójmiasto',
        sensorId: 's-3',
        type: 'sensor_fault',
        level: 2,
        severity: 'high',
        score: 0.85,
        description: 'Dryft sensora',
        details: { measuredPm25: 75, expectedRange: [10, 22], signatureOk: true, mitigationAction: 'Quarantined' },
        isResolved: true,
      },
    ],
    { searchQuery: 'aq-gdansk-001' }
  );
  assert.equal(byStation.length, 1);
  assert.equal(byStation[0].stationCode, 'aq-gdansk-001');

  const byIncidentType = filterAnomalies(
    [
      {
        anomalyId: 'a1',
        time: '2026-11-12T13:54:42Z',
        stationId: 'st-gdansk',
        stationCode: 'aq-gdansk-001',
        region: 'Trójmiasto',
        sensorId: 's-1',
        type: 'spoofing',
        level: 2,
        severity: 'critical',
        score: 0.99,
        description: 'Spoofing 1',
        details: { measuredPm25: 160, expectedRange: [10, 25], signatureOk: false, mitigationAction: 'Blocked' },
        isResolved: false,
      },
      {
        anomalyId: 'a2',
        time: '2026-11-10T08:30:00Z',
        stationId: 'st-gdynia',
        stationCode: 'aq-gdynia-001',
        region: 'Trójmiasto',
        sensorId: 's-3',
        type: 'sensor_fault',
        level: 2,
        severity: 'high',
        score: 0.85,
        description: 'Dryft sensora',
        details: { measuredPm25: 75, expectedRange: [10, 22], signatureOk: true, mitigationAction: 'Quarantined' },
        isResolved: true,
      },
    ],
    { searchQuery: 'awaria' }
  );
  assert.equal(byIncidentType.length, 1);
  assert.equal(byIncidentType[0].type, 'sensor_fault');

  const monthly = computeMonthlyAnomalyTimeline([
    {
      anomalyId: 'a-nov12-1',
      time: '2026-11-12T13:54:42Z',
      stationId: 'st-gdansk',
      stationCode: 'aq-gdansk-001',
      region: 'Trójmiasto',
      sensorId: 's-1',
      type: 'spoofing',
      level: 2,
      severity: 'critical',
      score: 0.99,
      description: 'Spoofing 1',
      details: { measuredPm25: 160, expectedRange: [10, 25], signatureOk: false, mitigationAction: 'Blocked' },
      isResolved: false,
    },
    {
      anomalyId: 'a-nov12-2',
      time: '2026-11-12T12:30:00Z',
      stationId: 'st-gdynia',
      stationCode: 'aq-gdynia-001',
      region: 'Trójmiasto',
      sensorId: 's-2',
      type: 'sensor_fault',
      level: 2,
      severity: 'high',
      score: 0.85,
      description: 'Dryft',
      details: { measuredPm25: 70, expectedRange: [12, 24], signatureOk: true, mitigationAction: 'Quarantined' },
      isResolved: true,
    },
    {
      anomalyId: 'a-nov12-3',
      time: '2026-11-12T13:56:15Z',
      stationId: 'st-slupsk',
      stationCode: 'aq-slupsk-002',
      region: 'Słupsk',
      sensorId: 's-3',
      type: 'physical',
      level: 1,
      severity: 'medium',
      score: 0.68,
      description: 'Smog',
      details: { measuredPm25: 22.4, expectedRange: [10, 20], signatureOk: true, mitigationAction: 'Logged' },
      isResolved: false,
    },
  ]);

  assert.equal(monthly.days.length, 30);
  assert.equal(monthly.peakDay.shortDate, '20.10');
  assert.equal(monthly.peakDay.total, 5);
  assert.equal(monthly.instabilityWindows.length, 3);
  const nov12Point = monthly.days.find((d) => d.date === '2026-11-12');
  assert.equal(nov12Point?.total, 3);
  assert.equal(nov12Point?.isInstabilityPeak, true);
});

test('getAqiMapVisualStyle returns accurate color coding for AQI tiers and tampered stations', () => {
  const veryGood = getAqiMapVisualStyle(19, 'verified');
  assert.equal(veryGood.tier, 'very_good');
  assert.equal(veryGood.hexColor, '#059669');

  const good = getAqiMapVisualStyle(42, 'external_api');
  assert.equal(good.tier, 'good');
  assert.equal(good.hexColor, '#16a34a');

  const moderate = getAqiMapVisualStyle(64, 'verified');
  assert.equal(moderate.tier, 'moderate');
  assert.equal(moderate.hexColor, '#d97706');

  const sufficient = getAqiMapVisualStyle(88, 'verified');
  assert.equal(sufficient.tier, 'sufficient');
  assert.equal(sufficient.hexColor, '#ea580c');

  const bad = getAqiMapVisualStyle(140, 'verified');
  assert.equal(bad.tier, 'bad');
  assert.equal(bad.hexColor, '#dc2626');

  const tampered = getAqiMapVisualStyle(18, 'tampered');
  assert.equal(tampered.tier, 'tampered');
  assert.equal(tampered.hexColor, '#e11d48');
});

test('buildStationLastPacketIntegrity computes verified, external_api, tampered, and expired_cert packet verdicts', () => {
  const genesisHash = '0'.repeat(64);
  const sampleWorm = createWormLogEntry(
    7,
    sampleStation.lastUpdated,
    'Collector-Ed25519',
    'INFO',
    sampleStation.stationCode,
    'ZWERYFIKOWANO Ed25519+mTLS',
    genesisHash,
    true
  );

  const verifiedMeta = buildStationLastPacketIntegrity(sampleStation, [sampleWorm]);
  assert.equal(verifiedMeta.algorithm, 'Ed25519');
  assert.equal(verifiedMeta.signatureValid, true);
  assert.equal(verifiedMeta.mtlsValid, true);
  assert.equal(verifiedMeta.wormLogId, 7);
  assert.equal(verifiedMeta.payloadHash, sampleWorm.payloadHash);
  assert.equal(verifiedMeta.verdictLabel.includes('ZWERYFIKOWANO Ed25519'), true);

  const tamperedStation: StationNode = {
    ...sampleStation,
    signatureStatus: 'tampered',
    lastPacket: undefined,
  };
  const tamperedMeta = buildStationLastPacketIntegrity(tamperedStation, [sampleWorm]);
  assert.equal(tamperedMeta.signatureValid, false);
  assert.equal(tamperedMeta.verdictLabel.includes('NARUSZENIE PODPISU'), true);

  const expiredCertStation: StationNode = {
    ...sampleStation,
    signatureStatus: 'expired_cert',
    lastPacket: undefined,
  };
  const expiredMeta = buildStationLastPacketIntegrity(expiredCertStation);
  assert.equal(expiredMeta.mtlsValid, false);
  assert.equal(expiredMeta.verdictLabel.includes('CERTYFIKAT mTLS'), true);

  const apiStation: StationNode = {
    ...sampleStation,
    stationCode: 'gios-ustka-02',
    source: 'gios',
    signatureStatus: 'external_api',
    lastPacket: undefined,
  };
  const apiMeta = buildStationLastPacketIntegrity(apiStation);
  assert.equal(apiMeta.algorithm, 'TLS-1.3-REST');
  assert.equal(apiMeta.signatureValid, true);
});

test('computeStationCorrelationScatter computes paired observations, regression segment, and spoofing outliers', () => {
  const gdanskStation: StationNode = {
    ...sampleStation,
    stationId: 'st-gdansk',
    stationCode: 'aq-gdansk-001',
    name: 'Gdańsk Wrzeszcz',
    region: 'Trójmiasto',
    latestData: { ...sampleData, pm25: 22.8 },
    historyPm25: [20.1, 21.0, 21.6, 22.4, 22.1, 22.8],
  };

  const slupskStation: StationNode = {
    ...sampleStation,
    stationId: 'st-slupsk',
    stationCode: 'aq-slupsk-001',
    name: 'Słupsk Śródmieście',
    region: 'Słupsk',
    latestData: { ...sampleData, pm25: 17.5 },
    historyPm25: [16.0, 16.5, 17.0, 17.4, 17.2, 17.5],
  };

  const scatterAll = computeStationCorrelationScatter(
    [sampleStation, slupskStation, gdanskStation],
    [
      {
        anomalyId: 'anom-spoof-1',
        time: '2026-11-12T13:54:42Z',
        stationId: 'st-gdansk',
        stationCode: 'aq-gdansk-001',
        region: 'Trójmiasto',
        sensorId: 's-gdansk',
        type: 'spoofing',
        level: 2,
        severity: 'critical',
        score: 0.99,
        description: 'Spoofing PM2.5 164.0 µg/m³',
        details: {
          measuredPm25: 164.0,
          expectedRange: [18.0, 26.0],
          signatureOk: false,
          mitigationAction: 'Odrzucono',
        },
        isResolved: false,
      },
      {
        anomalyId: 'anom-phys-1',
        time: '2026-11-12T13:20:00Z',
        stationId: 'st-slupsk',
        stationCode: 'aq-slupsk-001',
        region: 'Słupsk',
        sensorId: 's-slupsk',
        type: 'physical',
        level: 1,
        severity: 'medium',
        score: 0.65,
        description: 'Lokalny epizod smogowy',
        details: {
          measuredPm25: 34.5,
          expectedRange: [15.0, 22.0],
          signatureOk: true,
          mitigationAction: 'Zaakceptowano',
        },
        isResolved: false,
      },
    ],
    'ALL_VS_USTKA'
  );

  assert.equal(scatterAll.normalPoints.length, 12);
  assert.equal(scatterAll.spoofingPoints.length, 1);
  assert.equal(scatterAll.physicalPoints.length, 1);
  assert.equal(scatterAll.spoofingPoints[0].stationCode, 'aq-gdansk-001');
  assert.equal(scatterAll.spoofingPoints[0].yPm25, 164.0);
  assert.equal(scatterAll.spoofingPoints[0].signatureOk, false);
  assert.equal(scatterAll.maxResidualPm25 > 120, true);
  assert.equal(scatterAll.regressionSegment.length, 2);

  const scatterSlupsk = computeStationCorrelationScatter(
    [sampleStation, slupskStation, gdanskStation],
    [
      {
        anomalyId: 'anom-spoof-1',
        time: '2026-11-12T13:54:42Z',
        stationId: 'st-gdansk',
        stationCode: 'aq-gdansk-001',
        region: 'Trójmiasto',
        sensorId: 's-gdansk',
        type: 'spoofing',
        level: 2,
        severity: 'critical',
        score: 0.99,
        description: 'Spoofing PM2.5 164.0 µg/m³',
        details: {
          measuredPm25: 164.0,
          expectedRange: [18.0, 26.0],
          signatureOk: false,
          mitigationAction: 'Odrzucono',
        },
        isResolved: false,
      },
    ],
    'USTKA_VS_SLUPSK'
  );

  assert.equal(scatterSlupsk.normalPoints.length, 6);
  assert.equal(scatterSlupsk.spoofingPoints.length, 0);
});



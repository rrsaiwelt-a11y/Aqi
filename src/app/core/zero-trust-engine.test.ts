import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildDashboardTelemetryAndAnomaliesCsv,
  buildHistoricalTrendCsv,
  buildLastHourPomorskieAqiSeries,
  buildMtlsEndpointRegistry,
  buildPomeraniaPollutionHeatmapField,
  buildStationHistoricalTrends,
  buildStationLastPacketIntegrity,
  buildTelemetryThresholdComparison,
  calculateAqiIndex,
  calculateDistanceKm,
  canonicalizeTelemetryPayload,
  classifyAnomalyRiskCategory,
  computeAnomalyRiskCategorySummary,
  computeAnomalyWeeklySummary,
  computeDsrEvaluationMetrics,
  computeMonthlyAnomalyTimeline,
  computeMqttMtlsStreamHealth,
  computePearsonCorrelation,
  computeStationCorrelationScatter,
  computeWindowedSeriesStats,
  createChangeAuditEntry,
  createWormLogEntry,
  evaluateMtlsAclProbe,
  evaluateStationAqiThresholdBreaches,
  evaluateZeroTrustPacket,
  exportChangeAuditToCsv,
  exportDashboardMeasurementsToAuditCsv,
  exportWormLogsToCsv,
  extractWormSourceDevices,
  filterAnomalies,
  filterChangeAuditLogs,
  filterDashboardAnomalies,
  filterWormLogEntries,
  getAqiMapVisualStyle,
  normalizeAqiSafetyThresholds,
  signCanonicalPayloadEd25519,
  verifyCanonicalPayloadEd25519,
  verifyWormChainIntegrity,
  StationNode,
  TelemetryData,
  TelemetryHeader,
} from './zero-trust-engine';
import {
  THESIS_ABBREVIATIONS,
  THESIS_CHAPTERS,
  THESIS_IEEE_BIBLIOGRAPHY,
  THESIS_INNOVATION_PILLARS,
  THESIS_MODEL_VARIABLES,
  THESIS_RESEARCH_QUESTIONS,
  THESIS_SCENARIOS,
  THESIS_SIX_AGENTS,
  buildThesisConceptMarkdown,
} from './thesis-concept';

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

test('Change Audit Trail creates hashed entries, filters by category/query, and exports valid CSV', () => {
  const e1 = createChangeAuditEntry({
    auditChangeId: 'chg-01',
    timestamp: '2026-11-13T09:00:00Z',
    actor: 'soc-operator@pomorskie-aqi',
    category: 'mtls_pki',
    action: 'ROTACJA_CERTYFIKATU_MTLS',
    targetResource: 'aq-ustka-001',
    beforeState: 'serial=04:A1:F9:22:C8:01',
    afterState: 'serial=04:R2:11:AB:90:10',
    severity: 'info',
  });
  const e2 = createChangeAuditEntry({
    auditChangeId: 'chg-02',
    timestamp: '2026-11-13T09:15:00Z',
    actor: 'collector-mtls-broker',
    category: 'anomaly_ops',
    action: 'ZAMKNIECIE_INCYDENTU',
    targetResource: 'aq-gdansk-001',
    beforeState: 'resolved=false',
    afterState: 'resolved=true',
    severity: 'warning',
  });

  assert.equal(e1.changeHash.length, 64);
  assert.notEqual(e1.changeHash, e2.changeHash);

  const pkiOnly = filterChangeAuditLogs([e1, e2], { category: 'mtls_pki' });
  assert.equal(pkiOnly.length, 1);
  assert.equal(pkiOnly[0].targetResource, 'aq-ustka-001');

  const queryMatch = filterChangeAuditLogs([e1, e2], { searchQuery: 'aq-gdansk-001' });
  assert.equal(queryMatch.length, 1);
  assert.equal(queryMatch[0].auditChangeId, 'chg-02');

  const csv = exportChangeAuditToCsv([e1, e2]);
  assert.equal(csv.includes('ROTACJA_CERTYFIKATU_MTLS'), true);
  assert.equal(csv.split('\n').length, 3);
});

test('buildMtlsEndpointRegistry and evaluateMtlsAclProbe enforce CRL revocation, expiry, and CN ACL binding', () => {
  const nearExpiryStation: StationNode = {
    ...sampleStation,
    stationCode: 'aq-slupsk-001',
    mtlsCertSerial: '04:B2:E8:19:D4:02',
    mtlsCertValidUntil: '2026-12-01T00:00:00Z', // 18 days after 2026-11-13
  };
  const revokedStation: StationNode = {
    ...sampleStation,
    stationCode: 'aq-gdansk-001',
    mtlsCertSerial: '04:C7:91:55:A2:04',
  };

  const registry = buildMtlsEndpointRegistry(
    [sampleStation, nearExpiryStation, revokedStation],
    new Set(['04:C7:91:55:A2:04']),
    '2026-11-13T00:00:00Z'
  );

  assert.equal(registry[0].ocspStatus, 'valid');
  assert.equal(registry[1].ocspStatus, 'expiring_soon');
  assert.equal(registry[2].ocspStatus, 'revoked');

  const allowOwn = evaluateMtlsAclProbe(
    'aq-ustka-001',
    'sensors/airquality/ustka/aq-ustka-001/telemetry'
  );
  assert.equal(allowOwn.allowed, true);
  assert.equal(allowOwn.ruleMatched, 'ACL_ALLOW_PATTERN_CN_MATCH');

  const denyCross = evaluateMtlsAclProbe(
    'aq-slupsk-001',
    'sensors/airquality/trojmiasto/aq-gdansk-001/telemetry'
  );
  assert.equal(denyCross.allowed, false);
  assert.equal(denyCross.ruleMatched, 'ACL_DENY_CN_MISMATCH');
});

test('buildStationHistoricalTrends produces anchored 24h/7d/14d multi-station series across AQI, PM2.5, and PM10', () => {
  const secondStation: StationNode = {
    ...sampleStation,
    stationCode: 'aq-gdansk-001',
    name: 'Gdańsk — Wrzeszcz',
    region: 'Trójmiasto',
    aqi: 52,
    latestData: {
      ...sampleStation.latestData,
      pm25: 25.4,
      pm10: 44.2,
    },
    historyPm25: [21.0, 22.1, 23.4, 24.9, 23.2, 24.0, 24.3, 25.4],
    historyPm10: [37.5, 39.2, 41.0, 43.8, 40.9, 42.1, 42.9, 44.2],
  };

  const bundle24h = buildStationHistoricalTrends(
    [sampleStation, secondStation],
    ['aq-ustka-001', 'aq-gdansk-001'],
    'pm25',
    '24h'
  );

  assert.equal(bundle24h.series.length, 2);
  assert.equal(bundle24h.timestamps.length, 24);
  assert.equal(bundle24h.thresholdValue, 15);
  assert.equal(bundle24h.series[0].isBaseline, true);
  assert.equal(bundle24h.series[1].points[23].value, 25.4);

  const bundle7d = buildStationHistoricalTrends(
    [sampleStation, secondStation],
    ['aq-gdansk-001'],
    'aqi',
    '7d'
  );
  assert.equal(bundle7d.series.length, 1);
  assert.equal(bundle7d.timestamps.length, 28);
  assert.equal(bundle7d.thresholdValue, 50);
  assert.equal(bundle7d.series[0].latestValue, 52);

  const emptyBundle = buildStationHistoricalTrends([sampleStation], [], 'pm10', '14d');
  assert.equal(emptyBundle.series.length, 0);
  assert.equal(emptyBundle.timestamps.length, 14);
  assert.equal(emptyBundle.thresholdValue, 45);
  assert.equal(emptyBundle.corridorMeanSeries.length, 0);

  const customThresholdBundle = buildStationHistoricalTrends(
    [sampleStation, secondStation],
    ['aq-ustka-001', 'aq-gdansk-001'],
    'aqi',
    '24h',
    {
      anchorIso: '2026-11-12T15:00:00Z',
      warningThreshold: 35,
      criticalThreshold: 75,
    }
  );
  assert.equal(customThresholdBundle.thresholdValue, 35);
  assert.equal(customThresholdBundle.criticalThresholdValue, 75);
  assert.equal(customThresholdBundle.corridorMeanSeries.length, 24);
  assert.equal(customThresholdBundle.timestamps[23], '2026-11-12T15:00:00Z');
  assert.ok(customThresholdBundle.series[1].exceedanceCount > 0);

  const subStart = Date.parse(customThresholdBundle.timestamps[12]);
  const subEnd = Date.parse(customThresholdBundle.timestamps[23]);
  const winStats = computeWindowedSeriesStats(
    customThresholdBundle.series[1].points,
    customThresholdBundle.thresholdValue,
    true,
    [subStart, subEnd]
  );
  assert.equal(winStats.pointCount, 12);
  assert.equal(winStats.latestValue, 52);

  const csv = buildHistoricalTrendCsv(customThresholdBundle, [subStart, subEnd]);
  const csvLines = csv.split('\n');
  assert.equal(csvLines.length, 13);
  assert.ok(csvLines[0].includes('timestamp_utc,metric,unit,aq-ustka-001,aq-gdansk-001,corridor_mean'));
});

test('evaluateStationAqiThresholdBreaches detects warning/critical AQI exceedances, marks simulated nodes, and ignores tampered telemetry', () => {
  const norm = normalizeAqiSafetyThresholds({ warningThreshold: 50, criticalThreshold: 40 });
  assert.equal(norm.warningThreshold, 50);
  assert.equal(norm.criticalThreshold, 60);

  const warningStation: StationNode = {
    ...sampleStation,
    stationCode: 'aq-gdansk-001',
    region: 'Trójmiasto',
    aqi: 62,
    aqiCategory: 'Umiarkowany',
    signatureStatus: 'verified',
  };

  const criticalSimulated: StationNode = {
    ...sampleStation,
    stationCode: 'aq-slupsk-002',
    region: 'Słupsk',
    aqi: 118,
    aqiCategory: 'Zły',
    signatureStatus: 'verified',
  };

  const tamperedNode: StationNode = {
    ...sampleStation,
    stationCode: 'aq-gdynia-001',
    region: 'Trójmiasto',
    aqi: 195,
    aqiCategory: 'Bardzo zły',
    signatureStatus: 'tampered',
  };

  const alerts = evaluateStationAqiThresholdBreaches(
    [sampleStation, warningStation, criticalSimulated, tamperedNode],
    { warningThreshold: 50, criticalThreshold: 100 },
    new Set(['aq-slupsk-002'])
  );

  assert.equal(alerts.length, 2);
  assert.equal(alerts[0].stationCode, 'aq-slupsk-002');
  assert.equal(alerts[0].severity, 'danger');
  assert.equal(alerts[0].isSimulated, true);
  assert.equal(alerts[0].sourceBadgeLabel, 'Symulacja');

  assert.equal(alerts[1].stationCode, 'aq-gdansk-001');
  assert.equal(alerts[1].severity, 'warning');
  assert.equal(alerts[1].isSimulated, false);
  assert.equal(alerts[1].sourceBadgeLabel, 'Węzeł Edge');
});

test('buildTelemetryThresholdComparison classifies live stations and unsubmitted simulation preview against custom thresholds', () => {
  const warningStation: StationNode = {
    ...sampleStation,
    stationCode: 'aq-gdansk-001',
    region: 'Trójmiasto',
    aqi: 44,
    aqiCategory: 'Dobry',
    signatureStatus: 'verified',
  };

  const criticalStation: StationNode = {
    ...sampleStation,
    stationCode: 'aq-slupsk-002',
    region: 'Słupsk',
    aqi: 78,
    aqiCategory: 'Dostateczny',
    signatureStatus: 'verified',
  };

  const tamperedNode: StationNode = {
    ...sampleStation,
    stationCode: 'aq-gdynia-001',
    region: 'Trójmiasto',
    aqi: 190,
    aqiCategory: 'Bardzo zły',
    signatureStatus: 'tampered',
  };

  const summary = buildTelemetryThresholdComparison(
    [sampleStation, warningStation, criticalStation, tamperedNode],
    { warningThreshold: 30, criticalThreshold: 60 },
    {
      stationCode: 'aq-ustka-001',
      pm25: 36.0,
      pm10: 52.0,
      no2: 20.0,
      o3: 32.0,
      tamperAfterSign: false,
      replayNonce: false,
      invalidMtls: false,
    },
    new Set(['aq-slupsk-002'])
  );

  assert.equal(summary.thresholds.warningThreshold, 30);
  assert.equal(summary.thresholds.criticalThreshold, 60);
  assert.equal(summary.rows.length, 5);
  assert.equal(summary.simulatedPreview.isSimulatedPreview, true);
  assert.equal(summary.simulatedPreview.aqi, 72);
  assert.equal(summary.simulatedPreview.tier, 'critical');
  assert.equal(summary.simulatedPreview.deltaToCritical, 12);

  assert.equal(summary.normalCount, 1);
  assert.equal(summary.warningCount, 1);
  assert.equal(summary.criticalCount, 1);
  assert.equal(summary.untrustedCount, 1);
  assert.equal(summary.corridorMaxAqi, 78);

  const untrustedPreview = buildTelemetryThresholdComparison(
    [sampleStation],
    { warningThreshold: 30, criticalThreshold: 60 },
    {
      stationCode: 'aq-ustka-001',
      pm25: 120.0,
      pm10: 180.0,
      no2: 40.0,
      o3: 20.0,
      tamperAfterSign: true,
      replayNonce: false,
      invalidMtls: false,
    }
  );
  assert.equal(untrustedPreview.simulatedPreview.tier, 'untrusted');
  assert.equal(untrustedPreview.simulatedPreview.signatureTrusted, false);
});

test('filterDashboardAnomalies and buildDashboardTelemetryAndAnomaliesCsv export filtered AQI stations and anomaly logs', () => {
  const slupskStation: StationNode = {
    ...sampleStation,
    stationCode: 'aq-slupsk-002',
    name: 'Słupsk — Zatorze',
    region: 'Słupsk',
    source: 'own',
    aqi: 45,
    aqiCategory: 'Dobry',
  };

  const giosUstka: StationNode = {
    ...sampleStation,
    stationCode: 'gios-ustka-02',
    name: 'Ustka GIOŚ',
    region: 'Ustka',
    source: 'gios',
    aqi: 20,
    aqiCategory: 'Bardzo dobry',
    signatureStatus: 'external_api',
  };

  const allStations = [sampleStation, slupskStation, giosUstka];
  const anomalies = [
    {
      anomalyId: 'anom-slupsk-1',
      time: '2026-11-12T13:56:15Z',
      stationId: 'st-slupsk',
      stationCode: 'aq-slupsk-002',
      region: 'Słupsk' as const,
      sensorId: 'aq-slupsk-002-sps30',
      type: 'physical' as const,
      level: 1 as const,
      severity: 'medium' as const,
      score: 0.682,
      description: 'Epizod "lokalny", Słupsk',
      details: {
        measuredPm25: 22.4,
        expectedRange: [10, 20] as [number, number],
        pearsonR: 0.884,
        signatureOk: true,
        mitigationAction: 'Zweryfikowano Ed25519',
      },
      isResolved: false,
    },
    {
      anomalyId: 'anom-ustka-2',
      time: '2026-11-12T12:00:00Z',
      stationId: 'st-gios',
      stationCode: 'gios-ustka-02',
      region: 'Ustka' as const,
      sensorId: 'gios-ustka-02-pm',
      type: 'sensor_fault' as const,
      level: 2 as const,
      severity: 'high' as const,
      score: 0.84,
      description: 'Dryft zewnętrzny',
      details: {
        measuredPm25: 62.0,
        expectedRange: [8, 15] as [number, number],
        pearsonR: 0.25,
        signatureOk: true,
        mitigationAction: 'Kwarantanna',
      },
      isResolved: true,
    },
  ];

  const filteredStations = [slupskStation];
  const filteredAnomalies = filterDashboardAnomalies(anomalies, allStations, filteredStations, {
    region: 'Słupsk',
    source: 'own',
    searchQuery: '',
  });

  assert.equal(filteredAnomalies.length, 1);
  assert.equal(filteredAnomalies[0].anomalyId, 'anom-slupsk-1');

  const csv = buildDashboardTelemetryAndAnomaliesCsv({
    stations: filteredStations,
    anomalies: filteredAnomalies,
    thresholds: { warningThreshold: 35, criticalThreshold: 75 },
    simulatedStationCodes: new Set(['aq-slupsk-002']),
  });

  const lines = csv.split('\n');
  assert.equal(lines.length, 3);
  assert.ok(lines[0].startsWith('record_type,timestamp_utc,station_code,station_name,region'));
  assert.ok(lines[1].includes('"AQI_TELEMETRY"'));
  assert.ok(lines[1].includes('"simulated_own"'));
  assert.ok(lines[1].includes('"35"'));
  assert.ok(lines[2].includes('"ANOMALY_LOG"'));
  assert.ok(lines[2].includes('"anom-slupsk-1"'));
  assert.ok(lines[2].includes('"Epizod ""lokalny"", Słupsk (Zweryfikowano Ed25519)"'));
});

test('computeMqttMtlsStreamHealth reports healthy, degraded (expiring/tampered), and critical (revoked CRL) states', () => {
  const apiStation: StationNode = {
    ...sampleStation,
    stationCode: 'gios-ustka-02',
    name: 'Ustka GIOŚ',
    source: 'gios',
    signatureStatus: 'external_api',
    mtlsCertSerial: 'GIOS-REST-TLS13',
    mtlsCertValidUntil: '2027-12-31T00:00:00Z',
    mqttTopic: 'ingest/public/gios/ustka/gios-ustka-02',
  };

  const healthyStations = [sampleStation, apiStation];
  const healthyRegistry = buildMtlsEndpointRegistry(
    healthyStations,
    new Set(),
    '2026-11-13T10:00:00Z'
  );
  const healthySnap = computeMqttMtlsStreamHealth(
    healthyStations,
    healthyRegistry,
    4,
    '2026-11-13T10:07:12Z'
  );
  assert.equal(healthySnap.overallStatus, 'healthy');
  assert.equal(healthySnap.broker.state, 'connected');
  assert.equal(healthySnap.broker.shortLabel, 'Połączono');
  assert.equal(healthySnap.broker.port, 8883);
  assert.ok(healthySnap.broker.pingMs > 0);
  assert.equal(healthySnap.broker.activeClientsCount, 1);
  assert.equal(healthySnap.broker.throughputMsgPerMin, 7);
  assert.equal(healthySnap.mqttEdgeTotal, 1);
  assert.equal(healthySnap.mqttEdgeConnected, 1);
  assert.equal(healthySnap.tlsIngestTotal, 1);
  assert.equal(healthySnap.tlsIngestConnected, 1);
  assert.equal(healthySnap.blockedCount, 0);
  assert.equal(healthySnap.handshakeSuccessRatePct, 100);
  assert.equal(healthySnap.tickCount, 4);
  assert.ok(healthySnap.avgHandshakeLatencyMs > 0);

  const expiringStation: StationNode = {
    ...sampleStation,
    stationCode: 'aq-slupsk-002',
    mtlsCertSerial: '04:B2:E8:19:D4:03',
    mtlsCertValidUntil: '2026-12-10T00:00:00Z',
  };
  const degradedStations = [sampleStation, expiringStation, apiStation];
  const degradedRegistry = buildMtlsEndpointRegistry(
    degradedStations,
    new Set(),
    '2026-11-13T10:00:00Z'
  );
  const degradedSnap = computeMqttMtlsStreamHealth(degradedStations, degradedRegistry, 5);
  assert.equal(degradedSnap.overallStatus, 'degraded');
  assert.equal(degradedSnap.broker.state, 'connected');
  assert.equal(degradedSnap.broker.shortLabel, 'Połączono');
  assert.equal(degradedSnap.expiringCount, 1);
  assert.equal(degradedSnap.mqttEdgeConnected, 2);
  assert.equal(degradedSnap.streams[1].connectionState, 'expiring_warning');

  const revokedStations: StationNode[] = [
    sampleStation,
    { ...expiringStation, signatureStatus: 'expired_cert' },
    apiStation,
  ];
  const revokedRegistry = buildMtlsEndpointRegistry(
    revokedStations,
    new Set(['04:B2:E8:19:D4:03']),
    '2026-11-13T10:00:00Z'
  );
  const criticalSnap = computeMqttMtlsStreamHealth(revokedStations, revokedRegistry, 6);
  assert.equal(criticalSnap.overallStatus, 'critical');
  assert.equal(criticalSnap.broker.state, 'degraded');
  assert.equal(criticalSnap.blockedCount, 1);
  assert.equal(criticalSnap.mqttEdgeConnected, 1);
  assert.equal(criticalSnap.mqttEdgeTotal, 2);
  assert.equal(criticalSnap.handshakeSuccessRatePct, 66.7);
  assert.equal(criticalSnap.streams[1].connectionState, 'handshake_blocked');
  assert.equal(criticalSnap.streams[1].handshakeLatencyMs, 0);

  const offlineSnap = computeMqttMtlsStreamHealth(
    healthyStations,
    healthyRegistry,
    7,
    '2026-11-13T10:07:20Z',
    'offline'
  );
  assert.equal(offlineSnap.overallStatus, 'critical');
  assert.equal(offlineSnap.broker.state, 'disconnected');
  assert.equal(offlineSnap.broker.shortLabel, 'Rozłączono');
  assert.equal(offlineSnap.broker.pingMs, 0);
  assert.equal(offlineSnap.broker.throughputMsgPerMin, 0);
  assert.equal(offlineSnap.broker.activeClientsCount, 0);
  assert.equal(offlineSnap.mqttEdgeConnected, 0);
  assert.equal(offlineSnap.tlsIngestConnected, 1);
  assert.equal(offlineSnap.streams[0].connectionState, 'handshake_blocked');
  assert.equal(offlineSnap.streams[0].handshakeLatencyMs, 0);

  const reconnectingSnap = computeMqttMtlsStreamHealth(
    healthyStations,
    healthyRegistry,
    8,
    '2026-11-13T10:07:24Z',
    'reconnecting'
  );
  assert.equal(reconnectingSnap.overallStatus, 'degraded');
  assert.equal(reconnectingSnap.broker.state, 'reconnecting');
  assert.equal(reconnectingSnap.broker.shortLabel, 'Łączenie…');
  assert.equal(reconnectingSnap.mqttEdgeConnected, 0);
});

test('exportWormLogsToCsv exports chronological WORM log stream, escapes quotes, and flags tampered blocks', () => {
  const emptyCsv = exportWormLogsToCsv([]);
  assert.equal(
    emptyCsv,
    'Log_ID,Czas_UTC,Komponent,Poziom,Stacja,Podpis_Ed25519_Wazny,Tresc_Zdarzenia,Poprzedni_Hash_SHA256,Biezacy_Hash_SHA256,Status_Lancucha_WORM'
  );

  const genesisHash = '0'.repeat(64);
  const w1 = createWormLogEntry(
    1,
    '2026-11-12T13:50:00Z',
    'Collector-Ed25519',
    'INFO',
    'aq-ustka-001',
    'Pakiet #1 "zweryfikowany", PM2.5=9.4',
    genesisHash,
    true
  );
  const w2 = createWormLogEntry(
    2,
    '2026-11-12T13:55:00Z',
    'Anomaly-L2-Security',
    'CRITICAL',
    'aq-gdansk-001',
    'Odrzucono spoofing MITM',
    w1.payloadHash,
    false
  );

  // Pass out-of-order to verify chronological logId sorting
  const validCsv = exportWormLogsToCsv([w2, w1]);
  const lines = validCsv.split('\n');
  assert.equal(lines.length, 3);
  assert.ok(lines[1].startsWith('"1","2026-11-12T13:50:00Z","Collector-Ed25519","INFO","aq-ustka-001","TRUE"'));
  assert.ok(lines[1].includes('"Pakiet #1 ""zweryfikowany"", PM2.5=9.4"'));
  assert.ok(lines[1].endsWith('"VALID"'));
  assert.ok(lines[2].startsWith('"2","2026-11-12T13:55:00Z","Anomaly-L2-Security","CRITICAL","aq-gdansk-001","FALSE"'));
  assert.ok(lines[2].endsWith('"VALID"'));

  // Tamper entry #1 message without recomputing payloadHash
  const tamperedW1 = { ...w1, message: 'Zmodyfikowany log' };
  const tamperedCsv = exportWormLogsToCsv([tamperedW1, w2]);
  const tamperedLines = tamperedCsv.split('\n');
  assert.ok(tamperedLines[1].endsWith('"TAMPERED"'));
  assert.ok(tamperedLines[2].endsWith('"VALID"'));
});

test('filterWormLogEntries filters by search query, severity level, source device, and UTC timestamp range', () => {
  const genesisHash = '0'.repeat(64);
  const w1 = createWormLogEntry(
    1,
    '2026-11-12T13:45:00Z',
    'MQTT-Broker-mTLS',
    'INFO',
    'aq-ustka-001',
    'Zestawiono sesję TLS 1.3 dla Ustka',
    genesisHash,
    true
  );
  const w2 = createWormLogEntry(
    2,
    '2026-11-12T13:54:42Z',
    'Anomaly-L2-Security',
    'CRITICAL',
    'aq-gdansk-001',
    'ODRZUCONO PAKIET ZERO TRUST: spoofing PM2.5',
    w1.payloadHash,
    false
  );
  const w3 = createWormLogEntry(
    3,
    '2026-11-12T13:56:15Z',
    'Anomaly-L1-Spatial',
    'WARN',
    'aq-slupsk-002',
    'Podwyższony gradient PM2.5 w Słupsku',
    w2.payloadHash,
    true
  );
  const w4 = createWormLogEntry(
    4,
    '2026-11-12T14:10:00Z',
    'API-Ingest',
    'INFO',
    'gios-ustka-02',
    'Synchronizacja referencyjna GIOŚ',
    w3.payloadHash,
    true
  );

  const logs = [w1, w2, w3, w4];

  // Distinct sorted source devices
  assert.deepEqual(extractWormSourceDevices(logs), [
    'aq-gdansk-001',
    'aq-slupsk-002',
    'aq-ustka-001',
    'gios-ustka-02',
  ]);

  // No active filters returns all logs
  assert.equal(filterWormLogEntries(logs, {}).length, 4);

  // Severity level filter
  const criticalOnly = filterWormLogEntries(logs, { level: 'CRITICAL' });
  assert.deepEqual(criticalOnly.map((e) => e.logId), [2]);

  const warnOnly = filterWormLogEntries(logs, { level: 'WARN' });
  assert.deepEqual(warnOnly.map((e) => e.logId), [3]);

  // Source device filter
  const ustkaOnly = filterWormLogEntries(logs, { stationCode: 'aq-ustka-001' });
  assert.deepEqual(ustkaOnly.map((e) => e.logId), [1]);

  // Search query across message, component, logId, and hash
  assert.deepEqual(
    filterWormLogEntries(logs, { searchQuery: 'spoofing' }).map((e) => e.logId),
    [2]
  );
  assert.deepEqual(
    filterWormLogEntries(logs, { searchQuery: '#3' }).map((e) => e.logId),
    [3]
  );
  assert.deepEqual(
    filterWormLogEntries(logs, { searchQuery: w4.payloadHash.slice(0, 12) }).map((e) => e.logId),
    [4]
  );

  // UTC timestamp range filter (datetime-local style without Z, inclusive minute bounds)
  const rangeFiltered = filterWormLogEntries(logs, {
    fromTimestamp: '2026-11-12T13:54',
    toTimestamp: '2026-11-12T13:56',
  });
  assert.deepEqual(rangeFiltered.map((e) => e.logId), [2, 3]);

  // Combined filters
  const combined = filterWormLogEntries(logs, {
    level: 'INFO',
    stationCode: 'gios-ustka-02',
    fromTimestamp: '2026-11-12T14:00:00Z',
    searchQuery: 'GIOŚ',
  });
  assert.deepEqual(combined.map((e) => e.logId), [4]);
});

test('computeAnomalyRiskCategorySummary groups anomalies into Urządzenie, Podpis, and Sieć and filters by riskCategory', () => {
  const sampleList = [
    {
      anomalyId: 'r1',
      time: '2026-11-12T13:54:42Z',
      stationId: 'st-gdansk',
      stationCode: 'aq-gdansk-001',
      region: 'Trójmiasto' as const,
      sensorId: 's-1',
      type: 'spoofing' as const,
      level: 2 as const,
      severity: 'critical' as const,
      score: 0.994,
      description: 'Modyfikacja Ed25519 MITM',
      details: { measuredPm25: 164, expectedRange: [10, 25] as [number, number], signatureOk: false, mitigationAction: 'Blocked' },
      isResolved: false,
    },
    {
      anomalyId: 'r2',
      time: '2026-11-12T13:56:15Z',
      stationId: 'st-slupsk',
      stationCode: 'aq-slupsk-002',
      region: 'Słupsk' as const,
      sensorId: 's-2',
      type: 'physical' as const,
      level: 1 as const,
      severity: 'medium' as const,
      score: 0.682,
      description: 'Korelacja przestrzenna Ustka-Słupsk',
      details: { measuredPm25: 22.4, expectedRange: [10, 20] as [number, number], signatureOk: true, mitigationAction: 'Logged' },
      isResolved: false,
    },
    {
      anomalyId: 'r3',
      time: '2026-11-12T12:30:00Z',
      stationId: 'st-gdynia',
      stationCode: 'aq-gdynia-001',
      region: 'Trójmiasto' as const,
      sensorId: 's-3',
      type: 'sensor_fault' as const,
      level: 2 as const,
      severity: 'high' as const,
      score: 0.845,
      description: 'Dryft komory optycznej SPS30',
      details: { measuredPm25: 68.5, expectedRange: [12, 24] as [number, number], signatureOk: true, mitigationAction: 'Quarantined' },
      isResolved: true,
    },
    {
      anomalyId: 'r4',
      time: '2026-11-10T21:18:05Z',
      stationId: 'st-slupsk-1',
      stationCode: 'aq-slupsk-001',
      region: 'Słupsk' as const,
      sensorId: 's-4',
      type: 'spoofing' as const,
      level: 2 as const,
      severity: 'critical' as const,
      score: 0.988,
      description: 'Atak Replay MQTT przy ważnym podpisie',
      details: { measuredPm25: 19.8, expectedRange: [14, 24] as [number, number], signatureOk: true, mitigationAction: 'Nonce rejected' },
      isResolved: true,
    },
  ];

  assert.equal(classifyAnomalyRiskCategory(sampleList[0]), 'Podpis');
  assert.equal(classifyAnomalyRiskCategory(sampleList[1]), 'Sieć');
  assert.equal(classifyAnomalyRiskCategory(sampleList[2]), 'Urządzenie');
  assert.equal(classifyAnomalyRiskCategory(sampleList[3]), 'Sieć');

  const summary = computeAnomalyRiskCategorySummary(sampleList);
  assert.equal(summary.totalCount, 4);
  assert.equal(summary.dominantCategory, 'Sieć');
  assert.equal(summary.slices.length, 3);

  const deviceSlice = summary.slices.find((s) => s.category === 'Urządzenie');
  const sigSlice = summary.slices.find((s) => s.category === 'Podpis');
  const netSlice = summary.slices.find((s) => s.category === 'Sieć');

  assert.equal(deviceSlice?.count, 1);
  assert.equal(deviceSlice?.percentage, 25);
  assert.equal(sigSlice?.count, 1);
  assert.equal(sigSlice?.unresolvedCount, 1);
  assert.equal(netSlice?.count, 2);
  assert.equal(netSlice?.percentage, 50);

  const onlyNetwork = filterAnomalies(sampleList, { riskCategory: 'Sieć' });
  assert.deepEqual(onlyNetwork.map((a) => a.anomalyId), ['r2', 'r4']);

  const onlySignature = filterAnomalies(sampleList, { riskCategory: 'Podpis' });
  assert.deepEqual(onlySignature.map((a) => a.anomalyId), ['r1']);
});

test('buildLastHourPomorskieAqiSeries generates 13 5-minute points, tracks subregions, and excludes tampered stations', () => {
  const slupskStation: StationNode = {
    ...sampleStation,
    stationId: 'st-slupsk',
    stationCode: 'aq-slupsk-001',
    region: 'Słupsk',
    aqi: 40,
    latestData: { ...sampleData, pm25: 20.0, pm10: 34.0 },
    historyPm25: [16.5, 17.2, 18.4, 19.1, 19.4, 20.0],
    historyPm10: [29.4, 30.8, 32.1, 33.5, 33.8, 34.0],
  };

  const gdanskStation: StationNode = {
    ...sampleStation,
    stationId: 'st-gdansk',
    stationCode: 'aq-gdansk-001',
    region: 'Trójmiasto',
    aqi: 52,
    latestData: { ...sampleData, pm25: 26.0, pm10: 44.0 },
    historyPm25: [21.0, 22.1, 23.4, 24.9, 25.1, 26.0],
    historyPm10: [37.5, 39.2, 41.0, 43.8, 43.2, 44.0],
  };

  const tamperedStation: StationNode = {
    ...sampleStation,
    stationId: 'st-tamper',
    stationCode: 'aq-gdynia-001',
    region: 'Trójmiasto',
    aqi: 220,
    signatureStatus: 'tampered',
  };

  const summary = buildLastHourPomorskieAqiSeries(
    [sampleStation, slupskStation, gdanskStation, tamperedStation],
    {
      anchorIso: '2026-11-12T14:00:00Z',
      warningThreshold: 45,
      criticalThreshold: 90,
    }
  );

  assert.equal(summary.points.length, 13);
  assert.equal(summary.points[0].timeLabel, '13:00');
  assert.equal(summary.points[12].timeLabel, '14:00');
  assert.equal(summary.trustedStationCount, 3);
  assert.equal(summary.excludedUntrustedCount, 1);
  assert.equal(summary.warningThreshold, 45);
  assert.equal(summary.criticalThreshold, 90);
  // Final point matches verified mean of [23, 40, 52] = 38 (excluding tampered 220)
  assert.equal(summary.currentPomorskieAqi, 38);
  assert.equal(summary.points[12].ustkaAqi, 23);
  assert.equal(summary.points[12].slupskAqi, 40);
  assert.equal(summary.points[12].trojmiastoAqi, 52);
  assert.equal(summary.regionMetrics.length, 3);
  assert.ok(summary.fluctuationSpreadAqi >= 29);
});

test('buildPomeraniaPollutionHeatmapField computes locality averages across AQI/PM2.5/PM10 and excludes tampered stations', () => {
  const slupsk1: StationNode = {
    ...sampleStation,
    stationCode: 'aq-slupsk-001',
    region: 'Słupsk',
    location: { lat: 54.4641, lon: 17.0285 },
    aqi: 40,
    latestData: { ...sampleData, pm25: 20.0, pm10: 36.0 },
  };
  const slupsk2: StationNode = {
    ...sampleStation,
    stationCode: 'aq-slupsk-002',
    region: 'Słupsk',
    location: { lat: 54.4782, lon: 17.0419 },
    aqi: 60,
    latestData: { ...sampleData, pm25: 30.0, pm10: 54.0 },
  };
  const gdanskTampered: StationNode = {
    ...sampleStation,
    stationCode: 'aq-gdansk-001',
    region: 'Trójmiasto',
    location: { lat: 54.3808, lon: 18.6062 },
    aqi: 250,
    latestData: { ...sampleData, pm25: 195.0, pm10: 260.0 },
    signatureStatus: 'tampered',
  };

  const aqiField = buildPomeraniaPollutionHeatmapField(
    [sampleStation, slupsk1, slupsk2, gdanskTampered],
    'aqi',
    0
  );
  assert.equal(aqiField.trustedStationCount, 3);
  assert.equal(aqiField.excludedUntrustedCount, 1);
  assert.equal(aqiField.locationAverages.length, 2);
  const slupskAvg = aqiField.locationAverages.find((l) => l.localityId === 'slupsk');
  assert.equal(slupskAvg?.stationCount, 2);
  assert.equal(slupskAvg?.avgAqi, 50);
  assert.equal(aqiField.peakLocalityName, 'Słupsk');
  assert.equal(aqiField.peakValue, 50);
  // 3 individual stations + 1 centroid aggregate for Słupsk
  assert.equal(aqiField.points.length, 4);

  const pm25Field = buildPomeraniaPollutionHeatmapField(
    [sampleStation, slupsk1, slupsk2, gdanskTampered],
    'pm25',
    0
  );
  assert.equal(pm25Field.unit, 'µg/m³');
  assert.equal(pm25Field.locationAverages.find((l) => l.localityId === 'slupsk')?.activeMetricValue, 25);
});


test('exportDashboardMeasurementsToAuditCsv exports audit-ready measurements with Zero Trust metadata, escaping, and counts', () => {
  const emptyResult = exportDashboardMeasurementsToAuditCsv({
    stations: [],
    thresholds: { warningThreshold: 50, criticalThreshold: 100 },
    exportedAtIso: '2026-11-13T10:07:00Z',
  });
  assert.equal(emptyResult.recordCount, 0);
  assert.equal(emptyResult.filename, 'pomorskie-pomiary-audyt-2026-11-13T10-07-00Z.csv');
  assert.equal(emptyResult.csv.split('\n').length, 1);
  assert.ok(emptyResult.csv.startsWith('Eksport_UTC,Kod_Stacji,Nazwa_Stacji,Region'));
  assert.equal(emptyResult.reportSha256.length, 64);

  const warningStation: StationNode = {
    ...sampleStation,
    stationCode: 'aq-slupsk-002',
    name: '=SUM(1,2) "Słupsk", Zatorze',
    region: 'Słupsk',
    aqi: 68,
    aqiCategory: 'Umiarkowany',
    latestData: { ...sampleData, pm25: 34.2, pm10: 55.4, temp: -2.5 },
  };
  const revokedStation: StationNode = {
    ...sampleStation,
    stationCode: 'aq-gdansk-001',
    name: 'Gdańsk Śródmieście',
    region: 'Trójmiasto',
    aqi: 140,
    aqiCategory: 'Zły',
    mtlsCertSerial: '04:FF:00:11:22:99',
  };
  const wormEntry = createWormLogEntry(
    42,
    '2026-11-13T10:05:00Z',
    'Collector-Ed25519',
    'INFO',
    'aq-slupsk-002',
    'Zweryfikowano pakiet telemetryczny',
    '0'.repeat(64),
    true
  );

  const result = exportDashboardMeasurementsToAuditCsv({
    stations: [sampleStation, warningStation, revokedStation],
    thresholds: { warningThreshold: 50, criticalThreshold: 100 },
    wormLogs: [wormEntry],
    simulatedStationCodes: new Set(['aq-slupsk-002']),
    revokedCertSerials: new Set(['04:FF:00:11:22:99']),
    filters: {
      region: 'Słupsk',
      source: 'own',
      searchQuery: 'Zatorze',
    },
    exportedAtIso: '2026-11-13T10:07:00Z',
  });

  assert.equal(result.recordCount, 3);
  assert.equal(result.verifiedCount, 2);
  assert.equal(result.untrustedCount, 1);
  assert.equal(result.exceedanceCount, 1);
  assert.equal(result.reportSha256.length, 64);

  const lines = result.csv.split('\n');
  assert.equal(lines.length, 4);
  const headerCols = lines[0].split(',');
  assert.equal(headerCols.length, 44);

  // sampleStation -> NORM
  assert.ok(lines[1].includes('"aq-ustka-001"'));
  assert.ok(lines[1].includes('"NORM"'));
  assert.ok(lines[1].includes('"VERIFIED_ED25519_MTLS"'));

  // warningStation -> WARNING, formula guard on name starting with '=', numeric '-2.5' preserved without quote guard, WORM #42 linked
  assert.ok(lines[2].includes('"aq-slupsk-002"'));
  assert.ok(lines[2].includes('"\'=SUM(1,2) ""Słupsk"", Zatorze"'));
  assert.ok(lines[2].includes('"-2.5"'));
  assert.ok(lines[2].includes('"TRUE"'));
  assert.ok(lines[2].includes('"WARNING"'));
  assert.ok(lines[2].includes('"#42"'));
  assert.ok(lines[2].includes('"Zatorze"'));

  // revokedStation -> UNTRUSTED due to revoked CRL serial even with high AQI
  assert.ok(lines[3].includes('"aq-gdansk-001"'));
  assert.ok(lines[3].includes('"UNTRUSTED"'));
  assert.ok(lines[3].includes('"MTLS_CERT_REJECTED"'));
  assert.ok(lines[3].includes('"FALSE"'));
});

test('evaluateZeroTrustPacket handles S4 GPS Spoofing, S5 Flatline RN=0, 6 agents, and 10 diagnostic variables', () => {
  const header: TelemetryHeader = {
    sensorId: 'aq-ustka-001-sps30',
    stationCode: sampleStation.stationCode,
    region: sampleStation.region,
    location: { lat: 54.75, lon: 17.15 }, // > 18 km shift from registered Ustka location
    timestamp: '2026-11-12T14:00:00Z',
    nonce: 'nonce-gps-s4',
    firmware: 'v2.4.1-zt',
  };
  const canonical = canonicalizeTelemetryPayload(header, sampleData);
  const signature = signCanonicalPayloadEd25519(canonical, sampleStation.publicKeyHex);

  const s4Result = evaluateZeroTrustPacket({
    packet: {
      header,
      data: sampleData,
      signature,
      algorithm: 'Ed25519',
      mtlsClientCn: sampleStation.stationCode,
      mtlsValid: true,
    },
    station: sampleStation,
    ustkaBaselinePm25: 10.0,
    regionalNeighborMeanPm25: 10.5,
    usedNonces: new Set<string>(),
    referenceTimeIso: '2026-11-12T14:00:00Z',
    previousWormHash: '0'.repeat(64),
    nextWormLogId: 10,
    gpsSpoofed: true,
  });

  assert.equal(s4Result.acceptedIntoStorage, false);
  assert.equal(s4Result.gpsValid, false);
  assert.equal(s4Result.hitlRequired, true);
  assert.equal(s4Result.detectedAnomaly?.type, 'spoofing');
  assert.equal(s4Result.agentTraces?.length, 6);
  assert.equal(s4Result.agentTraces?.[2].status, 'fail');
  assert.equal(s4Result.diagnosticVariables?.sig, 'OK');
  assert.equal(s4Result.diagnosticVariables?.cert, 'OK');

  // S5 Flatline RN=0 test
  const validHeader: TelemetryHeader = {
    ...header,
    location: sampleStation.location,
    nonce: 'nonce-flatline-s5',
  };
  const flatCanon = canonicalizeTelemetryPayload(validHeader, sampleData);
  const flatSig = signCanonicalPayloadEd25519(flatCanon, sampleStation.publicKeyHex);
  const s5Result = evaluateZeroTrustPacket({
    packet: {
      header: validHeader,
      data: sampleData,
      signature: flatSig,
      algorithm: 'Ed25519',
      mtlsClientCn: sampleStation.stationCode,
      mtlsValid: true,
    },
    station: sampleStation,
    ustkaBaselinePm25: 10.0,
    regionalNeighborMeanPm25: 10.5,
    usedNonces: new Set<string>(),
    referenceTimeIso: '2026-11-12T14:00:00Z',
    previousWormHash: '0'.repeat(64),
    nextWormLogId: 11,
    flatlineRnZero: true,
  });

  assert.equal(s5Result.flatlineDetected, true);
  assert.equal(s5Result.detectedAnomaly?.type, 'sensor_fault');
  assert.equal(s5Result.diagnosticVariables?.rn, 0);
  assert.equal(s5Result.hitlRequired, true);
});

test('computeDsrEvaluationMetrics evaluates Precision > 0.90, FPR < 5%, and DD < 10 s', () => {
  const sampleAnom = evaluateZeroTrustPacket({
    packet: {
      header: {
        sensorId: 's1',
        stationCode: sampleStation.stationCode,
        region: sampleStation.region,
        location: sampleStation.location,
        timestamp: '2026-11-12T14:00:00Z',
        nonce: 'n1',
        firmware: 'v2.4.1',
      },
      data: sampleData,
      signature: 'bad-sig',
      algorithm: 'Ed25519',
      mtlsClientCn: sampleStation.stationCode,
      mtlsValid: true,
    },
    station: sampleStation,
    ustkaBaselinePm25: 10,
    regionalNeighborMeanPm25: 10,
    usedNonces: new Set<string>(),
    referenceTimeIso: '2026-11-12T14:00:00Z',
    previousWormHash: '0'.repeat(64),
    nextWormLogId: 1,
  }).detectedAnomaly!;

  const metricsOk = computeDsrEvaluationMetrics({
    anomalies: [sampleAnom, sampleAnom, sampleAnom, sampleAnom, sampleAnom, sampleAnom, sampleAnom, sampleAnom, sampleAnom, sampleAnom, sampleAnom],
    wormLogs: Array.from({ length: 40 }, (_, i) =>
      createWormLogEntry(i + 1, '2026-11-12T14:00:00Z', 'Collector-Ed25519', 'INFO', 'aq-ustka-001', 'ok', '0'.repeat(64), true)
    ),
    lastStepsLatencyMs: 18,
    falsePositivesCount: 1,
  });

  assert.equal(metricsOk.truePositives, 10);
  assert.equal(metricsOk.falsePositives, 1);
  assert.equal(metricsOk.meetsPrecisionTarget, true);
  assert.equal(metricsOk.meetsFprTarget, true);
  assert.equal(metricsOk.meetsDelayTarget, true);
});

test('thesis-concept dataset contains complete pillars, 6 agents, 13 abbreviations, 6 chapters, P1-P4, S1-S7, 10 variables, and IEEE [1]-[17]', () => {
  assert.equal(THESIS_INNOVATION_PILLARS.length, 5);
  assert.equal(THESIS_SIX_AGENTS.length, 6);
  assert.equal(THESIS_ABBREVIATIONS.length, 13);
  assert.equal(THESIS_CHAPTERS.length, 6);
  assert.equal(THESIS_RESEARCH_QUESTIONS.length, 4);
  assert.equal(THESIS_SCENARIOS.length, 7);
  assert.equal(THESIS_MODEL_VARIABLES.length, 10);
  assert.equal(THESIS_IEEE_BIBLIOGRAPHY.length, 17);

  const md = buildThesisConceptMarkdown();
  assert.ok(md.includes('Ed25519'));
  assert.ok(md.includes('S1'));
  assert.ok(md.includes('S7'));
  assert.ok(md.includes('P1'));
  assert.ok(md.includes('H4'));
  assert.ok(md.includes('[17]'));
  assert.ok(md.includes('17:00–22:00'));
});












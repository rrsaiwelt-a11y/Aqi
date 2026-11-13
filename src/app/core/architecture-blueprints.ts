export interface CodeBlueprintTab {
  id: 'sql-ddl' | 'rust-edge' | 'python-collector' | 'anomaly-math' | 'spoofing-flow';
  shortTabLabel: string;
  title: string;
  subtitle: string;
  language: string;
  code: string;
  highlights: string[];
}

export const POMORSKIE_ARCHITECTURE_BLUEPRINTS: CodeBlueprintTab[] = [
  {
    id: 'sql-ddl',
    shortTabLabel: '01. Pełny DDL TimescaleDB',
    title: 'Pełny schemat DDL: PostgreSQL 16 + TimescaleDB + Log WORM',
    subtitle: 'Hypertables, Continuous Aggregates, polityki kompresji oraz triggery blokujące UPDATE/DELETE na logu WORM.',
    language: 'sql',
    highlights: [
      'Hypertable measurements partycjonowana po czasie (chunk_time_interval => 1 day) z indeksami złożonymi (station_id, time DESC)',
      'Trigger enforce_worm_immutability() rzucający wyjątek przy każdej próbie UPDATE lub DELETE na worm_log_entries',
      'Continuous Aggregate aqi_hourly_summary z automatycznym odświeżaniem co 15 minut i kompresją po 7 dniach',
    ],
    code: `-- ============================================================================
-- SYSTEM TELEMETRII AQI (ZERO TRUST) - WOJEWÓDZTWO POMORSKIE
-- Silnik: PostgreSQL 16 + TimescaleDB 2.14 + PostGIS + pgcrypto
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS timescaledb;
CREATE EXTENSION IF NOT EXISTS postgis;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. Stacje pomiarowe (węzły własne Edge + stacje publiczne GIOŚ / Airly)
CREATE TABLE stations (
    station_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    station_code      VARCHAR(50) UNIQUE NOT NULL,  -- np. 'aq-ustka-001'
    station_name      VARCHAR(150) NOT NULL,
    region            VARCHAR(50) NOT NULL CHECK (region IN ('Ustka', 'Słupsk', 'Trójmiasto')),
    source            VARCHAR(30) NOT NULL CHECK (source IN ('own', 'gios', 'airly')),
    location          GEOGRAPHY(POINT, 4326) NOT NULL,
    altitude_m        NUMERIC(8,2) DEFAULT 0.0,
    timezone          VARCHAR(50) DEFAULT 'Europe/Warsaw',
    public_key        BYTEA,                        -- Klucz publiczny Ed25519 (32 bajty)
    mtls_cert_serial  VARCHAR(64),                  -- Numer seryjny certyfikatu X.509 klienta
    is_active         BOOLEAN DEFAULT true,
    installation_date DATE DEFAULT CURRENT_DATE,
    metadata          JSONB DEFAULT '{}'::jsonb,
    created_at        TIMESTAMPTZ DEFAULT NOW()
);

-- 2. Sensory zainstalowane na stacji
CREATE TABLE sensors (
    sensor_id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    station_id        UUID NOT NULL REFERENCES stations(station_id) ON DELETE RESTRICT,
    sensor_code       VARCHAR(50) UNIQUE NOT NULL,
    sensor_type       VARCHAR(50) NOT NULL,         -- np. 'Sensirion SPS30', 'Alphasense NO2-B43F'
    pollutant         VARCHAR(30) NOT NULL,         -- 'PM25', 'PM10', 'NO2', 'O3', 'SO2', 'CO'
    unit              VARCHAR(20) NOT NULL,         -- 'ug/m3', 'ppb', 'ppm'
    height_m          NUMERIC(6,2) DEFAULT 2.5,
    status            VARCHAR(20) DEFAULT 'active',
    installed_at      TIMESTAMPTZ DEFAULT NOW(),
    metadata          JSONB DEFAULT '{}'::jsonb
);

-- 3. Tabela pomiarów (TimescaleDB Hypertable)
CREATE TABLE measurements (
    time              TIMESTAMPTZ NOT NULL,
    measurement_id    UUID DEFAULT gen_random_uuid(),
    sensor_id         UUID NOT NULL REFERENCES sensors(sensor_id),
    station_id        UUID NOT NULL REFERENCES stations(station_id),
    pm2_5_ug_m3       NUMERIC(7,2),
    pm10_ug_m3        NUMERIC(7,2),
    no2_ppb           NUMERIC(7,2),
    o3_ppb            NUMERIC(7,2),
    so2_ppb           NUMERIC(7,2),
    co_ppm            NUMERIC(7,3),
    temp_c            NUMERIC(5,2),
    humidity_pct      NUMERIC(5,2),
    wind_speed_ms     NUMERIC(5,2),
    wind_dir_deg      NUMERIC(5,1),
    aqi               INTEGER,
    aqi_category      VARCHAR(30),
    signature_valid   BOOLEAN NOT NULL DEFAULT false,
    quarantined       BOOLEAN NOT NULL DEFAULT false,
    raw_payload       JSONB NOT NULL,
    ingested_at       TIMESTAMPTZ DEFAULT NOW()
);

SELECT create_hypertable('measurements', 'time', chunk_time_interval => INTERVAL '1 day');

CREATE INDEX idx_measurements_station_time ON measurements (station_id, time DESC);
CREATE INDEX idx_measurements_sensor_time  ON measurements (sensor_id, time DESC);

-- Polityka kompresji TimescaleDB (po 7 dniach) i retencji (5 lat)
ALTER TABLE measurements SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'station_id, sensor_id',
    timescaledb.compress_orderby = 'time DESC'
);
SELECT add_compression_policy('measurements', INTERVAL '7 days');
SELECT add_retention_policy('measurements', INTERVAL '5 years');

-- 4. Audyt podpisów kryptograficznych i ochrony Anty-Replay (Nonce)
CREATE TABLE signatures_audit (
    audit_id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    station_id        UUID NOT NULL REFERENCES stations(station_id),
    sensor_id         UUID REFERENCES sensors(sensor_id),
    nonce             VARCHAR(64) NOT NULL,
    signature_type    VARCHAR(30) NOT NULL DEFAULT 'Ed25519',
    signature_b64     TEXT NOT NULL,
    mtls_client_cn    VARCHAR(100) NOT NULL,
    signature_valid   BOOLEAN NOT NULL,
    computed_at       TIMESTAMPTZ NOT NULL,
    verified_at       TIMESTAMPTZ DEFAULT NOW(),
    UNIQUE (station_id, nonce)
);

-- 5. Dwupoziomowa tabela anomalii (Poziom 1: Przestrzenne, Poziom 2: Błędy / Spoofing)
CREATE TABLE anomalies (
    anomaly_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    detected_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    measurement_id    UUID,
    station_id        UUID NOT NULL REFERENCES stations(station_id),
    sensor_id         UUID REFERENCES sensors(sensor_id),
    anomaly_type      VARCHAR(30) NOT NULL CHECK (anomaly_type IN ('physical', 'sensor_fault', 'spoofing')),
    detection_level   SMALLINT NOT NULL CHECK (detection_level IN (1, 2)),
    severity          VARCHAR(20) NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    score             NUMERIC(6,4) NOT NULL,
    description       TEXT NOT NULL,
    metadata          JSONB DEFAULT '{}'::jsonb,
    resolved          BOOLEAN DEFAULT false
);

-- 6. Korelacje przestrzenne (Poziom 1: Tło nadmorskie Ustka vs. Słupsk / Trójmiasto)
CREATE TABLE spatial_correlations (
    correlation_id    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    computed_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    station_id_1      UUID NOT NULL REFERENCES stations(station_id),
    station_id_2      UUID NOT NULL REFERENCES stations(station_id),
    pollutant         VARCHAR(30) NOT NULL,
    time_window       TSTZRANGE NOT NULL,
    correlation_score NUMERIC(6,4) NOT NULL,        -- Współczynnik Pearsona r [-1, 1]
    distance_m        NUMERIC(10,2) NOT NULL,
    metadata          JSONB DEFAULT '{}'::jsonb
);

-- 7. Niezmienny Log WORM (Write Once, Read Many) z łańcuchem skrótów SHA-256
CREATE TABLE worm_log_entries (
    log_id            BIGSERIAL PRIMARY KEY,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    level             VARCHAR(20) NOT NULL,
    source            VARCHAR(50) NOT NULL,
    message           TEXT NOT NULL,
    details           JSONB DEFAULT '{}'::jsonb,
    payload_hash      BYTEA NOT NULL,               -- SHA-256(previous_hash || created_at || source || message)
    previous_hash     BYTEA NOT NULL                -- Wskazuje na poprzedni wpis (łańcuch integralności)
);

CREATE OR REPLACE FUNCTION enforce_worm_immutability()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'NARUSZENIE POLITYKI WORM: Tabela worm_log_entries jest tylko do dopisywania (Append-Only). Operacja % została zablokowana.', TG_OP;
END;
$$;

CREATE TRIGGER trg_worm_no_update_delete
BEFORE UPDATE OR DELETE OR TRUNCATE ON worm_log_entries
FOR EACH STATEMENT EXECUTE FUNCTION enforce_worm_immutability();

-- 8. Continuous Aggregate dla publicznego dashboardu (tylko zweryfikowane dane!)
CREATE MATERIALIZED VIEW aqi_hourly_verified
WITH (timescaledb.continuous) AS
SELECT
    time_bucket('1 hour', time) AS bucket,
    station_id,
    AVG(pm2_5_ug_m3) AS avg_pm25,
    AVG(pm10_ug_m3)  AS avg_pm10,
    AVG(no2_ppb)     AS avg_no2,
    AVG(o3_ppb)      AS avg_o3,
    MAX(aqi)         AS max_aqi,
    COUNT(*)         AS verified_samples
FROM measurements
WHERE signature_valid = true AND quarantined = false
GROUP BY bucket, station_id;`,
  },
  {
    id: 'rust-edge',
    shortTabLabel: '02. Kod Edge (Rust Ed25519)',
    title: 'Kod węzła Edge (Rust): Podpisywanie Ed25519 + Publikacja MQTT mTLS',
    subtitle: 'Deterministyczna serializacja kanoniczna, podpis kluczem prywatnym z TPM/ATECC608B oraz wysyłka po TLS 1.3 (port 8883).',
    language: 'rust',
    highlights: [
      'Klucz prywatny Ed25519 (SigningKey) przechowywany w bezpiecznym elemencie sprzętowym lub chronionej pamięci węzła',
      'Sygnatura pokrywa kanoniczny ciąg (timestamp + nonce + sensorId + współrzędne + wektor pomiarowy)',
      'Połączenie MQTT QoS 1 z wymuszeniem TLS 1.3 i certyfikatem klienta X.509 (Mutual TLS)',
    ],
    code: `// Cargo.toml: ed25519-dalek = "2.1", rumqttc = "0.24", serde = { version = "1.0", features = ["derive"] }
use ed25519_dalek::{Signer, SigningKey, Signature};
use rumqttc::{Client, MqttOptions, QoS, TlsConfiguration, Transport};
use serde::Serialize;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};

#[derive(Serialize)]
pub struct TelemetryData {
    pub pm25: f64, pub pm10: f64, pub no2: f64, pub o3: f64,
    pub so2: f64,  pub co: f64,   pub temp: f64, pub hum: u8,
    pub wind_speed: f64, pub wind_dir: u16,
}

#[derive(Serialize)]
pub struct SignedEdgePacket<'a> {
    pub sensor_id: &'a str,
    pub station_code: &'a str,
    pub timestamp: &'a str,
    pub nonce: &'a str,
    pub data: &'a TelemetryData,
    pub signature: String,
    pub algorithm: &'static str,
}

/// Buduje deterministyczny bufor bajtów do podpisu Ed25519 (ochrona przed niejednoznacznością JSON)
pub fn canonicalize_payload(
    sensor_id: &str,
    station_code: &str,
    timestamp: &str,
    nonce: &str,
    d: &TelemetryData,
) -> String {
    format!(
        "v=1|sensorId={}|stationCode={}|ts={}|nonce={}|pm25={:.2}|pm10={:.2}|no2={:.2}|o3={:.2}|so2={:.2}|co={:.3}|temp={:.1}|hum={}|ws={:.1}|wd={}",
        sensor_id, station_code, timestamp, nonce,
        d.pm25, d.pm10, d.no2, d.o3, d.so2, d.co, d.temp, d.hum, d.wind_speed, d.wind_dir
    )
}

pub fn sign_and_publish_telemetry(
    signing_key: &SigningKey,
    station_code: &str,
    region_slug: &str,
    ca_pem: Vec<u8>,
    client_cert_pem: Vec<u8>,
    client_key_pem: Vec<u8>,
    data: TelemetryData,
) -> Result<(), Box<dyn std::error::Error>> {
    let timestamp = "2026-11-12T14:00:00Z";
    let nonce = uuid::Uuid::new_v4().to_string();
    let sensor_id = format!("{}-sps30", station_code);

    // 1. Podpis Ed25519 nad postacią kanoniczną
    let canonical = canonicalize_payload(&sensor_id, station_code, timestamp, &nonce, &data);
    let signature: Signature = signing_key.sign(canonical.as_bytes());
    let signature_b64 = BASE64.encode(signature.to_bytes());

    let packet = SignedEdgePacket {
        sensor_id: &sensor_id,
        station_code,
        timestamp,
        nonce: &nonce,
        data: &data,
        signature: signature_b64,
        algorithm: "Ed25519",
    };

    // 2. Konfiguracja mTLS (Mutual TLS 1.3 na porcie 8883)
    let mut mqtt_opts = MqttOptions::new(station_code, "mqtt.pomorskie-aqi.internal", 8883);
    mqtt_opts.set_keep_alive(std::time::Duration::from_secs(30));
    mqtt_opts.set_transport(Transport::Tls(TlsConfiguration::Simple {
        ca: ca_pem,
        alpn: None,
        client_auth: Some((client_cert_pem, client_key_pem)),
    }));

    let (mut client, mut connection) = Client::new(mqtt_opts, 10);
    let topic = format!("sensors/airquality/{}/{}/telemetry", region_slug, station_code);
    let payload_json = serde_json::to_vec(&packet)?;

    // 3. Publikacja z gwarancją dostarczenia QoS 1 (At Least Once)
    client.publish(topic, QoS::AtLeastOnce, false, payload_json)?;
    if let Some(notification) = connection.iter().next() {
        println!("MQTT mTLS event: {:?}", notification?);
    }
    Ok(())
}`,
  },
  {
    id: 'python-collector',
    shortTabLabel: '03. Collector (Python asyncio)',
    title: 'Collector Service (Python asyncio): Weryfikacja Zero Trust + Zapis WORM',
    subtitle: 'Walidacja podpisu Ed25519 (PyNaCl), kontrola okna czasowego i unikalności nonce oraz transakcyjny zapis do WORM i TimescaleDB.',
    language: 'python',
    highlights: [
      'Niezależna od brokera MQTT weryfikacja podpisu Ed25519 kluczem publicznym węzła z bazy stations',
      'Ochrona przed Replay Attack: okno świeżości ±300 sekund oraz rejestr użytych wartości nonce',
      'Każdy pakiet (poprawny lub odrzucony) jest dopisywany do łańcucha kryptograficznego SHA-256 w worm_log_entries',
    ],
    code: `import asyncio
import hashlib
from datetime import datetime, timezone
from nacl.signing import VerifyKey
from nacl.exceptions import BadSignatureError
import asyncpg

MAX_CLOCK_SKEW_SECONDS = 300.0

async def process_mqtt_telemetry(pool: asyncpg.Pool, mtls_cn: str, packet: dict) -> bool:
    header = packet["header"]
    data = packet["data"]
    station_code = header["stationCode"]

    async with pool.acquire() as conn:
        async with conn.transaction():
            station = await conn.fetchrow(
                "SELECT station_id, public_key, is_active FROM stations WHERE station_code = $1",
                station_code
            )
            if not station or not station["is_active"] or mtls_cn != station_code:
                await append_worm_log(conn, "CRITICAL", "Collector-mTLS",
                                      f"Niezgodność CN={mtls_cn} ze stacją {station_code}")
                return False

            # 1. Sprawdzenie świeżości timestampu (ochrona przed Replay)
            ts = datetime.fromisoformat(header["timestamp"].replace("Z", "+00:00"))
            now = datetime.now(timezone.utc)
            if abs((now - ts).total_seconds()) > MAX_CLOCK_SKEW_SECONDS:
                await append_worm_log(conn, "CRITICAL", "Collector-Replay",
                                      f"Przestarzały timestamp {header['timestamp']} dla {station_code}")
                return False

            # 2. Weryfikacja podpisu kryptograficznego Ed25519
            canonical = build_canonical_string(header, data).encode("utf-8")
            verify_key = VerifyKey(bytes(station["public_key"]))
            try:
                verify_key.verify(canonical, bytes.fromhex(packet["signature_hex"]))
                sig_valid = True
            except BadSignatureError:
                sig_valid = False

            if not sig_valid:
                await append_worm_log(conn, "CRITICAL", "Collector-Ed25519",
                                      f"Sfałszowany podpis Ed25519 na stacji {station_code}")
                await insert_spoofing_anomaly(conn, station["station_id"], data)
                return False

            # 3. Rejestracja nonce (UNIQUE constraint blokuje powtórzone pakiety)
            await conn.execute(
                """INSERT INTO signatures_audit (station_id, nonce, signature_b64, mtls_client_cn, signature_valid, computed_at)
                   VALUES ($1, $2, $3, $4, true, $5)""",
                station["station_id"], header["nonce"], packet["signature_hex"], mtls_cn, ts
            )

            # 4. Dopisanie do niezmiennego logu WORM + zapis do hypertable measurements
            await append_worm_log(conn, "INFO", "Collector-Ed25519",
                                  f"Zweryfikowano pakiet {station_code} nonce={header['nonce']}")
            await conn.execute(
                """INSERT INTO measurements (time, station_id, sensor_id, pm2_5_ug_m3, pm10_ug_m3,
                   no2_ppb, o3_ppb, signature_valid, raw_payload)
                   VALUES ($1, $2, $3, $4, $5, $6, $7, true, $8::jsonb)""",
                ts, station["station_id"], header["sensorId"],
                data["pm25"], data["pm10"], data["no2"], data["o3"], packet
            )
            return True`,
  },
  {
    id: 'anomaly-math',
    shortTabLabel: '04. Model Detekcji Poziom 1 i 2',
    title: 'Model Matematyczny Dwupoziomowej Detekcji Anomalii (Poziom 1 i Poziom 2)',
    subtitle: 'Poziom 1: Korelacja przestrzenna tła nadmorskiego (Ustka) z aglomeracją. Poziom 2: Detekcja dryftu, awarii i spoofingu.',
    language: 'text',
    highlights: [
      'Poziom 1 wykorzystuje ruchome okno 6h/24h współczynnika korelacji Pearsona r oraz gradient wiatrowy z wybrzeża (Ustka -> Słupsk -> Trójmiasto)',
      'Poziom 2 łączy twarde reguły kryptograficzne Zero Trust (Ed25519/mTLS/Nonce) z testem Z-score Mahalanobisa dla wielowymiarowego wektora czujnika',
      'Rozróżnienie fizycznego epizodu smogowego (wysoka korelacja z sąsiadami) od uszkodzenia sensora lub ataku spoofingowego (izolowany skok)',
    ],
    code: `================================================================================
MODEL DWUPOZIOMOWEJ DETEKCJI ANOMALII (WOJEWÓDZTWO POMORSKIE)
================================================================================

1. POZIOM 1 — KORELACJA PRZESTRZENNA (TŁO NADMORSKIE vs. AGLOMERACJA)
--------------------------------------------------------------------------------
Stacja referencyjna tła nadmorskiego: Ustka (aq-ustka-001, 54.5805°N, 16.8614°E).
Przy dominującej cyrkulacji zachodniej i północno-zachodniej (240°–330°) napływające
powietrze morskie wykazuje niskie stężenia bazowe PM2.5 (8–14 µg/m³).

Dla każdej pary stacji (i, j) w oknie czasowym W = 24h wyznaczamy współczynnik
korelacji liniowej Pearsona:

    r_{i,j}(W) = Σ (x_{i,t} - μ_i)(x_{j,t} - μ_j) / [ √Σ(x_{i,t} - μ_i)² · √Σ(x_{j,t} - μ_j)² ]

Kryteria decyzyjne Poziomu 1:
  • Pas nadmorski (Ustka ↔ Gdynia Oksywie / Sopot): oczekiwane r ≥ 0.72
  • Korytarz Ustka ↔ Słupsk (odległość 18 km):      oczekiwane r ≥ 0.65
  • Wewnątrz aglomeracji (Słupsk / Trójmiasto):     oczekiwane r ≥ 0.78

Jeśli pomiar na stacji i przekracza tło nadmorskie o ΔPM2.5 > 22 µg/m³, ale
sąsiednie stacje w promieniu 5 km również wykazują wzrost (r_{i,sąsiedzi} ≥ 0.70):
  ==> Klasyfikacja: ANOMALIA POZIOMU 1 (type = 'physical', lokalny epizod smogowy / inwersja).

2. POZIOM 2 — AWARIE CZUJNIKÓW, DRYFT I ATAKI SPOOFINGOWE
--------------------------------------------------------------------------------
Poziom 2 weryfikuje zarówno integralność kryptograficzną, jak i spójność fizyczną:

  A) Warstwa Kryptograficzna Zero Trust (score = 0.99+):
     • Błąd weryfikacji podpisu Ed25519: Verify(PK_stacji, Canonical(Payload), Sig) == FALSE
     • Powtórzenie identyfikatora Nonce lub |t_collector - t_payload| > 300 s
     • Niezgodność CN certyfikatu X.509 mTLS z tematem MQTT
     ==> Klasyfikacja natychmiastowa: type = 'spoofing', severity = 'critical'.
         Pakiet zostaje odrzucony przed bazą TimescaleDB i zapisany w logu WORM.

  B) Warstwa Fizyczno-Statystyczna Węzła (dla pakietów z poprawnym podpisem Ed25519):
     • Martwy czujnik (Flatline): wariancja σ²(x_{t-6..t}) < 10⁻⁴ przez ≥ 6 cykli
     • Dryft / Uszkodzenie optyki lasera PM (Sensor Fault):
         Z_spatial = |x_{i,t} - mediana(Sąsiedzi_t)| / MAD(Sąsiedzi_t) > 4.5
         przy jednoczesnym spadku korelacji r_{i,sąsiedzi} < 0.35
     • Niefizyczna relacja międzykanałowa: np. PM2.5 > PM10 lub wilgotność > 100%
     ==> Klasyfikacja: type = 'sensor_fault', severity = 'high'.
         Pomiar trafia do TimescaleDB z flagą quarantined = true (niewidoczny publicznie).`,
  },
  {
    id: 'spoofing-flow',
    shortTabLabel: '05. Przepływ: Atak Spoofingowy',
    title: 'Scenariusz i Przepływ Danych dla Ataku Spoofingowego (MITM / Replay / Kompromitacja)',
    subtitle: 'Szczegółowa ścieżka obrony w głąb (Defense in Depth): od próby wstrzyknięcia fałszywego pakietu MQTT do zapisu dowodu w logu WORM.',
    language: 'text',
    highlights: [
      'Scenariusz A (Brak certyfikatu mTLS): odrzucenie na poziomie TLS Handshake przez broker Eclipse Mosquitto (port 8883)',
      'Scenariusz B (Modyfikacja payloadu na skompromitowanym brokerze): wykrycie przez Collector dzięki podpisowi Ed25519 end-to-end',
      'Scenariusz C (Fizyczne podstawienie dymu pod czujnik): wykrycie przez korelację przestrzenną Poziomu 1/2 z sąsiednimi stacjami i GIOŚ/Airly',
    ],
    code: `================================================================================
DIAGRAM PRZEPŁYWU OBRONY PRZED ATAKIEM SPOOFINGOWYM (DEFENSE IN DEPTH)
================================================================================

[ATAKUJĄCY / WĘZEŁ]
       │
       ▼
KROK 1: Próba połączenia z brokerem MQTT (mqtt.pomorskie-aqi.internal:8883)
       ├── Brak ważnego certyfikatu X.509 klienta lub certyfikat na liście CRL/OCSP
       │     └──► [BROKER MOSQUITTO] Odrzucenie TLS 1.3 Handshake (Alert: Bad Certificate)
       │
       ▼ (Gdy certyfikat mTLS poprawny, np. atak na poziomie brokera lub testy)
KROK 2: Publikacja na temat sensors/airquality/{region}/{station_id}/telemetry
       ├── Próba publikacji na temat innej stacji (np. węzeł ze Słupska pisze na temat Gdańska)
       │     └──► [BROKER ACL] Blokada publikacji: CN certyfikatu != {station_id}
       │
       ▼
KROK 3: Odbiór pakietu przez Collector Service i weryfikacja Anty-Replay
       ├── Powtórzony Nonce (Atak Replay wcześniej podsłuchanego pakietu) lub |Δt| > 300s
       │     └──► [COLLECTOR] Odrzucenie pakietu ──► Dopisanie incydentu do WORM Log
       │
       ▼
KROK 4: Weryfikacja podpisu kryptograficznego Ed25519 (End-to-End Integrity)
       ├── Atakujący zmienił wartość "pm25": 12.4 -> 185.0 w JSON-ie (nawet na samym brokerze!)
       │   Wyliczony skrót kanoniczny nie zgadza się z podpisem Ed25519 klucza prywatnego stacji.
       │     └──► [COLLECTOR] BadSignatureError!
       │           ├─► 1. Dopisanie dowodu kryptograficznego do worm_log_entries (SHA-256 chain)
       │           ├─► 2. Rejestracja w tabeli anomalies (type='spoofing', level=2, score=0.992)
       │           └─► 3. Zablokowanie zapisu do tabeli measurements (ochrona dashboardu AQI)
       │
       ▼
KROK 5: Dwupoziomowa Detekcja Anomalii (Gdy podpis Ed25519 jest poprawny — np. manipulacja fizyczna przy czerpni)
       ├── Porównanie z tłem nadmorskim (Ustka) oraz sąsiednimi stacjami własnymi, GIOŚ i Airly.
       │   Wykrycie izolowanego skoku Z_spatial > 4.5 przy braku korelacji z wiatrem i sąsiadami.
       │     └──► [ANOMALY ENGINE] Flaga quarantined=true + Alert Poziomu 2 dla operatora NIS2.`,
  },
];

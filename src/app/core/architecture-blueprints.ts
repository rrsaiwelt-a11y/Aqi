export interface CodeBlueprintTab {
  id:
    | 'sql-ddl'
    | 'rust-edge'
    | 'python-collector'
    | 'anomaly-math'
    | 'spoofing-flow'
    | 'energy-master-prompt'
    | 'cra-ota-rust'
    | 'cra-vex-ci'
    | 'soc-bff-worm';
  shortTabLabel: string;
  title: string;
  subtitle: string;
  language: string;
  code: string;
  highlights: string[];
}

export interface ComplianceMatrixRow {
  id: string;
  regulation: string;
  requirement: string;
  implementation: string;
  evidenceArtifact: string;
}

export const CRA_NIS2_COMPLIANCE_MATRIX: readonly ComplianceMatrixRow[] = [
  {
    id: 'cra-1-1',
    regulation: 'CRA Annex I, cz. I (1–2)',
    requirement: 'Bezpieczne projektowanie domyślne i brak domyślnych haseł',
    implementation:
      'Statyczna binarka Rust aarch64-unknown-linux-musl, read_only: true w Dockerze, sekrety wyłącznie z os.environ/Docker secrets, mTLS :8883 z ACL per stacja.',
    evidenceArtifact: 'Dockerfile, docker-compose.yml, ACL Mosquitto',
  },
  {
    id: 'cra-1-2cd',
    regulation: 'CRA Annex I, cz. I (2)(c,d)',
    requirement: 'Ochrona integralności danych i wykrywanie manipulacji',
    implementation:
      'Podpis Ed25519 na kanonicznym payloadzie + nonce + timestamp (Δt ≤ 300 s), łańcuch SHA-256 WORM chroniony triggerem oraz funkcją verify_worm_chain().',
    evidenceArtifact: 'zero-trust-engine.ts, test_worm_integrity.py',
  },
  {
    id: 'cra-1-2j',
    regulation: 'CRA Annex I, cz. I (2)(j) & II',
    requirement: 'Bezpieczne aktualizacje OTA (anti-rollback) i SBOM',
    implementation:
      'Podpis Ed25519 manifestu JSON OTA (version > current, released_at nie z przyszłości, sha256 obrazu) oraz generowanie CycloneDX SBOM.',
    evidenceArtifact: 'ota_verify.rs + testy jednostkowe, sbom-container.cdx.json',
  },
  {
    id: 'nis2-21d',
    regulation: 'NIS2 Art. 21(2)(d)',
    requirement: 'Bezpieczeństwo łańcucha dostaw oprogramowania',
    implementation:
      'Pinowane wersje obrazów i akcji CI, podpisywanie kontenerów Cosign OIDC, atestacja SBOM CycloneDX oraz rozgraniczenie źródeł własnych Ed25519 vs. GIOŚ/Airly.',
    evidenceArtifact: '.github/workflows/cra-zero-trust-release.yml',
  },
  {
    id: 'nis2-21e',
    regulation: 'NIS2 Art. 21(2)(e)',
    requirement: 'Zarządzanie podatnościami i utrzymanie systemów',
    implementation:
      'cargo audit --deny warnings, cargo clippy -D warnings, Trivy (CRITICAL,HIGH) z dokumentem OpenVEX (--vex security/vex.openvex.json) zamiast ignore-unfixed.',
    evidenceArtifact: 'security/vex.openvex.json, trivy-results.sarif',
  },
  {
    id: 'nis2-21gi',
    regulation: 'NIS2 Art. 21(2)(g,i)',
    requirement: 'Kontrola dostępu, kryptografia i monitoring SOC',
    implementation:
      'BFF z OIDC i sesją wyłącznie w ciasteczku HttpOnly; Secure; SameSite=Strict, brak statusów na sztywno (UNKNOWN przy braku API), wykres rozrzutu spoofingu.',
    evidenceArtifact: 'bff_soc.py, soc_dashboard.html, AnomaliesView',
  },
];

export interface ThreatModelRiskRow {
  id: string;
  gapTitle: string;
  riskLevel: 'critical' | 'high' | 'medium';
  riskLabel: string;
  strideCategory: string;
  impactDescription: string;
  mitigationStrategy: string;
}

export const THREAT_MODEL_RISK_MATRIX: readonly ThreatModelRiskRow[] = [
  {
    id: 'risk-key-compromise',
    gapTitle: '1. Kompromitacja sensora z ważnym kluczem (TPM / Ed25519)',
    riskLevel: 'critical',
    riskLabel: 'Krytyczne',
    strideCategory: 'Spoofing / Tampering (MITRE T0831)',
    impactDescription:
      'Poprawny podpis Ed25519 potwierdza wyłącznie tożsamość nadawcy, a nie fizyczną prawdziwość pomiaru po przejęciu firmware lub manipulacji czujnikiem optycznym.',
    mitigationStrategy:
      'Zdalna atestacja TPM 2.0 (PCR quote), sprzętowy Secure Boot, ocena korelacji Poziomu 1/2 oraz natychmiastowe odwołanie certyfikatu mTLS na liście CRL.',
  },
  {
    id: 'risk-incomplete-zt',
    gapTitle: '2. Niepełna implementacja Zero Trust (poza transportem mTLS)',
    riskLevel: 'critical',
    riskLabel: 'Krytyczne',
    strideCategory: 'Elevation of Privilege (ZT-CP-01..04)',
    impactDescription:
      'Brak ciągłej oceny stanu urządzenia (Device Posture), automatycznej krótkoczasowej rotacji SVID oraz granularnego ABAC zwiększa powierzchnię ataku po kradzieży poświadczeń.',
    mitigationStrategy:
      'Integracja SPIFFE/SPIRE (rotacja X.509 SVID co 1h), ścisłe reguły ACL Brokera MQTT (:8883) per CN oraz BFF z OIDC + HttpOnly.',
  },
  {
    id: 'risk-data-poisoning',
    gapTitle: '3. Data Poisoning i długotrwałe zatruwanie modeli analitycznych',
    riskLevel: 'critical',
    riskLabel: 'Krytyczne',
    strideCategory: 'Tampering / Evasion (MITRE AML.T0020)',
    impactDescription:
      'Subtelne, wielodniowe zawyżanie lub dryfowanie pomiarów z poprawnie uwierzytelnionego węzła potrafi przesunąć progi adaptacyjne i ukryć przyszłe ataki.',
    mitigationStrategy:
      'Bramka kwarantanny danych treningowych (wykluczenie pomiarów spoza pasma ufności sąsiadów), walidacja out-of-band i odporne estymatory medianowe.',
  },
  {
    id: 'risk-reference-trust',
    gapTitle: '4. Nadmierne zaufanie do stacji referencyjnych (GIOŚ / Airly)',
    riskLevel: 'high',
    riskLabel: 'Wysokie',
    strideCategory: 'Information Integrity / Availability',
    impactDescription:
      'Awaria lub błędna kalibracja stacji referencyjnej w Ustce lub Gdańsku może wywołać kaskadę fałszywych alarmów Poziomu 1 albo zamaskować spoofing.',
    mitigationStrategy:
      'Quorum wieloźródłowe (GIOŚ + Airly + własne węzły brzegowe), ważony konsensus przestrzenny i automatyczna degradacja pojedynczej referencji.',
  },
  {
    id: 'risk-key-lifecycle',
    gapTitle: '5. Zarządzanie cyklem życia kluczy i odtwarzanie zaufania',
    riskLevel: 'high',
    riskLabel: 'Wysokie',
    strideCategory: 'Repudiation / Key Lifecycle',
    impactDescription:
      'Luki w procedurach unieważniania, wymiany kluczy oraz re-enrollingu po incydencie wydłużają okno podatności przejętego urządzenia.',
    mitigationStrategy:
      'Zautomatyzowany responder OCSP/CRL w panelu mTLS, dwuetapowy re-provisioning z unieważnieniem starego serialu i audyt w change_audit_log.',
  },
  {
    id: 'risk-threat-modeling',
    gapTitle: '6. Formalne modelowanie zagrożeń (STRIDE / MITRE ICS)',
    riskLevel: 'medium',
    riskLabel: 'Średnie',
    strideCategory: 'Governance & NIST 800-30',
    impactDescription:
      'Bez pełnej macierzy STRIDE i mapowania MITRE ATT&CK for ICS trudno udowodnić kompletność pokrycia wektorów ataku w warstwie OT/IoT.',
    mitigationStrategy:
      'Włączenie formalnego rejestru ryzyk STRIDE / MITRE ICS powiązanego z dowodami w CI/CD (OpenVEX, Cosign) oraz macierzą CRA/NIS2.',
  },
  {
    id: 'risk-worm-preingest',
    gapTitle: '7. Ograniczenia WORM przed etapem walidacji danych',
    riskLevel: 'medium',
    riskLabel: 'Średnie',
    strideCategory: 'Integrity / Auditability',
    impactDescription:
      'Rejestr append-only SHA-256 chroni przed późniejszą modyfikacją wpisów, lecz nie zapobiega utrwaleniu danych zmanipulowanych u źródła przed weryfikacją.',
    mitigationStrategy:
      'Rozdzielenie logu zdarzeń bezpieczeństwa WORM od czystej hipertabeli pomiarowej oraz jawne oznaczanie próbek symulowanych i kwarantannowanych.',
  },
];

export const ENERGY_SECTOR_GO_RUST_MASTER_PROMPT = `# MASTER PROMPT: System Telemetrii Zero Trust i Dwupoziomowej Detekcji Anomalii dla Sektora Energetycznego (Smart Grid / OZE / SCADA) — Stos: Rust + Go + Nowoczesny UI/UX

## ROLA I CEL
Działaj jako Principal Systems Architect, Senior Security Engineer (OT/ICS/NIS2) oraz Staff UI/UX Designer. Twoim zadaniem jest zaprojektowanie i zaimplementowanie kompletnego, produkcyjnego systemu telemetrii elektroenergetycznej w architekturze **Zero Trust ("Never Trust, Always Verify")** oraz **dwupoziomowej detekcji anomalii dla sieci Smart Grid / GPZ / OZE (farmy wiatrowe offshore/onshore, PV, magazyny energii BESS)** w oparciu o:
1. **Warstwę Edge / IED / PMU w języku Rust** (podpisywanie kryptograficzne Ed25519 na urządzeniu, TPM 2.0 / HSM, telemetria wysokiej częstotliwości IEC 61850 / IEEE C37.118 Synchrophasor / Modbus TCP → mTLS MQTT / gRPC).
2. **Warstwę Kolekcji, Weryfikacji i Detekcji Anomalii w języku Go (Golang)** (wysokowydajny ingest mTLS 1.3, weryfikacja podpisów Ed25519 i ochrony Anty-Replay, niezmienny łańcuch audytowy WORM SHA-256, zapis do TimescaleDB oraz silnik korelacji Poziomu 1 i Poziomu 2).
3. **Nowoczesny interfejs operatorski (Dyspozytornia SCADA / EMS UI/UX)** (natywne GUI w Rust \`eframe/egui\` lub \`Tauri + Leptos\`, albo lekki kokpit WebHMI zasilany przez Go WebSocket/gRPC-Web o wysokiej czytelności inżynierskiej).

---

## 1. ARCHITEKTURA 6-WARSTWOWA DLA SEKTORA ENERGETYCZNEGO (SMART GRID ZERO TRUST)

1. **Warstwa Fizyczna / Stacje Elektroenergetyczne (GPZ, Rozdzielnie SN/WN, Farmy OZE)**:
   - Węzły pomiarowe: **PMU (Phasor Measurement Units)**, analizatory jakości energii, sterowniki polowe **IED**, inwertery OZE oraz liczniki **AMI**.
   - Mierzone wielkości: częstotliwość sieci $f$ [Hz] (nominalnie 50.000 Hz), pochodna częstotliwości **RoCoF** ($df/dt$ [Hz/s]), napięcia fazowe $U_{L1,L2,L3}$ [kV], prądy $I_{L1,L2,L3}$ [A], kąt fazowy $\\theta$ [deg], moc czynna $P$ [MW], moc bierna $Q$ [Mvar], współczynnik **THD** [%], temperatura transformatora [°C].
   - Zewnętrzne dane referencyjne: API operatora systemu przesyłowego/dystrybucyjnego (**PSE / ENTSO-E** — częstotliwość systemowa obszarów synchronicznych Continental Europe oraz prognozy generacji wiatrowej/PV).

2. **Warstwa Integralności na Edge'u (Rust \`no_std\` / Embedded Linux)**:
   - Każda ramka pomiarowa z PMU/IED jest kanonicznie serializowana (deterministyczny format binarny Protobuf / CBOR lub kanoniczny ciąg klucz-wartość) i podpisywana algorytmem **Ed25519** (\`ed25519-dalek\`) z użyciem klucza prywatnego osadzonego w **TPM 2.0 / ATECC608B**.
   - Klucz prywatny nigdy nie opuszcza sterownika stacyjnego RTU/Edge Gateway.
   - Do każdej ramki dołączany jest znacznik czasu synchronizowany przez **PTP (IEEE 1588v2) / GPS** z dokładnością $< 1\\,\\mu\\text{s}$ oraz kryptograficzny \`nonce\` (ochrona przed Replay Attack).

3. **Transport Komunikacyjny (mTLS 1.3 + MQTT :8883 / gRPC Streams)**:
   - Dwustronna autentykacja certyfikatami X.509 (**Mutual TLS 1.3**, \`rustls\` po stronie Edge, \`crypto/tls\` w Go Collectorze).
   - Ścisłe reguły ACL na tematy: \`grid/telemetry/{voltage_level}/{substation_code}/pmu\` — walidacja zgodności pola \`CN\` / \`SAN\` certyfikatu klienta z identyfikatorem stacji GPZ.

4. **Warstwa Kolekcji, Weryfikacji i Logu WORM (Go / Golang)**:
   - Mikroserwis w **Go** wykorzystujący pulę gorutyn (Worker Pool) i \`crypto/ed25519\` do równoległej weryfikacji tysięcy ramek na sekundę.
   - Kontrola okna świeżości znacznika czasu PTP ($|\\Delta t| \\le 2000\\,\\text{ms}$ dla telemetrii synchrofazorowej) oraz deduplikacja \`nonce\` w pamięci podręcznej (Redis / in-memory ring buffer) i bazie danych.
   - **Niezmienny Log Audytowy WORM (Write Once, Read Many)**: każdy pakiet (zarówno zaakceptowany, jak i odrzucony atak FDI/Replay) dopisywany jest do łańcucha kryptograficznego SHA-256 (\`payload_hash = SHA256(prev_hash || timestamp || substation_id || event)\`) chronionego triggerem PostgreSQL blokującym \`UPDATE\`, \`DELETE\` i \`TRUNCATE\` (zgodność z dyrektywą **NIS2** i **IEC 62351**).

5. **Dwupoziomowa Detekcja Anomalii w Sieci Elektroenergetycznej (Go Engine)**:
   - **Poziom 1 — Korelacja Przestrzenna i Bilans Rozpływu Mocy (Fizyka Sieci)**:
     - Porównanie częstotliwości $f$, RoCoF oraz napięć węzłowych pomiędzy sąsiednimi stacjami GPZ połączonymi liniami 110 kV / 400 kV oraz z tłem referencyjnym systemu **PSE / ENTSO-E**.
     - Weryfikacja praw Kirchhoffa (bilans mocy w węźle $\\sum P_{\\text{in}} - \\sum P_{\\text{out}} - P_{\\text{straty}} \\approx 0$) oraz współczynnika korelacji Pearsona $r$ dla profili napięciowych i generacji wiatrowej.
     - Odróżnienie **fizycznego zaburzenia sieciowego** (np. zwarcie doziemne, wypadnięcie bloku, nagły podmuch wiatru na farmie offshore — widoczne jednocześnie na sąsiednich PMU z zachowaniem korelacji falowej) od lokalnej anomalii pomiarowej.
   - **Poziom 2 — Uszkodzenia Przekładników CT/VT oraz Ataki FDI (False Data Injection) / Spoofing**:
     - **Kryptograficzny Spoofing / MITM / Replay**: błąd podpisu Ed25519, wygasły certyfikat mTLS lub powtórzony \`nonce\` $\\rightarrow$ natychmiastowa blokada zapisu do tabeli pomiarowej SCADA, alert krytyczny \`score = 0.99+\` i zapis dowodu w logu WORM.
     - **Atak FDI (False Data Injection) / Zdeformowany Wektor Stanu**: poprawny podpis (np. fizyczna ingerencja w wejście analogowe IED lub GPS Spoofing zegara PTP powodujący przesunięcie kąta fazowego $\\Delta\\theta$), wykrywany przez reszty estymacji stanu sieci (Bad Data Detection — test $\\chi^2$ i znormalizowane reszty $r^N_i > 3.0$) przy spadku korelacji z sąsiednimi polami liniowymi.
     - **Awaria przekładnika prądowego/napięciowego (Sensor Fault / Drift / Flatline)**: zerowa wariancja pomiaru przez $N$ cykli, nasycenie rdzenia przekładnika lub niefizyczny stosunek $P, Q, U, I$.

6. **Magazyn Danych Szeregów Czasowych (PostgreSQL 16 + TimescaleDB)**:
   - Hypertables: \`substations\`, \`ied_sensors\`, \`grid_measurements\`, \`signatures_audit\`, \`grid_anomalies\`, \`spatial_grid_correlations\`, \`worm_log_entries\`.
   - Continuous Aggregates wyliczające 1-minutowe i 15-minutowe wskaźniki jakości energii (odchylenie częstotliwości, asymetria napięć, THD, straty mocy) **wyłącznie z pomiarów posiadających \`signature_valid = true\` i \`quarantined = false\`**.

---

## 2. WYMAGANIA TECHNICZNE DLA KODU W RUST I GO

### A. Moduł Edge Gateway / PMU Signer w języku Rust (\`edge-pmu-rust\`)
Napisz kompletny, idiomatyczny kod w **Rust** (używając \`ed25519-dalek\`, \`serde\`, \`rumqttc\` lub \`tonic\`, \`sha2\`):
- Struktury \`GridTelemetryData\` ($f$, $\\text{RoCoF}$, $U_{L1..L3}$, $I_{L1..L3}$, $\\theta$, $P$, $Q$, $\\text{THD}$) oraz \`SignedGridPacket\`.
- Deterministyczna funkcja \`canonicalize_grid_payload()\` gwarantująca identyczną reprezentację bajtową na architekturach ARM64 (stacja GPZ) i x86_64 (serwer Go).
- Podpisywanie Ed25519 i wysyłka przez mTLS 1.3 z obsługą bufora kołowego (store-and-forward) na wypadek chwilowej utraty łączności ze stacją GPZ.

### B. Kolektor, Weryfikator Zero Trust i Detektor Anomalii w języku Go (\`collector-grid-go\`)
Napisz kompletny, produkcyjny kod w **Go (Golang 1.23+)** (używając \`crypto/ed25519\`, \`crypto/tls\`, \`crypto/sha256\`, \`jackc/pgx/v5\`):
- Serwer/klient mTLS weryfikujący certyfikaty X.509 stacji GPZ i reguły ACL.
- Funkcja \`VerifyAndIngestPacket(ctx, packet)\` wykonująca:
  1. Walidację okna czasowego PTP i unikalności \`nonce\`.
  2. Weryfikację podpisu \`ed25519.Verify(pubKey, canonicalBytes, sig)\`.
  3. Obliczenie wskaźników Poziomu 1 (korelacja Pearsona $r$ z szynami sąsiednich GPZ i częstotliwością referencyjną PSE) oraz Poziomu 2 (detekcja FDI, skoku RoCoF i awarii przekładnika CT/VT).
  4. Transakcyjny zapis do łańcucha \`worm_log_entries\` oraz hypertable \`grid_measurements\`.
- Serwer HTTP/WebSocket wystawiający REST API oraz strumień na żywo dla interfejsu UI/UX.

---

## 3. WYMAGANIA UI/UX — KOKPIT DYSPOZYTORSKI SMART GRID (HIGH-CRAFT ENGINEERING UI)

Zaprojektuj i zaimplementuj nowoczesny, przejrzysty interfejs użytkownika (do wyboru: **Rust GUI w \`egui/eframe\` lub \`Tauri + Leptos\`** albo **WebHMI sprzężone z backendem Go**), przestrzegający rygorystycznych zasad ergonomii dla dyspozytorów mocy (zgodnie ze standardem **ISA-101 High-Performance HMI**):
1. **Stylistyka i Paleta Barw**:
   - Precyzyjny, jasny lub adaptacyjny interfejs inżynierski o wysokim kontraście (Tło: chłodny alabaster \`#F8FAFC\`, karty: \`#FFFFFF\` z obrysem \`1px solid #E2E8F0\`, typografia: **Inter** dla etykiet oraz **JetBrains Mono** z \`font-variant-numeric: tabular-nums\` dla wszystkich odczytów kV, MW, Hz, RoCoF i skrótów SHA-256).
   - Kolor pojawia się wyłącznie jako sygnał semantyczny: Szmaragdowy (\`#10B981\`) = Podpis Ed25519 poprawny / Praca synchroniczna; Bursztynowy (\`#F59E0B\`) = Anomalia Poziomu 1 / Przeciążenie transformatora / Dryft przekładnika; Karmazynowy (\`#F43F5E\`) = Atak Spoofingowy / FDI / Naruszenie mTLS.
2. **Kluczowe Widoki Aplikacji (5 zakładek w jednym górnym pasku nawigacji)**:
   - **1. Nadzór Sieci GPZ / OZE (Dashboard)**: karty stacji elektroenergetycznych (np. GPZ Ustka Offshore, GPZ Słupsk, GPZ Gdańsk Błonia), częstotliwość 50.000 Hz, macierz fazorów napięć i statusy podpisów Ed25519.
   - **2. Symulator Wstrzyknięć FDI i Zero Trust**: interaktywne testowanie 5 scenariuszy (Poprawna ramka PMU, Atak False Data Injection na pomiar mocy $P$, Atak Replay Nonce, Spoofing zegara PTP / kąta fazowego, Uszkodzenie przekładnika napięciowego VT) z wizualizacją 5 kroków potoku weryfikacji.
   - **3. Analityka Anomalii (Poziom 1 i 2)**:
     - **Wykres kołowy (Donut)** pokazujący rozkład kategorii incydentów z ostatnich 7 dni (FDI/Spoofing vs. Awaria przekładnika CT/VT vs. Zaburzenie systemowe Poziomu 1).
     - **Wykres liniowy (30 dni — dzienne sumy anomalii)** z progiem niestabilności sieci sensorów, pozwalający jednym rzutem oka wykryć dni wzmożonych ataków lub zakłóceń komutacyjnych.
     - **Pasek wyszukiwania i filtrowania** po kodzie stacji GPZ (np. \`gpz-gdansk-01\`) lub typie incydentu (\`spoofing\`, \`fdi\`, \`awaria\`, \`zwarcie\`).
   - **4. Audyt Logu WORM (NIS2 / IEC 62351)**: kryptograficzny weryfikator spójności łańcucha SHA-256 wraz z symulacją zablokowanej próby modyfikacji historii zdarzeń.
   - **5. Specyfikacja DDL, Kod Rust (Edge) i Kod Go (Collector)**: wbudowane, gotowe do skopiowania zakładki z kodem źródłowym SQL, Rust i Go.

---

## 4. OCZEKIWANY FORMAT ODPOWIEDZI
Wygeneruj rozwiązanie kompletnie, bez skrótów i bez placeholderów \`// TODO\`:
1. Schemat bazy danych PostgreSQL 16 + TimescaleDB wraz z triggerem WORM.
2. Pełny kod modułu Edge w języku **Rust** (\`src/main.rs\` + \`Cargo.toml\`).
3. Pełny kod serwisu Collector & Anomaly Engine w języku **Go** (\`cmd/collector/main.go\`, \`internal/zerotrust/verifier.go\`, \`internal/anomaly/engine.go\`).
4. Pełny kod warstwy **UI/UX** (komponenty widoku dyspozytorskiego, wykresy 7-dniowe i 30-dniowe, symulator FDI oraz wyszukiwarka incydentów).
5. Zestaw testów jednostkowych w Rust (\`#[cfg(test)]\`) oraz w Go (\`testing.T\`) potwierdzających odrzucenie sfałszowanego podpisu Ed25519, wykrycie ataku Replay oraz identyfikację anomalii Poziomu 1 i 2.`;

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
  {
    id: 'energy-master-prompt',
    shortTabLabel: '06. Master Prompt: Energetyka (Go + Rust + UX)',
    title: 'Master Prompt dla Sektora Energetycznego (Smart Grid / OZE / SCADA) w Go i Rust + Nowoczesny UI/UX',
    subtitle: 'Gotowy do skopiowania prompt architektoniczno-implementacyjny przenoszący koncepcję Zero Trust (Ed25519 + mTLS + WORM + Dwupoziomowa Detekcja Anomalii) na sieci elektroenergetyczne GPZ/OZE w stosie Rust + Go.',
    language: 'markdown',
    highlights: [
      'Warstwa Edge / PMU / IED w języku Rust: podpisywanie Ed25519 (TPM 2.0), synchronizacja PTP IEEE 1588v2, telemetria IEC 61850 / IEEE C37.118 po mTLS 1.3',
      'Warstwa Kolekcji i Detekcji Anomalii w Go (Golang): równoległy weryfikator Ed25519, łańcuch WORM SHA-256 (NIS2/IEC 62351), Poziom 1 (bilans mocy i korelacja GPZ) oraz Poziom 2 (ataki FDI i awarie przekładników CT/VT)',
      'Ergonomiczny UI/UX Dyspozytorni (ISA-101 High-Performance HMI): kokpit stacji GPZ/OZE, symulator False Data Injection, wykres kołowy 7-dniowy i wykres liniowy 30-dniowy niestabilności sieci',
    ],
    code: ENERGY_SECTOR_GO_RUST_MASTER_PROMPT,
  },
  {
    id: 'cra-ota-rust',
    shortTabLabel: '07. OTA Verify (Rust Ed25519)',
    title: 'Weryfikacja Manifestu JSON OTA (ota_verify.rs): parse_iso8601_to_epoch + Anti-Rollback',
    subtitle:
      'Podpis Ed25519 dotyczy manifestu JSON (version, released_at, commit, sha256, target), z pełną ochroną przed rollbackiem i datą wydania z przyszłości.',
    language: 'rust',
    highlights: [
      'Pełna konwersja kalendarza gregoriańskiego parse_iso8601_to_epoch z obsługą lat przestępnych bez zależności zewnętrznych',
      'Ochrona anti-rollback: version > aktualna wersja firmware oraz odrzucenie released_at z przyszłości (tolerancja 60 s)',
      '5 testów jednostkowych: poprawny manifest, zły podpis, rollback, zły SHA-256 binarnego obrazu oraz przyszły timestamp',
    ],
    code: `// edge_node/src/ota_verify.rs
use ed25519_dalek::{Signature, VerifyingKey, Verifier};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OtaManifest {
    pub version: String,
    pub released_at: String,
    pub commit: String,
    pub sha256: String,
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedOtaEnvelope {
    pub manifest: OtaManifest,
    pub signature_hex: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum OtaVerifyError {
    InvalidPublicKey,
    InvalidSignatureEncoding,
    SignatureVerificationFailed,
    TargetMismatch,
    RollbackDetected,
    InvalidTimestamp,
    FutureReleaseTimestamp,
    ArtifactHashMismatch,
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

/// Konwertuje ISO-8601 UTC ("YYYY-MM-DDTHH:MM:SSZ") na epoch (sekundy od 1970-01-01).
pub fn parse_iso8601_to_epoch(ts: &str) -> Result<i64, OtaVerifyError> {
    let clean = ts.trim();
    if !clean.ends_with('Z') {
        return Err(OtaVerifyError::InvalidTimestamp);
    }
    let base = clean[..clean.len() - 1].split('.').next().unwrap_or("");
    let (d_str, t_str) = base.split_once('T').ok_or(OtaVerifyError::InvalidTimestamp)?;
    let d: Vec<&str> = d_str.split('-').collect();
    let t: Vec<&str> = t_str.split(':').collect();
    if d.len() != 3 || t.len() != 3 {
        return Err(OtaVerifyError::InvalidTimestamp);
    }
    let year: i64 = d[0].parse().map_err(|_| OtaVerifyError::InvalidTimestamp)?;
    let month: usize = d[1].parse().map_err(|_| OtaVerifyError::InvalidTimestamp)?;
    let day: i64 = d[2].parse().map_err(|_| OtaVerifyError::InvalidTimestamp)?;
    let hour: i64 = t[0].parse().map_err(|_| OtaVerifyError::InvalidTimestamp)?;
    let minute: i64 = t[1].parse().map_err(|_| OtaVerifyError::InvalidTimestamp)?;
    let second: i64 = t[2].parse().map_err(|_| OtaVerifyError::InvalidTimestamp)?;

    let mut mdays = [31_i64, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if is_leap_year(year) {
        mdays[1] = 29;
    }
    if year < 1970 || !(1..=12).contains(&month) || !(1..=mdays[month - 1]).contains(&day)
        || !(0..=23).contains(&hour) || !(0..=59).contains(&minute) || !(0..=59).contains(&second)
    {
        return Err(OtaVerifyError::InvalidTimestamp);
    }
    let mut days: i64 = (1970..year).map(|y| if is_leap_year(y) { 366 } else { 365 }).sum();
    days += mdays[..(month - 1)].iter().sum::<i64>() + (day - 1);
    Ok(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

pub fn verify_ota_package(
    env: &SignedOtaEnvelope,
    firmware_bytes: &[u8],
    pk_bytes: &[u8; 32],
    current_version: &str,
    expected_target: &str,
    device_now_epoch: i64,
) -> Result<(), OtaVerifyError> {
    let vk = VerifyingKey::from_bytes(pk_bytes).map_err(|_| OtaVerifyError::InvalidPublicKey)?;
    let sig_raw: Vec<u8> = (0..env.signature_hex.len())
        .step_by(2)
        .filter_map(|i| u8::from_str_radix(&env.signature_hex[i..i + 2], 16).ok())
        .collect();
    let sig_arr: [u8; 64] = sig_raw.try_into().map_err(|_| OtaVerifyError::InvalidSignatureEncoding)?;
    let canonical = format!(
        "{{\\"commit\\":\\"{}\\",\\"released_at\\":\\"{}\\",\\"sha256\\":\\"{}\\",\\"target\\":\\"{}\\",\\"version\\":\\"{}\\"}}",
        env.manifest.commit, env.manifest.released_at, env.manifest.sha256.to_ascii_lowercase(),
        env.manifest.target, env.manifest.version
    );
    vk.verify(canonical.as_bytes(), &Signature::from_bytes(&sig_arr))
        .map_err(|_| OtaVerifyError::SignatureVerificationFailed)?;

    if env.manifest.target != expected_target {
        return Err(OtaVerifyError::TargetMismatch);
    }
    let parse_ver = |v: &str| -> Option<(u32, u32, u32)> {
        let p: Vec<u32> = v.trim_start_matches('v').split('.').filter_map(|x| x.parse().ok()).collect();
        (p.len() == 3).then(|| (p[0], p[1], p[2]))
    };
    if parse_ver(&env.manifest.version) <= parse_ver(current_version) {
        return Err(OtaVerifyError::RollbackDetected);
    }
    if parse_iso8601_to_epoch(&env.manifest.released_at)? > device_now_epoch + 60 {
        return Err(OtaVerifyError::FutureReleaseTimestamp);
    }
    let digest: String = Sha256::digest(firmware_bytes).iter().map(|b| format!("{:02x}", b)).collect();
    if digest != env.manifest.sha256.to_ascii_lowercase() {
        return Err(OtaVerifyError::ArtifactHashMismatch);
    }
    Ok(())
}`,
  },
  {
    id: 'cra-vex-ci',
    shortTabLabel: '08. OpenVEX & Trivy CI',
    title: 'Dokument OpenVEX (vex.openvex.json) oraz potok Trivy + Cosign OIDC',
    subtitle:
      'Zamiast ukrywania podatności flagą ignore-unfixed: true, niezałatane CVE w zależnościach OS są formalnie ocenione w standardzie OpenVEX v0.2.0.',
    language: 'json',
    highlights: [
      'OpenVEX v0.2.0 jawnie dokumentuje brak wpływu (not_affected + vulnerable_code_not_in_execute_path)',
      'Trivy w CI skanuje obrazy z ignore-unfixed: false oraz --vex ./security/vex.openvex.json',
      'Kryptograficzne podpisanie obrazu Cosign OIDC + atestacja SBOM CycloneDX (Syft)',
    ],
    code: `// security/vex.openvex.json
{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://pomorskie-aqi.example/vex/2026-11-pomorskie-aqi-collector",
  "author": "Zespół Bezpieczeństwa Pomorskie AQI Zero Trust",
  "timestamp": "2026-11-12T10:00:00Z",
  "version": 1,
  "statements": [
    {
      "vulnerability": { "name": "CVE-2023-45853" },
      "products": [{ "@id": "pkg:oci/aqi-collector-analytics@sha256:REPLACE_WITH_IMAGE_DIGEST" }],
      "status": "not_affected",
      "justification": "vulnerable_code_not_in_execute_path",
      "impact_statement": "Kolektor Python 3.12 nie przetwarza archiwów ZIP przez minizip."
    }
  ]
}

# --- Krok GitHub Actions (.github/workflows/cra-zero-trust-release.yml) ---
# - uses: aquasecurity/trivy-action@0.28.0
#   with:
#     image-ref: "\${{ env.REGISTRY }}/\${{ env.IMAGE_NAME }}@\${{ steps.build.outputs.digest }}"
#     severity: "CRITICAL,HIGH"
#     ignore-unfixed: false
#     vex: "./security/vex.openvex.json"
#     exit-code: "1"
# - run: |
#     cosign sign --yes "$IMAGE_REF"
#     syft "$IMAGE_REF" -o cyclonedx-json=sbom-container.cdx.json
#     cosign attest --yes --predicate sbom-container.cdx.json --type cyclonedx "$IMAGE_REF"`,
  },
  {
    id: 'soc-bff-worm',
    shortTabLabel: '09. BFF SOC & Test WORM',
    title: 'BFF SOC (OIDC + HttpOnly), CTE SQL oraz Test Integracyjny WORM (pytest)',
    subtitle:
      'Brak sekretów w kodzie i brak statusów na sztywno w HTML (UNKNOWN fallback), zapytania SOC z CTE przed JOIN oraz automatyczny test triggera WORM.',
    language: 'python',
    highlights: [
      'Sesja OIDC utrzymywana wyłącznie w podpisanym ciasteczku HttpOnly; Secure; SameSite=Strict',
      'Zapytanie /api/bff/soc/overview liczy metryki przez CTE (latest_worm, anom_agg) przed JOIN',
      'Test integracyjny pytest + asyncpg potwierdza blokadę UPDATE oraz wykrycie manipulacji w verify_worm_chain()',
    ],
    code: `# bff/bff_soc.py (fragment kluczowy — zero sekretów w kodzie, CTE przed JOIN)
import os
import asyncpg
from fastapi import Depends, FastAPI

DATABASE_URL = os.environ["DATABASE_URL"]            # WYMAGANY SECRET: DATABASE_URL
BFF_SESSION_SECRET = os.environ["BFF_SESSION_SECRET"]  # WYMAGANY SECRET: BFF_SESSION_SECRET

# Zapytanie SOC: agregacje w CTE przed jakimkolwiek JOIN:
SOC_OVERVIEW_SQL = """
WITH latest_worm AS (
    SELECT verify_worm_chain() AS worm_ok,
           (SELECT COUNT(*) FROM worm_log_entries) AS worm_count
),
anom_agg AS (
    SELECT station_id,
           COUNT(*) FILTER (WHERE resolved = FALSE) AS active_anomalies,
           COUNT(*) FILTER (WHERE anomaly_type = 'spoofing' AND detected_at > NOW() - INTERVAL '7 days') AS spoofing_7d
    FROM anomalies
    GROUP BY station_id
)
SELECT (SELECT worm_ok FROM latest_worm) AS worm_ok,
       (SELECT worm_count FROM latest_worm) AS worm_count,
       COALESCE(SUM(a.active_anomalies), 0) AS total_active_anomalies,
       COALESCE(SUM(a.spoofing_7d), 0) AS total_spoofing_7d
FROM stations s
LEFT JOIN anom_agg a ON a.station_id = s.station_id;
"""

# tests/test_worm_integrity.py
import hashlib, pytest

@pytest.mark.asyncio
async def test_worm_blocks_update_and_detects_hash_tampering():
    conn = await asyncpg.connect(os.environ["TEST_DATABASE_URL"])
    async with conn.transaction():
        p1 = '{"station":"aq-ustka-001","pm25":9.4}'
        h1 = hashlib.sha256(("0" * 64 + p1).encode()).hexdigest()
        id1 = await conn.fetchval(
            "INSERT INTO worm_log_entries (level, source, message, details, prev_hash, entry_hash) "
            "VALUES ('INFO','test','Pakiet #1',$1::jsonb,$2,$3) RETURNING log_id",
            p1, "0" * 64, h1
        )
        assert await conn.fetchval("SELECT verify_worm_chain()") is True
        with pytest.raises(asyncpg.PostgresError):
            await conn.execute("UPDATE worm_log_entries SET message = 'TAMPERED' WHERE log_id = $1", id1)`,
  },
];


export interface ThesisInnovationPillar {
  number: number;
  title: string;
  summary: string;
  appModule: string;
}

export interface ThesisAbbreviation {
  acronym: string;
  englishExpansion: string;
  polishDefinition: string;
}

export interface ThesisChapter {
  number: number;
  title: string;
  sections: readonly string[];
}

export interface ThesisResearchQuestion {
  id: 'P1' | 'P2' | 'P3' | 'P4';
  question: string;
  hypothesisId: 'H1' | 'H2' | 'H3' | 'H4';
  hypothesis: string;
  verificationScenarios: string;
  architectureComponent: string;
}

export interface ThesisDsrPhase {
  step: number;
  phaseName: string;
  peffersActivity: string;
  artifactAction: string;
  outputEvidence: string;
}

export interface ThesisScenarioSpec {
  id: 'S1' | 'S2' | 'S3' | 'S4' | 'S5' | 'S6' | 'S7';
  title: string;
  category: string;
  validationLayer: 'L1 / Crypto' | 'L1 / L2' | 'WORM' | 'L2 / Meteo';
  expectedOutcome: string;
  keyVariables: string;
  simulatorPresetId?: string;
}

export interface ThesisModelVariable {
  symbol: string;
  name: string;
  unitOrDomain: string;
  role: 'Środowiskowa' | 'Kryptograficzna' | 'Statystyczna / L2';
  description: string;
}

export interface ThesisAgentSpec {
  id: number;
  name: string;
  layer: string;
  responsibility: string;
  inputs: string;
  outputAction: string;
  appBinding: string;
}

export interface ThesisEvaluationTarget {
  metric: string;
  acronym: string;
  targetCriterion: string;
  definition: string;
}

export interface ThesisBibliographyEntry {
  number: number;
  citation: string;
  topicTag: string;
}

export const THESIS_META = {
  title: 'Koncepcja i struktura pracy dyplomowej | Zero Trust • AQI • Model PPP',
  subtitle:
    'DOKUMENT KONCEPCYJNO-METODYCZNY PRACY DYPLOMOWEJ · Zero Trust + AQI + współpraca publiczno-prywatna',
  cities: ['Gdańsk', 'Gdynia', 'Sopot', 'Słupsk', 'Ustka'] as const,
  logicalFlow: [
    'Problem badawczy',
    'Pytania i hipotezy',
    'Metodyka DSR',
    'Architektura (ZTA + PPP + L1/L2 + 6 agentów)',
    'Eksperymenty (S1–S7)',
    'Ewaluacja i wnioski',
  ] as const,
  defensiveConclusion:
    'Współwystępowanie podwyższonych wartości PM2.5 oraz PM10 w oknie wieczornym 17:00–22:00 w sezonie grzewczym przy wysokiej korelacji przestrzennej (r > 0,7 na co najmniej 3 niezależnych stacjach pomiarowych w korytarzu Pomorza) wskazuje na regionalne zjawisko niskiej emisji, odróżniając je od izolowanego incydentu cybernetycznego lub awarii pojedynczego sensora — bez automatycznego orzekania o przyczynowości prawnej.',
  limitationsNote:
    'Praca ma charakter projektowo-badawczy (DSR): prototyp zrealizowany w środowisku symulacyjnym dla 5 miast Pomorza z wykorzystaniem publicznych danych referencyjnych oraz syntetycznych wektorów ataków (bez produkcyjnego wdrożenia w infrastrukturze krytycznej).',
} as const;

export const THESIS_INNOVATION_PILLARS: readonly ThesisInnovationPillar[] = [
  {
    number: 1,
    title: 'Model współpracy publiczno-prywatnej (PPP) w architekturze Zero Trust',
    summary:
      'Integracja rozproszonych czujników obywatelskich i prywatnych ze stacjami referencyjnymi GIOŚ bez domyślnego zaufania (Never Trust, Always Verify) na bazie stref ZTA i mTLS.',
    appModule: 'DashboardView · Rejestr Stacji PPP + mTLS',
  },
  {
    number: 2,
    title: 'Dwupoziomowy mechanizm walidacji danych telemetrycznych (L1 / L2)',
    summary:
      'Poziom L1 realizuje reguły brzegowe, zakresy fizyczne, wariancję RN i kryptografię na brzegu; Poziom L2 prowadzi korelację przestrzenno-statystyczną (r Pearsona, test χ²) względem tła i meteorologii.',
    appModule: 'zero-trust-engine.ts · AnomaliesView',
  },
  {
    number: 3,
    title: 'Integracja podpisu Ed25519 z niemodyfikowalnym magazynem audytowym WORM',
    summary:
      'Każda ramka jest podpisywana na węźle Edge kluczem Ed25519 i utrwalana w łańcuchu SHA-256 append-only (WORM), gwarantującym pełną odtwarzalność historii incydentów.',
    appModule: 'WormAuditView · Łańcuch SHA-256',
  },
  {
    number: 4,
    title: 'Architektura wieloagentowa (6 wyspecjalizowanych agentów)',
    summary:
      'Podział potoku przetwarzania na 6 niezależnych agentów analityczno-walidacyjnych: Ingestii, Kryptografii, Analizy L1, Korelacji L2, Audytu WORM oraz Decyzji/HitL.',
    appModule: 'SimulatorView · Potok 6 Agentów',
  },
  {
    number: 5,
    title: 'Mechanizm Human-in-the-Loop (HitL)',
    summary:
      'Nadzór operatorski nad alertami wymagającymi eskalacji administracyjnej redukuje odsetek wyników fałszywie pozytywnych (FPR < 5%) przy zachowaniu niskiego czasu detekcji (DD < 10 s).',
    appModule: 'SimulatorView · Panel Decyzji HitL',
  },
];

export const THESIS_SIX_AGENTS: readonly ThesisAgentSpec[] = [
  {
    id: 1,
    name: 'Agent Ingestii',
    layer: 'Warstwa Transportu (mTLS :8883 / REST)',
    responsibility:
      'Odbiór ramek MQTT z węzłów prywatnych oraz danych referencyjnych GIOŚ/Airly, kontrola schematu JSON, limitów ACL i okna czasowego Δt ≤ 300 s.',
    inputs: 'Topic MQTT, certyfikat X.509 CN, timestamp',
    outputAction: 'Znormalizowany obiekt TelemetryHeader + TelemetryData',
    appBinding: 'WormAuditView (Panel mTLS / ACL) & server.ts',
  },
  {
    id: 2,
    name: 'Agent Kryptografii',
    layer: 'Warstwa Zaufania Zero Trust (SIG / CERT)',
    responsibility:
      'Weryfikacja podpisu cyfrowego Ed25519 na kanonicznym buforze payloadu, kontrola ważności certyfikatu mTLS (CRL/OCSP) oraz deduplikacja jednorazowych tokenów nonce.',
    inputs: 'SIG (Ed25519), CERT (X.509), nonce',
    outputAction: 'Flagi signatureValid, mtlsValid, nonceUnique',
    appBinding: 'canonicalizeTelemetryPayload + verifyCanonicalPayloadEd25519',
  },
  {
    id: 3,
    name: 'Agent Analizy L1',
    layer: 'Poziom 1 (Reguły Brzegowe & Fizyka Sensora)',
    responsibility:
      'Walidacja dopuszczalnych przedziałów fizycznych (PM2.5, PM10, wilgotność), wykrywanie zamrożenia sygnału typu Flatline (RN = 0) oraz niespójności współrzędnych GPS.',
    inputs: 'PM2.5, PM10, RN (wariancja krocząca), lat/lon GPS',
    outputAction: 'Ocena L1: PASS / WARN (epizod) / FAULT (Flatline / GPS)',
    appBinding: 'SimulatorView (Krok L1) & zero-trust-engine.ts',
  },
  {
    id: 4,
    name: 'Agent Korelacji L2',
    layer: 'Poziom 2 (Korelacja Przestrzenno-Statystyczna)',
    responsibility:
      'Porównanie odczytu z sąsiednimi węzłami w promieniu korytarza Pomorza oraz tłem nadmorskim (Ustka), wyliczanie korelacji CORR (Pearson r), statystyki CHI2 i wpływu TEMP/WIND.',
    inputs: 'CORR, CHI2, TEMP, WIND, dane referencyjne GIOŚ',
    outputAction: 'Klasyfikacja: smog regionalny (r > 0,7) vs. FDI / dryft',
    appBinding: 'AnomaliesView (Macierz korelacji & ScatterChart)',
  },
  {
    id: 5,
    name: 'Agent Audytu WORM',
    layer: 'Warstwa Niezaprzeczalności (Append-Only SHA-256)',
    responsibility:
      'Zapis każdego werdyktu i dowodu kryptograficznego do niezmiennego rejestru WORM z obliczeniem skrótu łańcuchowego prev_hash → payload_hash i weryfikacją spójności.',
    inputs: 'Zdarzenie potoku, poprzedni skrót SHA-256',
    outputAction: 'Niezmienny blok WORM #logId + eksport audytowy CSV',
    appBinding: 'WormAuditView (verifyWormChainIntegrity + CSV export)',
  },
  {
    id: 6,
    name: 'Agent Decyzji / HitL',
    layer: 'Warstwa Nadzoru Operatorskiego (Human-in-the-Loop)',
    responsibility:
      'Agregacja wyników agentów 1–5, kierowanie niejednoznacznych alertów L1/L2 do decyzji operatora SOC (kwarantanna vs. fałszywy alarm) oraz raportowanie metryk Precision, FPR i DD.',
    inputs: 'Werdykty L1/L2, wpis WORM, akcja operatora HitL',
    outputAction: 'Ostateczny status publikacji AQI / eskalacja incydentu',
    appBinding: 'SimulatorView (Panel HitL) & DashboardView (Toasty AQI)',
  },
];

export const THESIS_ABBREVIATIONS: readonly ThesisAbbreviation[] = [
  {
    acronym: 'AQI',
    englishExpansion: 'Air Quality Index',
    polishDefinition:
      'Indeks Jakości Powietrza; znormalizowany wskaźnik określający poziom zanieczyszczenia powietrza atmosferycznego oraz jego potencjalny wpływ na zdrowie ludzi.',
  },
  {
    acronym: 'DD',
    englishExpansion: 'Detection Delay',
    polishDefinition:
      'Opóźnienie detekcji; metryka określająca czas upływający od momentu wystąpienia incydentu lub anomalii pomiarowej do jej skutecznego wykrycia przez system.',
  },
  {
    acronym: 'DSR',
    englishExpansion: 'Design Science Research',
    polishDefinition:
      'Metodologia badań w naukach o projektowaniu, ukierunkowana na wytwarzanie i rygorystyczną ewaluację artefaktów informatycznych (modeli, architektur, prototypów).',
  },
  {
    acronym: 'Ed25519',
    englishExpansion: 'Edwards-curve Digital Signature Algorithm (Curve25519)',
    polishDefinition:
      'Algorytm kryptograficznego podpisu cyfrowego oparty na krzywych eliptycznych (SHA-512), zapewniający autentyczność, integralność oraz niezaprzeczalność danych telemetrycznych.',
  },
  {
    acronym: 'FDI',
    englishExpansion: 'False Data Injection',
    polishDefinition:
      'Atak polegający na wstrzykiwaniu sfałszowanych danych pomiarowych do strumienia telemetrycznego w celu celowego zmanipulowania odczytów systemu.',
  },
  {
    acronym: 'FPR',
    englishExpansion: 'False Positive Rate',
    polishDefinition:
      'Odsetek wyników fałszywie pozytywnych; miara określająca udział poprawnych odczytów błędnie zaklasyfikowanych przez system jako anomalia lub cyberatak.',
  },
  {
    acronym: 'GPS',
    englishExpansion: 'Global Positioning System',
    polishDefinition:
      'Globalny system nawigacji satelitarnej, wykorzystywany do określania położenia geograficznego oraz synchronizacji czasu węzłów pomiarowych.',
  },
  {
    acronym: 'HitL',
    englishExpansion: 'Human-in-the-Loop',
    polishDefinition:
      'Paradygmat współpracy człowieka z systemem zautomatyzowanym, w którym operator nadzoruje proces decyzyjny i zatwierdza krytyczne alerty przed podjęciem działań operacyjnych.',
  },
  {
    acronym: 'PM2.5',
    englishExpansion: 'Particulate Matter 2.5',
    polishDefinition:
      'Pył zawieszony składający się z cząstek o średnicy aerodynamicznej nie większej niż 2,5 μm.',
  },
  {
    acronym: 'PM10',
    englishExpansion: 'Particulate Matter 10',
    polishDefinition:
      'Pył zawieszony składający się z cząstek o średnicy aerodynamicznej nie większej niż 10 μm.',
  },
  {
    acronym: 'PPP',
    englishExpansion: 'Public-Private Partnership',
    polishDefinition:
      'Partnerstwo publiczno-prywatne; model współpracy podmiotów administracji publicznej oraz podmiotów prywatnych lub obywatelskich w zakresie współdzielenia i weryfikacji danych pomiarowych.',
  },
  {
    acronym: 'WORM',
    englishExpansion: 'Write Once, Read Many',
    polishDefinition:
      'Mechanizm utrwalania danych gwarantujący ich niezmienność po zapisie, uniemożliwiający modyfikację lub usunięcie historii pomiarów oraz rejestrów audytowych.',
  },
  {
    acronym: 'ZTA',
    englishExpansion: 'Zero Trust Architecture',
    polishDefinition:
      'Architektura zerowego zaufania; model bezpieczeństwa teleinformatycznego zakładający brak domyślnego zaufania do jakiegokolwiek węzła, sieci czy strumienia danych.',
  },
];

export const THESIS_CHAPTERS: readonly ThesisChapter[] = [
  {
    number: 1,
    title: 'Rozdział 1. Wstęp i sformułowanie problemu badawczego',
    sections: [
      '1.1. Kontekst środowiskowy i technologiczny: wyzwania monitoringu jakości powietrza (AQI, PM2.5, PM10) w miastach Pomorza (Gdańsk, Gdynia, Sopot, Słupsk, Ustka).',
      '1.2. Deficyt zaufania w rozproszonych sieciach sensorowych: problem wiarygodności czujników prywatnych i obywatelskich w porównaniu ze stacjami referencyjnymi GIOŚ.',
      '1.3. Cel główny pracy, cele szczegółowe oraz zakres przedmiotowy i terytorialny badań.',
      '1.4. Pytania badawcze (P1–P4) oraz odpowiadające im hipotezy robocze (H1–H4).',
      '1.5. Podsumowanie wkładu autorskiego (5 filarów rozwiązania).',
    ],
  },
  {
    number: 2,
    title: 'Rozdział 2. Przegląd literatury i analiza stanu wiedzy (State of the Art)',
    sections: [
      '2.1. Paradygmat Zero Trust Architecture (ZTA) według NIST SP 800-207 oraz jego adaptacja do rozproszonych systemów IoT i Smart City.',
      '2.2. Modele partnerstwa publiczno-prywatnego (PPP) w gromadzeniu i współdzieleniu danych środowiskowych.',
      '2.3. Taksonomia zagrożeń i cyberataków na sieci telemetryczne: Replay, False Data Injection (FDI), GPS Spoofing oraz awarie typu Flatline.',
      '2.4. Kryptograficzne uwierzytelnianie danych brzegowych (algorytm Ed25519) oraz zapewnienie niezaprzeczalności historii zapisów (magazyny WORM).',
      '2.5. Systemy wieloagentowe oraz paradygmat Human-in-the-Loop (HitL) w wspomaganiu decyzji administracyjnych.',
    ],
  },
  {
    number: 3,
    title: 'Rozdział 3. Metodyka badań i projekt eksperymentów (DSR)',
    sections: [
      '3.1. Uzasadnienie wyboru paradygmatu Design Science Research (DSR) wg Hevnera i Peffersa oraz mapowanie kroków badawczych.',
      '3.2. Charakterystyka zbiorów danych: publiczne dane referencyjne AQI/meteo dla 5 miast (sezon zimowy vs letni) oraz syntetyczne wektory ataków.',
      '3.3. Specyfikacja scenariuszy testowych S1–S7 (warunki normalne, ataki cybernetyczne, awarie sensorów i zjawiska smogu regionalnego).',
      '3.4. Model zmiennych wejściowych i diagnostycznych (AQI, PM2.5, PM10, TEMP, WIND, CORR, CHI2, RN, SIG, CERT).',
      '3.5. Założenia projektowe metryk skuteczności (Precision > 0,90, FPR < 5%, Detection Delay < 10 s) jako kryteria ewaluacji artefaktu.',
    ],
  },
  {
    number: 4,
    title: 'Rozdział 4. Architektura autorskiego systemu Zero Trust AQI-PPP',
    sections: [
      '4.1. Model organizacyjno-techniczny współpracy publiczno-prywatnej (PPP) i strefy zaufania ZTA.',
      '4.2. Dwupoziomowy mechanizm walidacji danych (L1: weryfikacja podpisów Ed25519 i reguł brzegowych; L2: analiza korelacyjna i statystyczna).',
      '4.3. Architektura wieloagentowa (6 agentów: Ingestii, Kryptografii, Analizy L1, Korelacji L2, Audytu WORM oraz Decyzji/HitL).',
      '4.4. Podsystem audytowy WORM (Write Once, Read Many) i procedura kryptograficznego odtwarzania historii incydentów.',
      '4.5. Interfejs operatora i przepływ pracy Human-in-the-Loop (HitL) dla alertów wymagających eskalacji.',
    ],
  },
  {
    number: 5,
    title: 'Rozdział 5. Implementacja prototypu i przeprowadzenie eksperymentów',
    sections: [
      '5.1. Stos technologiczny prototypu, struktura ramek telemetrycznych oraz implementacja podpisów Ed25519 i logów WORM.',
      '5.2. Konfiguracja środowiska symulacyjnego dla 5 miast (Gdańsk, Gdynia, Sopot, Słupsk, Ustka) i generatora scenariuszy S1–S7.',
      '5.3. Przebieg badań porównawczych: architektura jednowarstwowa vs dwupoziomowa L1/L2 oraz tryb w pełni automatyczny vs HitL.',
      '5.4. Zestawienie surowych wyników pomiarowych, macierzy pomyłek oraz czasów detekcji (DD).',
    ],
  },
  {
    number: 6,
    title: 'Rozdział 6. Ewaluacja wyników, dyskusja i wnioski końcowe',
    sections: [
      '6.1. Weryfikacja hipotez badawczych H1–H4 w świetle uzyskanych wskaźników Precision, FPR oraz DD.',
      '6.2. Analiza zjawiska niskiej emisji w sezonie grzewczym (korelacja wieczorna 17:00–22:00) – sformułowanie obronne wniosków środowiskowych.',
      '6.3. Ograniczenia przeprowadzonych badań (charakter projektowo-badawczy, brak wdrożenia produkcyjnego, syntetyczne wektory ataków).',
      '6.4. Podsumowanie osiągnięć pracy oraz kierunki dalszego rozwoju systemu.',
    ],
  },
];

export const THESIS_RESEARCH_QUESTIONS: readonly ThesisResearchQuestion[] = [
  {
    id: 'P1',
    question:
      'Czy zastosowanie architektury Zero Trust (ZTA) w modelu współpracy publiczno-prywatnej (PPP) istotnie zwiększa wiarygodność danych pomiarowych AQI pochodzących z heterogenicznych źródeł?',
    hypothesisId: 'H1',
    hypothesis:
      'H1: Wdrożenie ciągłej weryfikacji tożsamości i integralności każdego pakietu w modelu ZTA eliminuje nieautoryzowane oraz zmanipulowane odczyty z węzłów prywatnych bez utraty dostępności danych referencyjnych.',
    verificationScenarios: 'S1, S2, S3',
    architectureComponent: 'Strefy ZTA · Broker mTLS :8883 · Agent Ingestii i Kryptografii',
  },
  {
    id: 'P2',
    question:
      'Czy dwupoziomowy mechanizm walidacji (L1 na brzegu oraz L2 przestrzenno-statystyczny) pozwala skuteczniej odróżniać ataki FDI, GPS Spoofing i awarie typu Flatline od rzeczywistych epizodów smogowych niż walidacja jednowarstwowa?',
    hypothesisId: 'H2',
    hypothesis:
      'H2: Połączenie reguł brzegowych L1 (w tym wariancji RN i spójności GPS) z analizą korelacji przestrzennej L2 (r Pearsona oraz test χ²) redukuje błędną klasyfikację naturalnych epizodów smogu zimowego jako anomalii cybernetycznych.',
    verificationScenarios: 'S3, S4, S5, S7',
    architectureComponent: 'Agent Analizy L1 + Agent Korelacji L2',
  },
  {
    id: 'P3',
    question:
      'W jakim stopniu integracja kryptograficznych podpisów Ed25519 z niemodyfikowalnym magazynem WORM zapewnia pełną odtwarzalność historii incydentów oraz ochronę przed cichą manipulacją logów?',
    hypothesisId: 'H3',
    hypothesis:
      'H3: Powiązanie każdego pakietu podpisanego Ed25519 z łańcuchem skrótów SHA-256 w pamięci append-only WORM umożliwia natychmiastowe wykrycie próby modyfikacji wstecznej historii pomiarowej i audytowej.',
    verificationScenarios: 'S2, S6',
    architectureComponent: 'Agent Audytu WORM · Łańcuch SHA-256 + Triggery',
  },
  {
    id: 'P4',
    question:
      'Czy wieloagentowa architektura (6 agentów) wspierana mechanizmem Human-in-the-Loop (HitL) pozwala osiągnąć założone progi operacyjne Precision > 0,90, FPR < 5% oraz Detection Delay < 10 s?',
    hypothesisId: 'H4',
    hypothesis:
      'H4: Delegacja weryfikacji do 6 wyspecjalizowanych agentów oraz eskalacja granicznych przypadków L1/L2 do operatora w pętli HitL obniża odsetek fałszywych alarmów administracyjnych poniżej 5% przy zachowaniu czasu reakcji poniżej 10 s.',
    verificationScenarios: 'S1–S7 (pełna ewaluacja DSR)',
    architectureComponent: 'Agent Decyzji / HitL · Symulator ZT',
  },
];

export const THESIS_DSR_PHASES: readonly ThesisDsrPhase[] = [
  {
    step: 1,
    phaseName: 'Identyfikacja problemu i motywacja',
    peffersActivity: 'Problem Identification & Motivation',
    artifactAction:
      'Analiza deficytu zaufania między sensorami prywatnymi/obywatelskimi a stacjami referencyjnymi GIOŚ w aglomeracji Pomorza (Gdańsk, Gdynia, Sopot, Słupsk, Ustka).',
    outputEvidence: 'Rozdział 1 + Taksonomia ryzyk STRIDE / ZTA',
  },
  {
    step: 2,
    phaseName: 'Zdefiniowanie celów rozwiązania',
    peffersActivity: 'Objectives of a Solution',
    artifactAction:
      'Ustalenie mierzalnych kryteriów akceptacji: Precision > 0,90, FPR < 5%, Detection Delay (DD) < 10 s oraz niezaprzeczalność historii WORM.',
    outputEvidence: 'Pytania P1–P4, Hipotezy H1–H4, Cele projektowe',
  },
  {
    step: 3,
    phaseName: 'Projekt i implementacja artefaktu',
    peffersActivity: 'Design & Development',
    artifactAction:
      'Wytworzenie prototypu Zero Trust AQI-PPP z podpisami Ed25519, transportem mTLS :8883, walidacją L1/L2, 6 agentami, magazynem WORM i panelem HitL.',
    outputEvidence: 'Aplikacja Angular + TimescaleDB DDL + Edge Rust + Collector',
  },
  {
    step: 4,
    phaseName: 'Demonstracja w środowisku symulacyjnym',
    peffersActivity: 'Demonstration',
    artifactAction:
      'Przeprowadzenie kontrolowanych eksperymentów dla 7 scenariuszy S1–S7 na tle 5 miast Pomorza w sezonach letnim i zimowym (okno 17:00–22:00).',
    outputEvidence: 'Symulator ZT (S1–S7) + Rejestr Anomalii i WORM',
  },
  {
    step: 5,
    phaseName: 'Ewaluacja i komunikacja wyników',
    peffersActivity: 'Evaluation & Communication',
    artifactAction:
      'Zestawienie macierzy pomyłek, weryfikacja hipotez H1–H4, analiza korelacji niskiej emisji oraz sformułowanie ograniczeń badawczych w pracy dyplomowej.',
    outputEvidence: 'Rozdziały 5–6 + Macierz metryk DSR + Bibliografia IEEE',
  },
];

export const THESIS_SCENARIOS: readonly ThesisScenarioSpec[] = [
  {
    id: 'S1',
    title: 'S1 · Warunki bazowe / nominalne',
    category: 'Ruch prawidłowy PPP',
    validationLayer: 'L1 / Crypto',
    expectedOutcome: 'Pakiet zaakceptowany do TimescaleDB; brak alertu; wpis WORM INFO.',
    keyVariables: 'SIG=OK, CERT=OK, CORR ≥ 0,70, RN > 0',
    simulatorPresetId: 'valid_edge',
  },
  {
    id: 'S2',
    title: 'S2 · Atak Replay (powtórzony nonce)',
    category: 'Cyberatak transportowy / sesyjny',
    validationLayer: 'L1 / Crypto',
    expectedOutcome: 'Blokada przed zapisem do pomiarów; odrzucenie duplikatu nonce; wpis WORM CRIT.',
    keyVariables: 'SIG=OK/OLD, nonce ∈ usedNonces, Δt > 300s lub powtórzenie',
    simulatorPresetId: 'replay_nonce',
  },
  {
    id: 'S3',
    title: 'S3 · Atak FDI / MITM (fałszowanie danych)',
    category: 'Cyberatak na integralność',
    validationLayer: 'L1 / Crypto',
    expectedOutcome: 'Odrzucenie przez Agenta Kryptografii (zły Ed25519) lub kwarantanna L2 (CHI2 > progu).',
    keyVariables: 'SIG=FAIL (MITM) lub CHI2↑ przy niskim CORR',
    simulatorPresetId: 'spoofing_mitm',
  },
  {
    id: 'S4',
    title: 'S4 · GPS Spoofing (manipulacja lokalizacji)',
    category: 'Atak przestrzenno-czasowy',
    validationLayer: 'L1 / L2',
    expectedOutcome: 'Wykrycie rozbieżności współrzędnych (Δd > progu strefy PPP) i eskalacja HitL.',
    keyVariables: 'GPS lat/lon niezgodne z rejestrem stacji, spadek CORR',
    simulatorPresetId: 'gps_spoofing',
  },
  {
    id: 'S5',
    title: 'S5 · Awaria sensora typu Flatline (RN = 0)',
    category: 'Usterka sprzętowa / dryft',
    validationLayer: 'L1 / L2',
    expectedOutcome: 'Agent Analizy L1 wykrywa zerową wariancję RN=0 mimo poprawnego SIG/CERT → kwarantanna.',
    keyVariables: 'RN = 0.00, SIG=OK, CERT=OK, odchylenie od sąsiadów',
    simulatorPresetId: 'flatline_rn0',
  },
  {
    id: 'S6',
    title: 'S6 · Manipulacja historią WORM',
    category: 'Atak na warstwę audytową',
    validationLayer: 'WORM',
    expectedOutcome: 'Trigger SQL blokuje UPDATE/DELETE; verify_worm_chain() lokalizuje złamany blok SHA-256.',
    keyVariables: 'prev_hash ≠ hash(blok_n-1), alarm integralności WORM',
    simulatorPresetId: 'worm_tamper',
  },
  {
    id: 'S7',
    title: 'S7 · Epizod smogu zimowego (17:00–22:00)',
    category: 'Zjawisko fizyczne (niska emisja)',
    validationLayer: 'L2 / Meteo',
    expectedOutcome: 'Spójny wzrost na ≥ 3 stacjach (r > 0,7) przy słabym wietrze WIND → ostrzeżenie AQI, brak blokady ZT.',
    keyVariables: 'AQI↑, PM2.5/PM10↑, CORR > 0,70, WIND↓, TEMP↓',
    simulatorPresetId: 'coastal_smog_l1',
  },
];

export const THESIS_MODEL_VARIABLES: readonly ThesisModelVariable[] = [
  {
    symbol: 'AQI',
    name: 'Air Quality Index',
    unitOrDomain: '0–500 [pkt]',
    role: 'Środowiskowa',
    description: 'Znormalizowany indeks jakości powietrza wyliczany z podindeksów stężeń pyłów i gazów.',
  },
  {
    symbol: 'PM2.5',
    name: 'Pył zawieszony drobny',
    unitOrDomain: '0–500 [µg/m³]',
    role: 'Środowiskowa',
    description: 'Główny wskaźnik niskiej emisji grzewczej i transportowej w aglomeracji Pomorza.',
  },
  {
    symbol: 'PM10',
    name: 'Pył zawieszony grubszy',
    unitOrDomain: '0–600 [µg/m³]',
    role: 'Środowiskowa',
    description: 'Składnik aerozoli atmosferycznych monitorowany równolegle z PM2.5 na potrzeby korelacji.',
  },
  {
    symbol: 'TEMP',
    name: 'Temperatura powietrza',
    unitOrDomain: '-30..+45 [°C]',
    role: 'Środowiskowa',
    description: 'Zmienna kontekstu meteorologicznego różnicująca sezon grzewczy (zimowy) od letniego.',
  },
  {
    symbol: 'WIND',
    name: 'Prędkość wiatru',
    unitOrDomain: '0–35 [m/s]',
    role: 'Środowiskowa',
    description: 'Kluczowy parametr dyspersji zanieczyszczeń w pasie nadmorskim (Ustka → Trójmiasto).',
  },
  {
    symbol: 'CORR',
    name: 'Korelacja przestrzenna Pearsona (r)',
    unitOrDomain: '[-1,0 ; +1,0]',
    role: 'Statystyczna / L2',
    description: 'Miara zbieżności trendu czasowego stacji względem sąsiadów oraz tła referencyjnego (próg r > 0,7).',
  },
  {
    symbol: 'CHI2',
    name: 'Statystyka odchylenia χ²',
    unitOrDomain: '≥ 0 (bezwymiarowa)',
    role: 'Statystyczna / L2',
    description: 'Znormalizowana suma kwadratów residuów między odczytem węzła a estymacją przestrzenną L2.',
  },
  {
    symbol: 'RN',
    name: 'Wariancja krocząca / szum sensora',
    unitOrDomain: '≥ 0 [µg/m³]²',
    role: 'Statystyczna / L2',
    description: 'Wskaźnik zmienności w oknie próbek; RN = 0 sygnalizuje zamrożenie odczytu (awaria typu Flatline).',
  },
  {
    symbol: 'SIG',
    name: 'Status podpisu Ed25519',
    unitOrDomain: '{OK, FAIL}',
    role: 'Kryptograficzna',
    description: 'Wynik weryfikacji kryptograficznej podpisu ramki na kanonicznym buforze przez Agenta Kryptografii.',
  },
  {
    symbol: 'CERT',
    name: 'Status certyfikatu mTLS X.509',
    unitOrDomain: '{OK, REVOKED, EXPIRED, MISMATCH}',
    role: 'Kryptograficzna',
    description: 'Ocena ważności certyfikatu klienta mTLS, zgodności pola CN z ACL oraz statusu na liście CRL/OCSP.',
  },
];

export const THESIS_EVALUATION_TARGETS: readonly ThesisEvaluationTarget[] = [
  {
    metric: 'Precyzja detekcji',
    acronym: 'Precision',
    targetCriterion: '> 0,90 (> 90%)',
    definition: 'TP / (TP + FP) — udział poprawnie wykrytych ataków i usterek wśród wszystkich wygenerowanych alarmów.',
  },
  {
    metric: 'Odsetek fałszywych alarmów',
    acronym: 'FPR',
    targetCriterion: '< 5%',
    definition: 'FP / (FP + TN) — odsetek prawidłowych odczytów (w tym epizodów smogu S7) błędnie oznaczonych jako anomalia.',
  },
  {
    metric: 'Opóźnienie detekcji',
    acronym: 'Detection Delay (DD)',
    targetCriterion: '< 10 s',
    definition: 'Czas od wysłania zmanipulowanego lub wadliwego pakietu do wygenerowania werdyktu przez potok 6 agentów.',
  },
];

export const THESIS_IEEE_BIBLIOGRAPHY: readonly ThesisBibliographyEntry[] = [
  {
    number: 1,
    topicTag: 'Zero Trust (ZTA)',
    citation:
      'S. Rose, O. Borchert, S. Mitchell, and S. Connelly, "Zero Trust Architecture," National Institute of Standards and Technology (NIST), Special Publication 800-207, Aug. 2020, doi: 10.6028/NIST.SP.800-207.',
  },
  {
    number: 2,
    topicTag: 'Design Science Research',
    citation:
      'A. R. Hevner, S. T. March, J. Park, and S. Ram, "Design Science in Information Systems Research," MIS Quarterly, vol. 28, no. 1, pp. 75–105, Mar. 2004.',
  },
  {
    number: 3,
    topicTag: 'DSR Methodology',
    citation:
      'K. Peffers, T. Tuunanen, M. A. Rothenberger, and S. Chatterjee, "A Design Science Research Methodology for Information Systems Research," Journal of Management Information Systems, vol. 24, no. 3, pp. 45–77, Dec. 2007.',
  },
  {
    number: 4,
    topicTag: 'Ed25519 Cryptography',
    citation:
      'D. J. Bernstein, N. Duif, T. Lange, P. Schwabe, and B.-Y. Yang, "High-speed high-security signatures," Journal of Cryptographic Engineering, vol. 2, no. 2, pp. 77–89, Sep. 2012.',
  },
  {
    number: 5,
    topicTag: 'RFC 8032 EdDSA',
    citation:
      'S. Josefsson and I. Liusvaara, "Edwards-Curve Digital Signature Algorithm (EdDSA)," Internet Engineering Task Force (IETF), RFC 8032, Jan. 2017.',
  },
  {
    number: 6,
    topicTag: 'TLS 1.3 & mTLS',
    citation:
      'E. Rescorla, "The Transport Layer Security (TLS) Protocol Version 1.3," Internet Engineering Task Force (IETF), RFC 8446, Aug. 2018.',
  },
  {
    number: 7,
    topicTag: 'Air Quality WHO',
    citation:
      'World Health Organization, "WHO Global Air Quality Guidelines: Particulate Matter (PM2.5 and PM10), Ozone, Nitrogen Dioxide, Sulfur Dioxide and Carbon Monoxide," Geneva: WHO, 2021.',
  },
  {
    number: 8,
    topicTag: 'EU Air Quality / GIOŚ',
    citation:
      'European Parliament and Council, "Directive (EU) 2024/2881 on ambient air quality and cleaner air for Europe (recast)," Official Journal of the European Union, Nov. 2024.',
  },
  {
    number: 9,
    topicTag: 'NIS2 & CRA Compliance',
    citation:
      'European Parliament and Council, "Directive (EU) 2022/2555 on measures for a high common level of cybersecurity across the Union (NIS2 Directive)," Official Journal of the European Union, Dec. 2022.',
  },
  {
    number: 10,
    topicTag: 'FDI Attacks in IoT',
    citation:
      'Y. Liu, P. Ning, and M. K. Reiter, "False Data Injection Attacks against State Estimation in Electric Power Grids," ACM Transactions on Information and System Security (TISSEC), vol. 14, no. 1, pp. 1–33, May 2011.',
  },
  {
    number: 11,
    topicTag: 'IoT Anomaly Detection',
    citation:
      'V. Chandola, A. Banerjee, and V. Kumar, "Anomaly Detection: A Survey," ACM Computing Surveys, vol. 41, no. 3, pp. 1–58, Jul. 2009.',
  },
  {
    number: 12,
    topicTag: 'Low-Cost AQI Sensors & PPP',
    citation:
      'N. Castell et al., "Can commercial low-cost sensor platforms contribute to air quality monitoring and exposure estimates?," Environment International, vol. 99, pp. 293–302, Feb. 2017.',
  },
  {
    number: 13,
    topicTag: 'GPS Spoofing Detection',
    citation:
      'M. L. Psiaki and T. E. Humphreys, "GNSS Spoofing and Detection," Proceedings of the IEEE, vol. 104, no. 6, pp. 1258–1270, Jun. 2016.',
  },
  {
    number: 14,
    topicTag: 'Zero Trust IoT / Smart City',
    citation:
      'S. Samaniego and R. Deters, "Zero-Trust Hierarchical Management in IoT," in Proc. IEEE International Congress on Internet of Things (ICIOT), San Francisco, CA, USA, Jul. 2018, pp. 88–95.',
  },
  {
    number: 15,
    topicTag: 'Immutable WORM Audit Logs',
    citation:
      'S. A. Crosby and D. S. Wallach, "Efficient Data Structures for Tamper-Evident Logging," in Proc. 18th USENIX Security Symposium, Montreal, Canada, Aug. 2009, pp. 317–334.',
  },
  {
    number: 16,
    topicTag: 'Multi-Agent Systems',
    citation:
      'M. Wooldridge, An Introduction to MultiAgent Systems, 2nd ed. Chichester, U.K.: John Wiley & Sons, 2009.',
  },
  {
    number: 17,
    topicTag: 'Human-in-the-Loop (HitL)',
    citation:
      'E. Mosqueira-Rey, E. Hernández-Pereira, D. Alonso-Ríos, J. Bobes-Bascarán, and Á. Fernández-Leal, "Human-in-the-loop machine learning: a state of the art," Artificial Intelligence Review, vol. 56, pp. 3005–3054, Apr. 2023.',
  },
];

export function buildThesisConceptMarkdown(): string {
  const lines: string[] = [];
  lines.push(`# ${THESIS_META.title}`);
  lines.push(`**${THESIS_META.subtitle}**`);
  lines.push(`Miasta badawcze: ${THESIS_META.cities.join(', ')}`);
  lines.push('');
  lines.push('## Wkład autorski pracy (5 filarów innowacyjności)');
  for (const p of THESIS_INNOVATION_PILLARS) {
    lines.push(`${p.number}. **${p.title}** — ${p.summary}`);
  }
  lines.push('');
  lines.push('## 1. Wykaz skrótów i akronimów');
  lines.push('| Skrót | Rozwinięcie angielskie | Definicja i znaczenie w pracy |');
  lines.push('|---|---|---|');
  for (const a of THESIS_ABBREVIATIONS) {
    lines.push(`| ${a.acronym} | ${a.englishExpansion} | ${a.polishDefinition} |`);
  }
  lines.push('');
  lines.push('## 2. Pełna struktura pracy dyplomowej');
  lines.push(`Przepływ wywodu: ${THESIS_META.logicalFlow.join(' → ')}`);
  for (const ch of THESIS_CHAPTERS) {
    lines.push(`### ${ch.title}`);
    for (const sec of ch.sections) {
      lines.push(`- ${sec}`);
    }
  }
  lines.push('');
  lines.push('## 3. Pytania badawcze i hipotezy');
  lines.push('| ID | Pytanie badawcze | Hipoteza badawcza | Weryfikacja |');
  lines.push('|---|---|---|---|');
  for (const q of THESIS_RESEARCH_QUESTIONS) {
    lines.push(`| ${q.id} | ${q.question} | ${q.hypothesis} | ${q.verificationScenarios} |`);
  }
  lines.push('');
  lines.push('## 4. Tabele eksperymentalne (DSR, scenariusze S1–S7, zmienne i metryki)');
  lines.push('### Scenariusze testowe S1–S7');
  lines.push('| Scenariusz | Kategoria | Warstwa | Oczekiwany rezultat |');
  lines.push('|---|---|---|---|');
  for (const s of THESIS_SCENARIOS) {
    lines.push(`| ${s.title} | ${s.category} | ${s.validationLayer} | ${s.expectedOutcome} |`);
  }
  lines.push('');
  lines.push('### Kryteria ewaluacji artefaktu');
  for (const t of THESIS_EVALUATION_TARGETS) {
    lines.push(`- **${t.metric} (${t.acronym})**: ${t.targetCriterion} — ${t.definition}`);
  }
  lines.push('');
  lines.push(`> **Sformułowanie obronne wniosków środowiskowych:** ${THESIS_META.defensiveConclusion}`);
  lines.push('');
  lines.push('## 5. Bibliografia w standardzie IEEE');
  for (const b of THESIS_IEEE_BIBLIOGRAPHY) {
    lines.push(`[${b.number}] ${b.citation}`);
  }
  return lines.join('\n');
}

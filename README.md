# Pomorskie AQI Zero Trust

System telemetrii jakości powietrza (AQI) zbudowany w architekturze Zero Trust, przeznaczony do monitorowania, analizy i wizualizacji danych środowiskowych dla województwa pomorskiego. Aplikacja łączy dashboard telemetrii, symulację pakietów MQTT, detekcję anomalii oraz audyt logów WORM w jednej, spójnej powierzchni użytkownika.

## Opis projektu

Projekt przedstawia nowoczesny system obserwacji jakości powietrza z naciskiem na bezpieczeństwo, zgodność i weryfikowalność danych. W praktyce obejmuje:

- monitoring AQI w czasie rzeczywistym dla wybranych lokalizacji,
- modelowanie scenariuszy bezpieczeństwa w oparciu o architekturę Zero Trust,
- analizę anomalii i nieprawidłowych wzorców danych,
- symulację ścieżki danych od czujników do analityki i audytu,
- prezentację architektury systemu, schematów DDL i mechanizmu podpisów Ed25519.

Aplikacja jest zrealizowana jako frontend Angular z komponentami wizualnymi oraz warstwą logiki biznesowej zarządzającą stanem telemetrycznym i scenariuszami bezpieczeństwa.

## Główne funkcje

- Dashboard AQI z podsumowaniem stanu środowiska i lokalizacji
- Symulator Zero Trust do testowania pakietów MQTT i scenariuszy bezpieczeństwa
- Moduł detekcji anomalii na podstawie nieprawidłowych wzorców telemetrii
- Audyt logu WORM z historią i kontrolą integralności wpisów
- Widok architektury systemu z opisem komponentów i modelu danych
- Integracja z Google Maps do wizualizacji lokalizacji oraz kontekstu geograficznego
- Szybkie uruchamianie symulacji z poziomu głównego interfejsu aplikacji

## Stack technologiczny

- Angular 21
- TypeScript 5.9
- Angular Material i CDK
- Tailwind CSS
- RxJS
- Express / SSR
- Recharts
- Google Maps JavaScript API
- ESLint i Angular ESLint
- Vitest

## Architektura aplikacji

Projekt ma strukturę typową dla nowoczesnego frontendu Angular:

```text
/
├── src/
│   ├── app/
│   │   ├── core/
│   │   │   ├── architecture-blueprints.ts
│   │   │   ├── google-maps-loader.ts
│   │   │   ├── telemetry-store.ts
│   │   │   ├── zero-trust-engine.ts
│   │   │   └── zero-trust-engine.test.ts
│   │   ├── views/
│   │   │   ├── anomalies-view.ts
│   │   │   ├── architecture-view.ts
│   │   │   ├── dashboard-view.ts
│   │   │   ├── simulator-view.ts
│   │   │   └── worm-audit-view.ts
│   │   ├── app.ts
│   │   ├── app.html
│   │   ├── app.css
│   │   ├── app.routes.ts
│   │   ├── app.config.ts
│   │   └── app.config.server.ts
│   ├── index.html
│   ├── main.ts
│   ├── main.server.ts
│   ├── server.ts
│   ├── styles.css
├── public/
│   ├── assets/
│   └── favicon.ico
├── .env.example
├── .gitignore
├── .postcssrc.json
├── angular.json
├── eslint.config.js
├── metadata.json
├── package.json
├── tsconfig.json
├── tsconfig.app.json
├── tsconfig.spec.json
├── bun.lock
└── README.md
```

Najważniejsze elementy:

- `src/app/core` — logika biznesowa, magazyn stanu, mechanizmy bezpieczeństwa i artefakty architektury
- `src/app/views` — główne widoki aplikacji: Dashboard, Symulator, Anomalie, WORM, Architektura
- `src/app/app.ts` — główny komponent aplikacji i nawigacja pomiędzy zakładkami
- `public/` — zasoby statyczne, ikony i aktywa frontendowe

## Wymagania środowiskowe

Do uruchomienia projektu wymagany jest:

- Node.js 20+
- npm lub Bun
- dostępną konfigurację kluczy API w środowisku uruchomieniowym

## Konfiguracja środowiska

Skopiuj plik `.env.example` do lokalnego środowiska i uzupełnij wartości:

```bash
cp .env.example .env
```

Przykładowe zmienne:

```dotenv
GEMINI_API_KEY="MY_GEMINI_API_KEY"
APP_URL="MY_APP_URL"
GOOGLE_MAPS_API_KEY="MY_GOOGLE_MAPS_API_KEY"
```

Uwaga:

- `GEMINI_API_KEY` jest wymagany dla wywołań API Gemini,
- `APP_URL` służy do odwołań self-referential oraz callbacków,
- `GOOGLE_MAPS_API_KEY` jest niezbędny dla widoku mapy i integracji Google Maps.

## Uruchomienie lokalne

Zainstaluj zależności:

```bash
npm install
```

Uruchom aplikację w trybie deweloperskim:

```bash
npm start
```

Alternatywnie, jeśli korzystasz z Bun:

```bash
bun install
bun run dev
```

Aplikacja zostanie uruchomiona lokalnie z portem domyślnym wykorzystywanym przez projekt oraz konfigurowanym hostem sieci lokalnej.

## Skrypty dostępne

W `package.json` zdefiniowane są następujące główne skrypty:

```bash
npm run start      # uruchomienie aplikacji
npm run dev        # uruchomienie z konfiguracją deweloperską i hostem sieci lokalnej
npm run build      # kompilacja produkcyjna
npm run watch      # watch mode build
npm run test       # uruchomienie testów
npm run lint       # walidacja kodu ESLint
```

## Testowanie

Projekt zawiera testy jednostkowe dla części logiki bezpieczeństwa i architektury systemu, w tym dla mechanizmu `zero-trust-engine`.

```bash
npm run test
```

## Bezpieczeństwo i model Zero Trust

Aplikacja została zaprojektowana pod kątem scenariuszy bezpieczeństwa i zaufania zerowego:

- weryfikacja integralności danych i zdarzeń,
- kontrola pochodzenia i prawidłowości pakietów telemetrycznych,
- analiza anomalii jako mechanizmu wykrywania podejrzanych wzorców,
- audyt logów w modelu WORM z zachowaniem historyczności wpisów,
- wsparcie dla modelu podpisów Ed25519 oraz bezpiecznej komunikacji w środowisku telemetrii.

## Licencja

Repozytorium nie zawiera obecnie pliku licencji. Jeśli projekt ma być publikowany publicznie, zaleca się dodanie odpowiedniej licencji zgodnie z wymaganiami organizacji lub użytkowników.

## Kontakt i rozwój

Projekt jest przygotowany do dalszego rozwoju jako aplikacja demonstracyjna / analityczna dla środowiska AQI. W razie dalszych prac zaleca się rozwijanie w kierunku:

- integracji z realnym źródłem danych MQTT lub REST,
- rozszerzenia modeli detekcji anomalii,
- dodania archiwum danych historii i eksportów CSV/JSON,
- obsługi uwierzytelniania, RBAC i infrastruktury zabezpieczeń.

## Podsumowanie

Pomorskie AQI Zero Trust to nowoczesna aplikacja prezentacyjno-analityczna łącząca monitoring środowiska, bezpieczeństwo infrastruktury i wizualizację danych w jednym systemie. Jej głównym celem jest pokazanie, jak telemetria jakości powietrza może być połączona z mechanizmami bezpieczeństwa typu Zero Trust, weryfikowalnością danych oraz audytem systemowym.

---

Dla potrzeb dalszego rozwoju można łatwo uzupełnić dokumentację o:

- instrukcję wdrożenia produkcyjnego,
- opis API i integracji z backendem,
- diagram architektury systemu,
- przykłady scenariuszy testowych i monitorowania.

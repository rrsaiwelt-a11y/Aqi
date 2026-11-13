<div align="center">

# Pomorskie AQI Zero Trust

### Telemetria środowiskowa, wykrywanie anomalii i projektowanie systemów z myślą o bezpieczeństwie.

Interaktywny workspace Angular do analizy telemetrii jakości powietrza w województwie pomorskim. Łączy dashboard AQI, symulacje Zero Trust, analizę anomalii, koncepcję audytu WORM i dokumentację architektury.

[Repozytorium](https://github.com/rrsaiwelt-a11y/Aqi) · [Zgłoś problem](https://github.com/rrsaiwelt-a11y/Aqi/issues) · [English](README.md)

[![Angular](https://img.shields.io/badge/Angular-21-DD0031?logo=angular&logoColor=white)](https://angular.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.9-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Tailwind CSS](https://img.shields.io/badge/Tailwind_CSS-4-06B6D4?logo=tailwindcss&logoColor=white)](https://tailwindcss.com/)
[![Testy](https://img.shields.io/badge/testy-Vitest-6E9F18?logo=vitest&logoColor=white)](https://vitest.dev/)
[![Licencja: MIT](https://img.shields.io/badge/Licencja-MIT-green.svg)](LICENSE)

</div>

---

## O projekcie

**Pomorskie AQI Zero Trust** to interaktywna aplikacja demonstracyjna pokazująca, jak obserwować i oceniać telemetrię środowiskową z perspektywy bezpieczeństwa. Łączy widoki operacyjne z materiałami architektonicznymi dla lokalizacji takich jak Ustka, Słupsk i Trójmiasto.

| Widok | Możliwości |
| --- | --- |
| **Dashboard AQI** | Geograficzny i syntetyczny podgląd telemetrii jakości powietrza. |
| **Symulator Zero Trust** | Interaktywne scenariusze pakietów telemetrycznych i bezpieczeństwa. |
| **Detekcja anomalii** | Analiza nietypowych wzorców danych telemetrycznych. |
| **Audyt WORM** | Interfejs prezentujący koncepcję odpornego na manipulacje dziennika audytowego. |
| **Architektura i DDL** | Materiały referencyjne o architekturze, DDL dla TimescaleDB i podpisach Ed25519. |

> **Zakres projektu:** Repozytorium zawiera frontend i demonstrator. Pojęcia takie jak mTLS, Ed25519 i WORM opisują model systemu prezentowany przez projekt. Sam interfejs nie potwierdza wdrożenia produkcyjnych zabezpieczeń ani dostępu do rzeczywistego strumienia danych AQI.

## Demo i zrzuty ekranu

Obecnie nie skonfigurowano publicznego adresu demo. Aplikację można uruchomić lokalnie zgodnie z instrukcją poniżej.

<div align="center">

| Podgląd 1 | Podgląd 2 | Podgląd 3 |
| --- | --- | --- |
| ![Podgląd Pomorskie AQI Zero Trust 1](public/assets/aistudio/image_717dc2d6.png) | ![Podgląd Pomorskie AQI Zero Trust 2](public/assets/aistudio/image_9dc195d3.png) | ![Podgląd Pomorskie AQI Zero Trust 3](public/assets/aistudio/image_cb270541.png) |

</div>

## Technologie

- **Angular 21** — standalone components i signals
- **TypeScript 5.9** i **RxJS 7**
- **Angular Material/CDK** i **Tailwind CSS 4**
- **Google Maps** — kontekst geograficzny
- **Express 5** i Angular SSR
- **Vitest** i **jsdom** — testy
- **ESLint** / Angular ESLint — kontrola jakości kodu

## Uruchomienie

### Wymagania

- Node.js zgodny z Angular 21 (zalecany Node.js 20.19+)
- npm lub Bun
- Dane dostępowe API dla używanych integracji (zob. [Konfiguracja środowiska](#konfiguracja-środowiska))

### Instalacja i start

```bash
git clone https://github.com/rrsaiwelt-a11y/Aqi.git
cd Aqi
npm install
npm start
```

Domyślnie serwer deweloperski Angulara będzie dostępny pod adresem `http://localhost:4200`.

Aby uruchomić aplikację na porcie `3000` z dostępem przez interfejs sieciowy:

```bash
npm run dev
```

W przypadku Bun:

```bash
bun install
bun run dev
```

## Konfiguracja środowiska

Plik `.env.example` zawiera oczekiwane zmienne. Utwórz lokalny plik środowiskowy i uzupełnij wartości odpowiednie dla swojego wdrożenia:

```bash
cp .env.example .env
```

```dotenv
GEMINI_API_KEY="twoj-klucz-gemini"
APP_URL="http://localhost:4200"
GOOGLE_MAPS_API_KEY="twoj-klucz-google-maps"
```

| Zmienna | Zastosowanie |
| --- | --- |
| `GEMINI_API_KEY` | Klucz używany do wywołań Gemini. Nie publikuj go ani nie commituj. |
| `APP_URL` | Bazowy adres aplikacji wykorzystywany m.in. w odwołaniach do własnych endpointów. |
| `GOOGLE_MAPS_API_KEY` | Włącza funkcje Google Maps. Ogranicz klucz do wymaganych API i originów. |

Niektóre platformy wdrożeniowe wstrzykują wartości przez konfigurację sekretów lub środowiska uruchomieniowego. Korzystaj z zaleceń platformy i nie umieszczaj sekretów w repozytorium ani publicznym bundlu klienta.

## Polecenia deweloperskie

| Polecenie | Opis |
| --- | --- |
| `npm start` | Uruchamia serwer deweloperski Angulara. |
| `npm run dev` | Uruchamia aplikację na porcie `3000`, z hostem `0.0.0.0`. |
| `npm run build` | Tworzy build produkcyjny. |
| `npm run watch` | Buduje aplikację w trybie obserwowania zmian. |
| `npm test` | Uruchamia skonfigurowany zestaw testów. |
| `npm run lint` | Uruchamia lintowanie Angulara. |
| `npm run serve:ssr:app` | Serwuje wygenerowany bundle SSR (po odpowiednim buildzie). |

## Architektura i struktura kodu

```text
src/
├── app/
│   ├── core/
│   │   ├── architecture-blueprints.ts  # Materiały referencyjne architektury
│   │   ├── google-maps-loader.ts       # Ładowanie Google Maps
│   │   ├── telemetry-store.ts          # Wspólny stan aplikacji i interakcje
│   │   ├── zero-trust-engine.ts        # Logika scenariuszy Zero Trust
│   │   └── zero-trust-engine.test.ts   # Testy silnika
│   ├── views/
│   │   ├── anomalies-view.ts
│   │   ├── architecture-view.ts
│   │   ├── dashboard-view.ts
│   │   ├── simulator-view.ts
│   │   └── worm-audit-view.ts
│   ├── app.ts                          # Główny komponent i nawigacja
│   ├── app.html
│   ├── app.config.ts
│   └── app.config.server.ts
├── main.ts
├── main.server.ts
├── server.ts                            # Punkt wejścia Express/SSR
└── styles.css
public/
└── assets/aistudio/                     # Obrazy podglądowe
```

Główny komponent i `TelemetryStore` zarządzają nawigacją między widokami oraz współdzielonym stanem. Widoki są importowane jako standalone components. Plik `app.routes.ts` jest obecnie pusty, dlatego nawigacja workspace opiera się na stanie aplikacji, a nie trasach URL.

## Bezpieczeństwo i dane

Projekt prezentuje koncepcje bezpieczeństwa telemetrii, m.in. weryfikację urządzeń i danych, podpisy Ed25519, MQTT przez mTLS, wykrywanie anomalii oraz niezmienny/audytowalny dziennik w stylu WORM. Przed wykorzystaniem z prawdziwymi urządzeniami lub danymi wrażliwymi:

- Traktuj aplikację jako demonstrator, dopóki integracje produkcyjne i zabezpieczenia nie zostaną wdrożone oraz niezależnie zweryfikowane.
- Nie umieszczaj kluczy API ani prywatnych kluczy podpisujących w repozytorium, bundlu przeglądarkowym, logach ani zrzutach ekranu.
- Ogranicz klucze Google Maps do wymaganych API i originów aplikacji.
- Zweryfikuj obsługę po stronie serwera, uwierzytelnianie, autoryzację, bezpieczeństwo transportu, rotację kluczy, retencję i integralność audytu.
- Weryfikuj telemetrię z zaufanymi źródłami — dashboard ani symulacja nie są autorytatywnym pomiarem.

## Współtworzenie

Zapraszamy do współpracy. W przypadku większych zmian najpierw otwórz issue, aby omówić kierunek. Dołącz odpowiednie testy i przed pull requestem uruchom właściwe kontrole:

```bash
npm test
npm run lint
npm run build
```

## Licencja

Projekt jest udostępniony na licencji MIT. Szczegóły znajdują się w pliku [LICENSE](LICENSE).

---

<div align="center">

**Lepszy wgląd w jakość powietrza. Mocniejszy model zaufanej telemetrii.**

</div>

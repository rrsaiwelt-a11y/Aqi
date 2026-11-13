# Pomorskie AQI Zero Trust — Release Notes / Informacja o wydaniu

## English

### Overview

Pomorskie AQI Zero Trust is an interactive environmental telemetry dashboard and architecture demonstrator. It explores how air-quality data can be presented alongside anomaly insight, auditability, and security-aware system design.

### Highlights

- AQI dashboard for Pomeranian monitoring scenarios
- Interactive Zero Trust packet simulation
- Anomaly investigation interface
- WORM-style audit-log concepts
- Architecture reference views, including TimescaleDB DDL and Ed25519 signing concepts
- Angular 21 frontend with modern development tooling

### Project status

This release is a demonstrator for exploration, simulation, and architecture review. It does not by itself provide a production telemetry backend, guarantee a live AQI feed, or certify a complete security deployment. Integrations with real sensors and production controls require additional implementation and validation.

### Run locally

```bash
npm install
npm start
```

See [README.md](README.md) for setup, environment variables, developer commands, and security notes.

## Polski

### Opis

Pomorskie AQI Zero Trust to interaktywny dashboard telemetrii środowiskowej i demonstrator architektury. Projekt pokazuje, jak prezentować dane o jakości powietrza wraz z analizą anomalii, audytowalnością i projektowaniem systemów z myślą o bezpieczeństwie.

### Najważniejsze elementy

- Dashboard AQI dla scenariuszy monitorowania województwa pomorskiego
- Interaktywna symulacja pakietów Zero Trust
- Interfejs analizy anomalii
- Koncepcje dziennika audytowego w stylu WORM
- Widoki architektury, w tym DDL TimescaleDB i koncepcja podpisów Ed25519
- Frontend Angular 21 z nowoczesnymi narzędziami deweloperskimi

### Status projektu

To wydanie ma charakter demonstracyjny i służy do eksploracji, symulacji oraz przeglądu architektury. Samo w sobie nie zapewnia produkcyjnego backendu telemetrii, nie gwarantuje dostępu do bieżących danych AQI ani nie stanowi certyfikacji zabezpieczeń. Integracja z prawdziwymi czujnikami i wdrożenie kontroli produkcyjnych wymagają dodatkowej pracy oraz walidacji.

### Uruchomienie lokalne

```bash
npm install
npm start
```

Instrukcje konfiguracji, zmienne środowiskowe, polecenia deweloperskie i informacje o bezpieczeństwie znajdują się w [README.pl.md](README.pl.md).

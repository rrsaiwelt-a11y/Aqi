<div align="center">

# Pomorskie AQI Zero Trust

### Environmental telemetry, anomaly insight, and security-aware system design.

An interactive Angular workspace for exploring air-quality telemetry across Poland’s Pomeranian region. Bring together an AQI dashboard, Zero Trust simulations, anomaly analysis, WORM audit concepts, and architecture references in one experience.

[Explore the repository](https://github.com/rrsaiwelt-a11y/Aqi) · [Report an issue](https://github.com/rrsaiwelt-a11y/Aqi/issues) · [Polski](README.pl.md)

[![Angular](https://img.shields.io/badge/Angular-21-DD0031?logo=angular&logoColor=white)](https://angular.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.9-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Tailwind CSS](https://img.shields.io/badge/Tailwind_CSS-4-06B6D4?logo=tailwindcss&logoColor=white)](https://tailwindcss.com/)
[![Tests](https://img.shields.io/badge/tests-Vitest-6E9F18?logo=vitest&logoColor=white)](https://vitest.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

</div>

---

## Product overview

**Pomorskie AQI Zero Trust** is an interactive application concept for exploring how environmental telemetry can be observed and evaluated through a security-first lens. It combines operational-style views with an explorable reference architecture for locations including Ustka, Słupsk, and the Tricity area.

| Workspace | What it offers |
| --- | --- |
| **AQI Dashboard** | Geographic and at-a-glance views of air-quality telemetry. |
| **Zero Trust Simulator** | Interactive telemetry packet and security-scenario simulations. |
| **Anomaly Detection** | A workspace for inspecting unusual telemetry patterns. |
| **WORM Audit** | An interface for exploring tamper-evident audit-log concepts. |
| **Architecture & DDL** | Reference material for system architecture, TimescaleDB DDL, and Ed25519 signing. |

> **Scope:** This repository contains a frontend application and demonstrator. Terms such as mTLS, Ed25519, and WORM describe the system model and architecture presented by the project; the UI alone is not proof of a production security deployment or a live AQI data feed.

## Demo & screenshots

No public hosted demo URL is currently configured. Run the application locally using the instructions below to explore it.

<div align="center">

| Preview 1 | Preview 2 | Preview 3 |
| --- | --- | --- |
| ![Pomorskie AQI Zero Trust preview 1](public/assets/aistudio/image_717dc2d6.png) | ![Pomorskie AQI Zero Trust preview 2](public/assets/aistudio/image_9dc195d3.png) | ![Pomorskie AQI Zero Trust preview 3](public/assets/aistudio/image_cb270541.png) |

</div>

## Technology

- **Angular 21** with standalone components and signals
- **TypeScript 5.9** and **RxJS 7**
- **Angular Material/CDK** and **Tailwind CSS 4**
- **Google Maps** integration for geographic context
- **Express 5** and Angular SSR
- **Vitest** and **jsdom** for tests
- **ESLint** / Angular ESLint for linting

## Getting started

### Prerequisites

- Node.js compatible with the Angular 21 toolchain (Node.js 20.19+ recommended)
- npm or Bun
- API credentials for integrations you plan to use (see [Environment configuration](#environment-configuration))

### Install and run

```bash
git clone https://github.com/rrsaiwelt-a11y/Aqi.git
cd Aqi
npm install
npm start
```

The Angular development server is available at `http://localhost:4200` by default.

For the network-accessible development command (port `3000`):

```bash
npm run dev
```

With Bun:

```bash
bun install
bun run dev
```

## Environment configuration

The repository includes `.env.example` with the expected variables. Create a local environment file and provide values appropriate to your deployment:

```bash
cp .env.example .env
```

```dotenv
GEMINI_API_KEY="your-gemini-api-key"
APP_URL="http://localhost:4200"
GOOGLE_MAPS_API_KEY="your-google-maps-api-key"
```

| Variable | Purpose |
| --- | --- |
| `GEMINI_API_KEY` | Used for Gemini API calls. Keep it secret and never commit a real key. |
| `APP_URL` | Base URL used by the hosted application for self-referential links and endpoints. |
| `GOOGLE_MAPS_API_KEY` | Enables Google Maps functionality. Restrict the key to required APIs and origins. |

Some deployment platforms may inject values through their secrets/runtime configuration. Follow your deployment platform's guidance and never place secrets in source control or public client bundles.

## Developer commands

| Command | Description |
| --- | --- |
| `npm start` | Start the Angular development server. |
| `npm run dev` | Start the app on port `3000`, bound to `0.0.0.0`. |
| `npm run build` | Create a production build. |
| `npm run watch` | Build in development watch mode. |
| `npm test` | Run the configured test suite. |
| `npm run lint` | Run Angular linting. |
| `npm run serve:ssr:app` | Serve the generated SSR server bundle after a compatible build. |

## Architecture & code map

```text
src/
├── app/
│   ├── core/
│   │   ├── architecture-blueprints.ts  # Architecture reference content
│   │   ├── google-maps-loader.ts       # Maps loading integration
│   │   ├── telemetry-store.ts          # Shared application state and interactions
│   │   ├── zero-trust-engine.ts        # Zero Trust scenario logic
│   │   └── zero-trust-engine.test.ts   # Engine tests
│   ├── views/
│   │   ├── anomalies-view.ts
│   │   ├── architecture-view.ts
│   │   ├── dashboard-view.ts
│   │   ├── simulator-view.ts
│   │   └── worm-audit-view.ts
│   ├── app.ts                          # Root component and workspace navigation
│   ├── app.html
│   ├── app.config.ts
│   └── app.config.server.ts
├── main.ts
├── main.server.ts
├── server.ts                            # Express/SSR entry point
└── styles.css
public/
└── assets/aistudio/                     # Preview images
```

The root component and `TelemetryStore` manage workspace navigation and shared application state. Views are imported as standalone components. `app.routes.ts` is currently empty, so the main workspace navigation is state-based rather than URL-route-based.

## Security & data-handling notes

The project explores telemetry security concepts including device/data verification, Ed25519 signatures, MQTT over mTLS, anomaly detection, and immutable/WORM-style audit history. Before using it with real devices or sensitive data:

- Treat the current application as a demonstrator until production integrations and controls are implemented and independently reviewed.
- Keep API keys and private signing material out of the repository, browser bundle, logs, and screenshots.
- Restrict Google Maps keys by API and application origin.
- Review server-side handling, authentication, authorization, transport security, key rotation, retention, and audit integrity for the actual deployment.
- Validate telemetry against trusted sources; a dashboard or simulation is not an authoritative measurement source.

## Contributing

Contributions are welcome. For substantial changes, open an issue first to discuss the proposed direction. Include relevant tests and run the applicable checks before submitting a pull request:

```bash
npm test
npm run lint
npm run build
```

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.

---

<div align="center">

**A clearer view of air quality. A stronger model for trustworthy telemetry.**

</div>

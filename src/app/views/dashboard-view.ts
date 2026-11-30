import { isPlatformBrowser } from '@angular/common';
import {
  ChangeDetectionStrategy,
  Component,
  OnDestroy,
  OnInit,
  PLATFORM_ID,
  computed,
  effect,
  inject,
  signal,
  untracked,
  viewChild,
} from '@angular/core';
import {
  GoogleMap,
  MapAdvancedMarker,
  MapInfoWindow,
  MapPolyline,
} from '@angular/google-maps';
import { MatIconModule } from '@angular/material/icon';
import { D3HistoricalTrendChart } from '../components/d3-historical-trend-chart';
import {
  PollutionHeatmapOverlayHandle,
  createPollutionHeatmapOverlay,
} from '../components/google-map-heatmap-overlay';
import { MqttMtlsStatusBar } from '../components/mqtt-mtls-status-bar';
import { RechartsLastHourAqiPanel } from '../components/recharts-last-hour-aqi-panel';
import { GoogleMapsLoader } from '../core/google-maps-loader';
import { TelemetryStore } from '../core/telemetry-store';
import {
  AnomalyRecord,
  AqiMapVisualStyle,
  HeatmapMetricKey,
  LastPacketIntegrityMeta,
  PomeraniaHeatmapField,
  PomeranianRegion,
  StationNode,
  StationSource,
  TrendHorizonKey,
  TrendMetricKey,
  buildDashboardTelemetryAndAnomaliesCsv,
  buildHistoricalTrendCsv,
  buildPomeraniaPollutionHeatmapField,
  buildStationHistoricalTrends,
  computeWindowedSeriesStats,
  exportDashboardMeasurementsToAuditCsv,
  filterDashboardAnomalies,
  getAqiMapVisualStyle,
} from '../core/zero-trust-engine';

interface MapStationMarkerVm {
  station: StationNode;
  style: AqiMapVisualStyle;
  position: google.maps.LatLngLiteral;
  zIndex: number;
  content: HTMLElement | null;
}

interface CorrelationPolylineVm {
  id: string;
  path: google.maps.LatLngLiteral[];
  options: google.maps.PolylineOptions;
}

@Component({
  selector: 'app-dashboard-view',
  imports: [
    MatIconModule,
    GoogleMap,
    MapAdvancedMarker,
    MapInfoWindow,
    MapPolyline,
    D3HistoricalTrendChart,
    MqttMtlsStatusBar,
    RechartsLastHourAqiPanel,
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="space-y-8">
      <!-- Top Architectural Context & Regional Telemetry Strip -->
      <section class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 transition-colors duration-200">
        <div class="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 pb-6 border-b border-slate-200 dark:border-slate-800">
          <div>
            <p class="text-xs font-mono text-slate-500 dark:text-slate-400">
              Województwo Pomorskie · Architektura Zero Trust (Ed25519 + mTLS MQTT :8883 + TimescaleDB)
            </p>
            <h1 class="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100 mt-1" style="text-wrap: balance;">
              Monitoring Jakości Powietrza (AQI) i Integralności Telemetrii
            </h1>
          </div>
          <div class="flex flex-wrap items-center gap-3">
            <button
              type="button"
              (click)="openSimulatorForSelected()"
              class="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-sky-700 hover:bg-sky-800 dark:bg-sky-600 dark:hover:bg-sky-500 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <mat-icon class="!text-base !w-4 !h-4 leading-none">verified_user</mat-icon>
              <span>Testuj pakiet ze stacji {{ store.selectedStation().stationCode }}</span>
            </button>
            <button
              type="button"
              (click)="store.triggerPublicApiSync()"
              class="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <mat-icon class="!text-base !w-4 !h-4 leading-none">sync</mat-icon>
              <span>Synchronizuj GIOŚ / Airly</span>
            </button>
            <button
              type="button"
              data-testid="dashboard-header-export-measurements-csv-btn"
              [disabled]="store.filteredStations().length === 0"
              (click)="exportCurrentMeasurementsAuditCsv()"
              class="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-emerald-700 hover:bg-emerald-800 dark:bg-emerald-600 dark:hover:bg-emerald-500 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <mat-icon class="!text-base !w-4 !h-4 leading-none">fact_check</mat-icon>
              <span>Eksportuj pomiary CSV (Audyt)</span>
            </button>
            <button
              type="button"
              data-testid="dashboard-export-csv-btn"
              [disabled]="store.filteredStations().length === 0 && filteredDashboardAnomalies().length === 0"
              (click)="exportDashboardCsv()"
              class="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-emerald-900 dark:text-emerald-200 bg-emerald-50 dark:bg-emerald-950/60 hover:bg-emerald-100 dark:hover:bg-emerald-900/60 border border-emerald-200 dark:border-emerald-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <mat-icon class="!text-base !w-4 !h-4 leading-none">download</mat-icon>
              <span>Eksportuj CSV (AQI + Anomalie)</span>
            </button>
          </div>
        </div>

        <!-- Above-the-Fold Real-Time mTLS MQTT Message Broker Connectivity Indicator -->
        @let brokerHealth = store.mqttMtlsHealth();
        @let broker = brokerHealth.broker;
        <div
          data-testid="dashboard-broker-status-indicator"
          role="region"
          aria-label="Status połączenia brokera MQTT mTLS w czasie rzeczywistym"
          class="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3 py-3.5 border-b border-slate-200 dark:border-slate-800"
        >
          <div class="flex flex-wrap items-center gap-2.5 min-w-0">
            <span class="relative flex items-center justify-center w-5 h-5 shrink-0" aria-hidden="true">
              @if (!store.mqttStreamLivePaused() && broker.state !== 'disconnected') {
                <span
                  [class]="
                    broker.state === 'degraded' || broker.state === 'reconnecting'
                      ? 'absolute inline-flex h-3.5 w-3.5 rounded-full bg-amber-500/45 animate-ping'
                      : 'absolute inline-flex h-3.5 w-3.5 rounded-full bg-emerald-500/45 animate-ping'
                  "
                ></span>
              }
              <span
                [class]="
                  broker.state === 'disconnected'
                    ? 'relative inline-flex h-2 w-2 rounded-full bg-rose-600 dark:bg-rose-400'
                    : broker.state === 'degraded' || broker.state === 'reconnecting'
                      ? 'relative inline-flex h-2 w-2 rounded-full bg-amber-500 dark:bg-amber-400'
                      : 'relative inline-flex h-2 w-2 rounded-full bg-emerald-600 dark:bg-emerald-400'
                "
              ></span>
            </span>

            <mat-icon
              [class]="
                broker.state === 'disconnected'
                  ? '!text-base !w-4 !h-4 leading-none text-rose-700 dark:text-rose-400 shrink-0'
                  : broker.state === 'degraded' || broker.state === 'reconnecting'
                    ? '!text-base !w-4 !h-4 leading-none text-amber-600 dark:text-amber-400 shrink-0'
                    : '!text-base !w-4 !h-4 leading-none text-emerald-700 dark:text-emerald-400 shrink-0'
              "
            >
              {{
                broker.state === 'disconnected'
                  ? 'cloud_off'
                  : broker.state === 'reconnecting'
                    ? 'sync'
                    : broker.state === 'degraded'
                      ? 'gpp_maybe'
                      : 'hub'
              }}
            </mat-icon>

            <span class="text-xs font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
              Broker MQTT mTLS:
            </span>

            <span
              data-testid="dashboard-broker-state-label"
              [class]="
                broker.state === 'disconnected'
                  ? 'text-xs font-mono font-bold text-rose-700 dark:text-rose-400 whitespace-nowrap'
                  : broker.state === 'degraded' || broker.state === 'reconnecting'
                    ? 'text-xs font-mono font-bold text-amber-700 dark:text-amber-400 whitespace-nowrap'
                    : 'text-xs font-mono font-bold text-emerald-700 dark:text-emerald-400 whitespace-nowrap'
              "
            >
              {{ broker.label }}
            </span>

            <span class="text-xs font-mono text-slate-500 dark:text-slate-400 tabular-nums">
              <span aria-hidden="true">·</span>
              {{ broker.host }}:{{ broker.port }}
              <span aria-hidden="true">·</span>
              RTT {{ broker.pingMs }} ms
              <span aria-hidden="true">·</span>
              {{ broker.activeClientsCount }}/{{ broker.totalEdgeClientsCount }} sesji Edge
              <span aria-hidden="true">·</span>
              {{ broker.throughputMsgPerMin }} msg/min
              <span aria-hidden="true">·</span>
              Impuls #{{ brokerHealth.tickCount }}
            </span>
          </div>

          <div class="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              data-testid="dashboard-broker-probe-btn"
              (click)="store.runLiveMtlsStreamProbe(true)"
              class="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <mat-icon class="!text-sm !w-4 !h-4 leading-none">network_check</mat-icon>
              <span>Ping mTLS</span>
            </button>

            <button
              type="button"
              data-testid="dashboard-broker-scroll-btn"
              (click)="scrollToMqttBrokerPanel()"
              class="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-sky-900 dark:text-sky-200 bg-sky-50 dark:bg-sky-950/60 hover:bg-sky-100 dark:hover:bg-sky-900/60 border border-sky-200 dark:border-sky-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <mat-icon class="!text-sm !w-4 !h-4 leading-none">tune</mat-icon>
              <span>Kanały MQTT</span>
            </button>
          </div>
        </div>

        <!-- 4-Column Regional & Security KPI Strip -->
        <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-6 pt-6">
          @for (reg of store.regionalSummary(); track reg.region) {
            <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-4 bg-slate-50/60 dark:bg-slate-950/60">
              <div class="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                <span class="font-semibold text-slate-700 dark:text-slate-200">Region: {{ reg.region }}</span>
                <span class="font-mono tabular-nums">{{ reg.ownEdgeCount }} edge · {{ reg.stationsCount }} łącznie</span>
              </div>
              <div class="mt-2 flex items-baseline gap-2">
                <span class="text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">{{ reg.avgPm25.toFixed(1) }}</span>
                <span class="text-xs font-mono text-slate-500 dark:text-slate-400">µg/m³ śr. PM2.5</span>
              </div>
              <p class="mt-1.5 text-xs text-slate-600 dark:text-slate-400 font-mono tabular-nums">
                Średni indeks AQI: {{ reg.avgAqi }}
                @if (reg.region === 'Ustka') {
                  <span>· Baza referencyjna tła</span>
                }
              </p>
            </div>
          }

          <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-4 bg-slate-50/60 dark:bg-slate-950/60">
            <div class="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
              <span class="font-semibold text-slate-700 dark:text-slate-200">Łańcuch WORM i Detekcja</span>
              <span class="font-mono text-emerald-700 dark:text-emerald-400 font-semibold">● Integralny</span>
            </div>
            <div class="mt-2 flex items-baseline gap-2">
              <span class="text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                {{ store.wormIntegrityStatus().checkedCount }}
              </span>
              <span class="text-xs font-mono text-slate-500 dark:text-slate-400">bloków SHA-256 WORM</span>
            </div>
            <p class="mt-1.5 text-xs text-slate-600 dark:text-slate-400 font-mono tabular-nums">
              Aktywne anomalie: {{ store.unresolvedAnomaliesCount() }} · Podpisy: Ed25519
            </p>
          </div>
        </div>
      </section>

      <!-- Filter & Control Bar -->
      <section class="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 transition-colors duration-200">
        <div class="flex flex-wrap items-center gap-3">
          <div class="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg" role="group" aria-label="Filtr regionu">
            @for (regOpt of regionOptions; track regOpt.value) {
              <button
                type="button"
                (click)="setRegionFilter(regOpt.value)"
                [class]="
                  store.selectedRegion() === regOpt.value
                    ? 'px-3 py-1.5 text-xs font-semibold rounded-md bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs transition-colors whitespace-nowrap shrink-0 cursor-pointer'
                    : 'px-3 py-1.5 text-xs font-medium rounded-md text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap shrink-0 cursor-pointer'
                "
              >
                {{ regOpt.label }}
              </button>
            }
          </div>

          <div class="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg" role="group" aria-label="Filtr źródła danych">
            @for (srcOpt of sourceOptions; track srcOpt.value) {
              <button
                type="button"
                (click)="setSourceFilter(srcOpt.value)"
                [class]="
                  store.selectedSource() === srcOpt.value
                    ? 'px-3 py-1.5 text-xs font-semibold rounded-md bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs transition-colors whitespace-nowrap shrink-0 cursor-pointer'
                    : 'px-3 py-1.5 text-xs font-medium rounded-md text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap shrink-0 cursor-pointer'
                "
              >
                {{ srcOpt.label }}
              </button>
            }
          </div>
        </div>

        <div class="flex items-center gap-2">
          <label for="station-search-input" class="sr-only">Szukaj stacji po nazwie lub kodzie</label>
          <div class="relative w-full sm:w-72">
            <input
              id="station-search-input"
              type="text"
              [value]="store.searchQuery()"
              (input)="onSearchInput($event)"
              placeholder="Szukaj stacji (np. aq-ustka-001)…"
              class="w-full pl-3 pr-8 py-1.5 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none focus:border-sky-600 dark:focus:border-sky-500"
            />
            @if (store.searchQuery()) {
              <button
                type="button"
                (click)="clearSearch()"
                aria-label="Wyczyść wyszukiwanie"
                class="absolute right-2 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
              >
                <mat-icon class="!text-sm !w-4 !h-4">close</mat-icon>
              </button>
            }
          </div>
        </div>
      </section>

      <!-- AQI Safety Threshold & Visual Alert Controls Bar -->
      <section
        data-testid="aqi-thresholds-bar"
        aria-label="Konfiguracja progów bezpieczeństwa AQI i alertów wizualnych"
        class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-3 transition-colors duration-200"
      >
        <div class="flex flex-col md:flex-row md:items-center md:justify-between gap-3">
          <div class="flex items-center gap-2.5">
            <mat-icon
              [class]="
                store.activeAqiBreaches().length > 0
                  ? '!text-amber-600 dark:!text-amber-400 !text-lg !w-5 !h-5 leading-none shrink-0'
                  : '!text-emerald-700 dark:!text-emerald-400 !text-lg !w-5 !h-5 leading-none shrink-0'
              "
            >
              {{ store.activeAqiBreaches().length > 0 ? 'notifications_active' : 'verified_user' }}
            </mat-icon>
            <div>
              <h2 class="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Progi bezpieczeństwa AQI i alerty wizualne
              </h2>
              <p class="text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                Aktywne przekroczenia (zweryfikowane):
                <strong
                  data-testid="aqi-breaches-count"
                  [class]="store.activeAqiBreaches().length > 0 ? 'text-amber-700 dark:text-amber-400' : 'text-emerald-700 dark:text-emerald-400'"
                >
                  {{ store.activeAqiBreaches().length }}
                </strong>
                · Odseparowane od pakietów odrzuconych
              </p>
            </div>
          </div>

          <div class="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              data-testid="aqi-scan-btn"
              (click)="store.triggerAqiThresholdScan()"
              class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <mat-icon class="!text-sm !w-4 !h-4 leading-none">radar</mat-icon>
              <span>Sprawdź progi AQI</span>
            </button>
            <button
              type="button"
              data-testid="aqi-simulate-exceedance-btn"
              (click)="store.simulateAqiThresholdExceedance('aq-slupsk-002', 'critical')"
              class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-amber-900 dark:text-amber-200 bg-amber-50 dark:bg-amber-950/60 hover:bg-amber-100 dark:hover:bg-amber-900/60 border border-amber-200 dark:border-amber-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <mat-icon class="!text-sm !w-4 !h-4 leading-none">warning_amber</mat-icon>
              <span>Symuluj alarm AQI</span>
            </button>
            <button
              type="button"
              data-testid="aqi-mute-toggle-btn"
              (click)="store.toggleAqiAlertsMuted()"
              [class]="
                store.aqiAlertsMuted()
                  ? 'inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100 bg-slate-200 dark:bg-slate-700 hover:bg-slate-300 dark:hover:bg-slate-600 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer'
                  : 'inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-600 dark:text-slate-300 bg-white dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer'
              "
            >
              <mat-icon class="!text-sm !w-4 !h-4 leading-none">
                {{ store.aqiAlertsMuted() ? 'notifications_off' : 'notifications' }}
              </mat-icon>
              <span>{{ store.aqiAlertsMuted() ? 'Włącz alerty' : 'Wycisz alerty' }}</span>
            </button>
          </div>
        </div>

        <div class="flex flex-wrap items-center justify-between gap-3 pt-3 border-t border-slate-100 dark:border-slate-800">
          <div class="flex flex-wrap items-center gap-3">
            <label for="aqi-warning-threshold" class="inline-flex items-center gap-1.5 text-xs text-slate-700 dark:text-slate-300">
              <span class="font-medium whitespace-nowrap">Próg ostrzegawczy</span>
              <input
                id="aqi-warning-threshold"
                data-testid="aqi-warning-threshold-input"
                type="number"
                min="10"
                max="200"
                step="5"
                [value]="store.aqiSafetyThresholds().warningThreshold"
                (change)="onWarningThresholdChange($event)"
                class="w-16 px-2 py-1 text-xs font-mono tabular-nums text-slate-900 dark:text-slate-100 bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus:outline-none focus:border-sky-600 dark:focus:border-sky-500"
              />
            </label>

            <label for="aqi-critical-threshold" class="inline-flex items-center gap-1.5 text-xs text-slate-700 dark:text-slate-300">
              <span class="font-medium whitespace-nowrap">Próg krytyczny</span>
              <input
                id="aqi-critical-threshold"
                data-testid="aqi-critical-threshold-input"
                type="number"
                min="20"
                max="300"
                step="5"
                [value]="store.aqiSafetyThresholds().criticalThreshold"
                (change)="onCriticalThresholdChange($event)"
                class="w-16 px-2 py-1 text-xs font-mono tabular-nums text-slate-900 dark:text-slate-100 bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus:outline-none focus:border-sky-600 dark:focus:border-sky-500"
              />
            </label>

            <div class="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg" role="group" aria-label="Presety progów AQI">
              <button
                type="button"
                data-testid="aqi-preset-who"
                (click)="applyAqiThresholdPreset(35, 75)"
                [class]="
                  store.aqiSafetyThresholds().warningThreshold === 35 && store.aqiSafetyThresholds().criticalThreshold === 75
                    ? 'px-2.5 py-1 text-[11px] font-semibold rounded-md bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs transition-colors whitespace-nowrap shrink-0 cursor-pointer'
                    : 'px-2.5 py-1 text-[11px] font-medium rounded-md text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap shrink-0 cursor-pointer'
                "
              >
                WHO 35/75
              </button>
              <button
                type="button"
                data-testid="aqi-preset-standard"
                (click)="applyAqiThresholdPreset(50, 100)"
                [class]="
                  store.aqiSafetyThresholds().warningThreshold === 50 && store.aqiSafetyThresholds().criticalThreshold === 100
                    ? 'px-2.5 py-1 text-[11px] font-semibold rounded-md bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs transition-colors whitespace-nowrap shrink-0 cursor-pointer'
                    : 'px-2.5 py-1 text-[11px] font-medium rounded-md text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap shrink-0 cursor-pointer'
                "
              >
                Standard 50/100
              </button>
            </div>
          </div>

          <span class="text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
            Dane symulowane oznaczone jawnie jako Symulacja (zgodnie z rozdz. 3.1)
          </span>
        </div>

        @if (store.activeAqiBreaches().length > 0) {
          <div
            data-testid="active-aqi-breaches-strip"
            class="pt-3 border-t border-amber-200/80 dark:border-amber-900/60 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-2.5"
          >
            <div class="flex flex-wrap items-center gap-2 text-xs font-mono">
              <span class="font-semibold text-amber-800 dark:text-amber-300">
                Przekroczenia na żywo:
              </span>
              @for (breach of store.activeAqiBreaches(); track breach.alertId) {
                <button
                  type="button"
                  (click)="focusStationOnMap(breach.stationCode)"
                  [class]="
                    breach.severity === 'danger'
                      ? 'inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border border-rose-300 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/60 text-rose-900 dark:text-rose-200 hover:bg-rose-100 dark:hover:bg-rose-900/60 font-mono text-[11px] font-semibold tabular-nums cursor-pointer whitespace-nowrap'
                      : 'inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/60 text-amber-900 dark:text-amber-200 hover:bg-amber-100 dark:hover:bg-amber-900/60 font-mono text-[11px] font-semibold tabular-nums cursor-pointer whitespace-nowrap'
                  "
                >
                  <mat-icon class="!text-xs !w-3.5 !h-3.5 leading-none">place</mat-icon>
                  <span>{{ breach.stationCode }} · AQI {{ breach.aqi }} &gt; {{ breach.thresholdExceeded }}</span>
                </button>
              }
            </div>

            <button
              type="button"
              data-testid="aqi-trigger-toast-btn"
              (click)="store.triggerAqiThresholdScan()"
              class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white bg-amber-700 hover:bg-amber-800 dark:bg-amber-600 dark:hover:bg-amber-500 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer self-start lg:self-auto"
            >
              <mat-icon class="!text-sm !w-4 !h-4 leading-none">notifications_active</mat-icon>
              <span>Wyświetl powiadomienie toast</span>
            </button>
          </div>
        }
      </section>

      <!-- Real-Time mTLS Handshake Health & MQTT Telemetry Stream Indicator -->
      <app-mqtt-mtls-status-bar />

      <!-- Main Split Workspace: Left (Interactive Pomerania Map + Station Table) / Right (Selected Station Inspector) -->
      <div class="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <!-- Left 7 Columns: Interactive Google Map (TimescaleDB + PostGIS) + Station Table -->
        <div class="xl:col-span-7 space-y-6">
          <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 transition-colors duration-200">
            <div class="flex flex-col gap-3 pb-4 border-b border-slate-200 dark:border-slate-800">
              <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                <h2 class="text-base font-semibold text-slate-900 dark:text-slate-100">
                  Mapa Stacji AQI Województwa Pomorskiego (TimescaleDB + PostGIS)
                </h2>
                <div class="flex flex-wrap items-center gap-2 shrink-0">
                  <div class="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg" role="group" aria-label="Tryb mapy">
                    <button
                      type="button"
                      (click)="setMapViewMode('google')"
                      [class]="
                        mapViewMode() === 'google'
                          ? 'inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-semibold rounded-md bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs cursor-pointer'
                          : 'inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded-md text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer'
                      "
                    >
                      <mat-icon class="!text-sm !w-3.5 !h-3.5 leading-none">map</mat-icon>
                      <span>Mapa Google</span>
                    </button>
                    <button
                      type="button"
                      (click)="setMapViewMode('svg')"
                      [class]="
                        mapViewMode() === 'svg'
                          ? 'inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-semibold rounded-md bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs cursor-pointer'
                          : 'inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded-md text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer'
                      "
                    >
                      <mat-icon class="!text-sm !w-3.5 !h-3.5 leading-none">hub</mat-icon>
                      <span>Topologia SVG</span>
                    </button>
                  </div>

                  <button
                    type="button"
                    (click)="refreshTimescaleStations()"
                    [disabled]="store.timescaledbLoading()"
                    class="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-semibold text-sky-800 dark:text-sky-300 bg-sky-50 dark:bg-sky-950/60 hover:bg-sky-100 dark:hover:bg-sky-900/60 border border-sky-200 dark:border-sky-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
                  >
                    <mat-icon class="!text-sm !w-3.5 !h-3.5 leading-none">refresh</mat-icon>
                    <span>{{ store.timescaledbLoading() ? 'Pobieranie…' : 'Odśwież TimescaleDB' }}</span>
                  </button>
                </div>
              </div>
              <p class="text-xs text-slate-500 dark:text-slate-400">
                Wizualizacja punktowa stacji z kolorystycznym kodowaniem stanu powietrza (AQI). Kliknij punkt na mapie, aby otworzyć szczegóły i audyt Ed25519.
              </p>
            </div>

            <!-- Interactive Map Controls Bar -->
            <div class="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs">
              <div class="flex flex-wrap items-center gap-2">
                @if (mapViewMode() === 'google') {
                  <button
                    type="button"
                    (click)="fitPomeraniaBounds()"
                    [disabled]="!mapsLoader.isReady()"
                    class="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-md transition-colors cursor-pointer disabled:opacity-40"
                  >
                    <mat-icon class="!text-sm !w-3.5 !h-3.5 leading-none">zoom_out_map</mat-icon>
                    <span>Dopasuj widok Pomorza</span>
                  </button>
                  <button
                    type="button"
                    (click)="toggleCorrelationLines()"
                    [class]="
                      showCorrelationLines()
                        ? 'inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-emerald-800 dark:text-emerald-300 bg-emerald-50 dark:bg-emerald-950/60 border border-emerald-200 dark:border-emerald-800 rounded-md transition-colors cursor-pointer'
                        : 'inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-slate-600 dark:text-slate-400 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-md transition-colors cursor-pointer'
                    "
                  >
                    <mat-icon class="!text-sm !w-3.5 !h-3.5 leading-none">timeline</mat-icon>
                    <span>Korelacje z Ustką (Poziom 1)</span>
                  </button>
                }

                <button
                  type="button"
                  data-testid="map-heatmap-toggle-btn"
                  (click)="togglePollutionHeatmap()"
                  [class]="
                    showPollutionHeatmap()
                      ? 'inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-semibold text-amber-900 dark:text-amber-200 bg-amber-50 dark:bg-amber-950/60 border border-amber-300 dark:border-amber-700 rounded-md transition-colors cursor-pointer'
                      : 'inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-slate-600 dark:text-slate-400 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-md transition-colors cursor-pointer'
                  "
                >
                  <mat-icon class="!text-sm !w-3.5 !h-3.5 leading-none">whatshot</mat-icon>
                  <span>Heatmapa stężeń</span>
                </button>

                @if (showPollutionHeatmap()) {
                  <div
                    class="inline-flex items-center gap-0.5 p-0.5 bg-slate-100 dark:bg-slate-800 rounded-md border border-slate-200 dark:border-slate-700"
                    role="group"
                    aria-label="Metryka heatmapy zanieczyszczeń"
                  >
                    @for (hmOpt of heatmapMetricOptions; track hmOpt.id) {
                      <button
                        type="button"
                        [attr.data-testid]="'heatmap-metric-' + hmOpt.id"
                        (click)="setHeatmapMetric(hmOpt.id)"
                        [class]="
                          heatmapMetric() === hmOpt.id
                            ? 'px-2 py-0.5 text-[11px] font-mono font-semibold rounded bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs cursor-pointer'
                            : 'px-2 py-0.5 text-[11px] font-mono font-medium rounded text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer'
                        "
                      >
                        {{ hmOpt.label }}
                      </button>
                    }
                  </div>
                }
              </div>
              <span class="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                Widoczne stacje: {{ mapMarkerViewModels().length }} / {{ store.stations().length }}
              </span>
            </div>

            @if (mapViewMode() === 'google') {

              <!-- Interactive Google Map Viewport (Explicit Non-Zero Height) -->
              <div class="mt-3 h-[400px] w-full rounded-lg overflow-hidden border border-slate-200 dark:border-slate-800 bg-slate-100 dark:bg-slate-950 relative">
                @if (mapsLoader.isReady()) {
                  <google-map
                    height="400px"
                    width="100%"
                    [center]="mapCenter"
                    [zoom]="mapZoom"
                    [mapId]="mapsLoader.mapId()"
                    [options]="mapOptions"
                    (mapInitialized)="onGoogleMapInitialized($event)"
                  >
                    @if (showCorrelationLines()) {
                      @for (line of correlationPolylines(); track line.id) {
                        <map-polyline [path]="line.path" [options]="line.options" />
                      }
                    }

                    @for (vm of mapMarkerViewModels(); track vm.station.stationCode) {
                      <map-advanced-marker
                        #markerRef="mapAdvancedMarker"
                        [position]="vm.position"
                        [title]="vm.station.name + ' (AQI: ' + vm.station.aqi + ' — ' + vm.style.label + ')'"
                        [content]="vm.content"
                        [zIndex]="vm.zIndex"
                        (mapClick)="onMarkerClick(vm.station, markerRef)"
                      />
                    }

                    <map-info-window>
                      @if (activeInfoWindowStation(); as st) {
                        @let stStyle = getStationStyle(st);
                        @let stPacket = store.getStationLastPacketIntegrity(st);
                        <div class="min-w-[250px] max-w-[310px] p-1 text-slate-900 font-sans">
                          <div class="flex items-center justify-between gap-2 pb-1.5 border-b border-slate-200">
                            <span class="font-mono text-xs font-bold text-slate-900">{{ st.stationCode }}</span>
                            <span
                              class="px-2 py-0.5 rounded text-[11px] font-mono font-bold text-white"
                              [style.background-color]="stStyle.hexColor"
                            >
                              AQI {{ st.aqi }} · {{ stStyle.label }}
                            </span>
                          </div>
                          <p class="text-xs font-semibold text-slate-800 mt-1.5 leading-snug">{{ st.name }}</p>
                          <p class="text-[11px] font-mono text-slate-500 mt-0.5 tabular-nums">
                            {{ st.location.lat.toFixed(4) }}°N, {{ st.location.lon.toFixed(4) }}°E · {{ st.region }}
                          </p>
                          <div class="grid grid-cols-2 gap-1.5 mt-2 text-[11px] font-mono bg-slate-50 border border-slate-200 rounded p-2 tabular-nums">
                            <div>
                              <span class="text-slate-500">PM2.5:</span>
                              <strong class="text-slate-900 ml-1">{{ st.latestData.pm25.toFixed(1) }} µg/m³</strong>
                            </div>
                            <div>
                              <span class="text-slate-500">PM10:</span>
                              <strong class="text-slate-900 ml-1">{{ st.latestData.pm10.toFixed(1) }} µg/m³</strong>
                            </div>
                            <div>
                              <span class="text-slate-500">NO₂:</span>
                              <strong class="text-slate-900 ml-1">{{ st.latestData.no2.toFixed(1) }} ppb</strong>
                            </div>
                            <div>
                              <span class="text-slate-500">O₃:</span>
                              <strong class="text-slate-900 ml-1">{{ st.latestData.o3.toFixed(1) }} ppb</strong>
                            </div>
                          </div>
                          <div
                            [class]="
                              stPacket.signatureValid && stPacket.mtlsValid && stPacket.nonceUnique
                                ? 'mt-2 rounded border border-emerald-200 bg-emerald-50 px-2 py-1.5 text-[11px] font-mono'
                                : 'mt-2 rounded border border-rose-200 bg-rose-50 px-2 py-1.5 text-[11px] font-mono'
                            "
                          >
                            <div class="flex items-center justify-between gap-2">
                              <span class="font-semibold text-slate-700">Podpis pakietu:</span>
                              @if (st.signatureStatus === 'verified') {
                                <span class="text-emerald-700 font-bold">● Ed25519 + mTLS OK</span>
                              } @else if (st.signatureStatus === 'external_api') {
                                <span class="text-sky-700 font-bold">◆ TLS 1.3 API OK</span>
                              } @else {
                                <span class="text-rose-700 font-bold">✖ Naruszenie!</span>
                              }
                            </div>
                            <div class="text-[10px] text-slate-600 mt-0.5 truncate">
                              nonce: {{ stPacket.nonce }} · {{ stPacket.timestamp }}
                            </div>
                          </div>
                          <button
                            type="button"
                            (click)="openSimulatorForSelected()"
                            class="mt-2.5 w-full inline-flex items-center justify-center gap-1.5 px-2.5 py-1.5 text-[11px] font-semibold text-white bg-sky-700 hover:bg-sky-800 rounded cursor-pointer"
                          >
                            <mat-icon class="!text-xs !w-3.5 !h-3.5 leading-none">verified_user</mat-icon>
                            <span>Weryfikuj w Symulatorze Zero Trust</span>
                          </button>
                        </div>
                      }
                    </map-info-window>
                  </google-map>
                } @else if (mapsLoader.status() === 'loading' || mapsLoader.status() === 'idle') {
                  <div class="h-full w-full flex flex-col items-center justify-center gap-2 text-slate-600 dark:text-slate-300 p-6 text-center">
                    <mat-icon class="!text-2xl !w-6 !h-6 animate-spin text-sky-700 dark:text-sky-400">progress_activity</mat-icon>
                    <p class="text-xs font-medium">Ładowanie Google Maps JavaScript API i współrzędnych PostGIS z TimescaleDB…</p>
                  </div>
                } @else {
                  <div class="h-full w-full flex flex-col items-center justify-center gap-3 text-slate-700 dark:text-slate-300 p-6 text-center bg-slate-50 dark:bg-slate-900">
                    <mat-icon class="!text-3xl !w-8 !h-8 text-amber-600 dark:text-amber-400">map</mat-icon>
                    <div class="max-w-md space-y-1">
                      <p class="text-sm font-semibold text-slate-900 dark:text-slate-100">Mapa Google Maps oczekuje na konfigurację lub połączenie sieciowe</p>
                      <p class="text-xs text-slate-600 dark:text-slate-400">
                        {{ mapsLoader.errorMessage() ?? 'Sprawdź konfigurację Google Maps Platform API Key lub przełącz widok na schemat topologii SVG.' }}
                      </p>
                    </div>
                    <button
                      type="button"
                      (click)="setMapViewMode('svg')"
                      class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white bg-slate-900 dark:bg-sky-600 hover:bg-slate-800 dark:hover:bg-sky-500 rounded-lg cursor-pointer"
                    >
                      <mat-icon class="!text-sm !w-4 !h-4 leading-none">hub</mat-icon>
                      <span>Przełącz na Topologię Pomorza (SVG)</span>
                    </button>
                  </div>
                }
              </div>
            } @else {
              <!-- Interactive SVG Map of Pomeranian Corridor (Ustka -> Słupsk -> Trójmiasto) -->
              <div class="mt-4 bg-slate-900 rounded-lg p-4 text-slate-100 relative overflow-hidden">
                <svg
                  viewBox="0 0 760 280"
                  class="w-full h-72 select-none"
                  role="img"
                  aria-label="Mapa węzłów pomiarowych w województwie pomorskim: Ustka, Słupsk i Trójmiasto"
                >
                  <!-- Baltic Sea & Coastline geometry -->
                  <path
                    d="M 0,0 L 760,0 L 760,115 Q 640,125 560,95 Q 480,60 360,72 Q 210,85 110,98 L 0,115 Z"
                    fill="#0c2340"
                  />
                  <path
                    d="M 0,115 L 110,98 Q 210,85 360,72 Q 480,60 560,95 Q 640,125 760,115"
                    fill="none"
                    stroke="#38bdf8"
                    stroke-width="2"
                    stroke-dasharray="4 2"
                  />
                  <text x="24" y="34" fill="#7dd3fc" font-size="11" font-family="JetBrains Mono, monospace">
                    MORZE BAŁTYCKIE — TŁO NADMORSKIE (NAPŁYW 275° WNW, 6.8 m/s)
                  </text>

                  <!-- Coordinate Grid Lines -->
                  <line x1="140" y1="0" x2="140" y2="280" stroke="#1e293b" stroke-width="1" />
                  <line x1="380" y1="0" x2="380" y2="280" stroke="#1e293b" stroke-width="1" />
                  <line x1="590" y1="0" x2="590" y2="280" stroke="#1e293b" stroke-width="1" />
                  <line x1="0" y1="185" x2="760" y2="185" stroke="#1e293b" stroke-width="1" />

                  <!-- Spatial Correlation Links from Ustka Baseline (140, 102) -->
                  <line x1="140" y1="102" x2="165" y2="195" stroke="#38bdf8" stroke-width="1.5" stroke-dasharray="5 3" />
                  <text x="68" y="158" fill="#94a3b8" font-size="10" font-family="JetBrains Mono, monospace">
                    r=0.78 (17.8 km)
                  </text>

                  <line x1="140" y1="102" x2="555" y2="108" stroke="#34d399" stroke-width="1.5" stroke-dasharray="5 3" />
                  <text x="310" y="96" fill="#6ee7b7" font-size="10" font-family="JetBrains Mono, monospace">
                    Pas nadmorski r=0.94 (112 km)
                  </text>

                  <line x1="140" y1="102" x2="625" y2="210" stroke="#f59e0b" stroke-width="1.5" stroke-dasharray="4 4" />
                  <text x="345" y="176" fill="#fcd34d" font-size="10" font-family="JetBrains Mono, monospace">
                    Ustka ↔ Gdańsk Wrzeszcz r=0.65
                  </text>

                  <!-- Zone Labels -->
                  <text x="95" y="258" fill="#cbd5e1" font-size="11" font-weight="600">
                    STREFA I: USTKA / SŁUPSK
                  </text>
                  <text x="515" y="258" fill="#cbd5e1" font-size="11" font-weight="600">
                    STREFA II: AGLOMERACJA TRÓJMIEJSKA
                  </text>

                  <!-- Real-Time Pollution Heatmap Radial Overlay (SVG Fallback Mode) -->
                  @if (showPollutionHeatmap()) {
                    <g data-testid="svg-pollution-heatmap-layer" aria-hidden="true">
                      <defs>
                        @for (plume of svgHeatmapPlumes(); track plume.id) {
                          <radialGradient [attr.id]="'svg-heat-' + plume.id" cx="50%" cy="50%" r="50%">
                            <stop offset="0%" [attr.stop-color]="plume.colorHex" [attr.stop-opacity]="plume.centerOpacity" />
                            <stop offset="55%" [attr.stop-color]="plume.colorHex" [attr.stop-opacity]="plume.midOpacity" />
                            <stop offset="100%" [attr.stop-color]="plume.colorHex" stop-opacity="0" />
                          </radialGradient>
                        }
                      </defs>
                      @for (plume of svgHeatmapPlumes(); track plume.id) {
                        <circle
                          [attr.cx]="plume.x"
                          [attr.cy]="plume.y"
                          [attr.r]="plume.radiusPx"
                          [attr.fill]="'url(#svg-heat-' + plume.id + ')'"
                        />
                      }
                    </g>
                  }

                  <!-- Station Nodes on Map Color-Coded by AQI -->
                  @for (node of mapCoordinates(); track node.station.stationCode) {
                    <g
                      class="cursor-pointer focus:outline-none"
                      role="button"
                      tabindex="0"
                      [attr.aria-label]="'Stacja ' + node.station.stationCode + ', AQI ' + node.station.aqi"
                      [attr.data-testid]="'svg-marker-' + node.station.stationCode"
                      (click)="onSvgNodeClick(node.station)"
                      (keydown.enter)="onSvgNodeClick(node.station)"
                    >
                      @if (store.selectedStationCode() === node.station.stationCode) {
                        <circle
                          [attr.cx]="node.x"
                          [attr.cy]="node.y"
                          r="16"
                          fill="none"
                          stroke="#38bdf8"
                          stroke-width="2"
                        />
                      }
                      <circle
                        [attr.cx]="node.x"
                        [attr.cy]="node.y"
                        r="9"
                        [attr.fill]="node.style.hexColor"
                        stroke="#ffffff"
                        stroke-width="2"
                      />
                      <text
                        [attr.x]="node.x + node.labelDx"
                        [attr.y]="node.y + node.labelDy"
                        fill="#f8fafc"
                        font-size="11"
                        font-family="JetBrains Mono, monospace"
                        font-weight="600"
                      >
                        {{ node.station.stationCode }} (AQI {{ node.station.aqi }})
                      </text>
                    </g>
                  }
                </svg>
              </div>
            }

            <!-- Interactive Map-Click Card: Current Sensor Readings & Last Packet Signature Integrity -->
            @if (clickedMapStation(); as clickedSt) {
              @let clickedStyle = getStationStyle(clickedSt);
              @let clickedPacket = clickedMapLastPacket()!;
              @let clickedAnomalies24h = store.getActiveAnomaliesCount(clickedSt.stationCode);
              <section
                data-testid="map-station-detail-card"
                aria-label="Karta wybranego punktu na mapie"
                class="mt-4 rounded-xl border border-sky-200 dark:border-sky-800/70 bg-slate-50/90 dark:bg-slate-950/70 p-4 space-y-4"
              >
                <div class="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-3 pb-3 border-b border-slate-200 dark:border-slate-800">
                  <div class="space-y-1">
                    <div class="flex flex-wrap items-center gap-2">
                      <span class="inline-flex items-center gap-1.5 text-xs font-mono font-bold text-sky-800 dark:text-sky-400">
                        <mat-icon class="!text-sm !w-4 !h-4 leading-none">location_on</mat-icon>
                        <span>Karta punktu mapy · {{ clickedSt.stationCode }}</span>
                      </span>
                      <span
                        class="px-2 py-0.5 rounded text-[11px] font-mono font-bold text-white tabular-nums"
                        [style.background-color]="clickedStyle.hexColor"
                      >
                        AQI {{ clickedSt.aqi }} · {{ clickedStyle.label }}
                      </span>
                      @if (clickedAnomalies24h > 0) {
                        <span class="px-2 py-0.5 rounded text-[11px] font-mono font-semibold bg-amber-100 dark:bg-amber-950/70 text-amber-900 dark:text-amber-300 border border-amber-300 dark:border-amber-800 tabular-nums">
                          Anomalie 24h: {{ clickedAnomalies24h }}
                        </span>
                      }
                    </div>
                    <h3 class="text-sm font-bold text-slate-900 dark:text-slate-100">{{ clickedSt.name }}</h3>
                    <p class="text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                      {{ clickedSt.region }} · {{ clickedSt.location.lat.toFixed(4) }}°N, {{ clickedSt.location.lon.toFixed(4) }}°E · {{ clickedSt.altitudeM }} m n.p.m. · Pomiar: {{ clickedSt.lastUpdated }}
                    </p>
                  </div>

                  <button
                    type="button"
                    (click)="closeMapStationCard()"
                    aria-label="Zamknij kartę punktu mapy"
                    class="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-slate-600 dark:text-slate-300 bg-white dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg transition-colors self-start shrink-0 cursor-pointer"
                  >
                    <mat-icon class="!text-sm !w-4 !h-4 leading-none">close</mat-icon>
                    <span>Zamknij kartę</span>
                  </button>
                </div>

                <!-- Two-Part Content: (A) Live Sensor Readings + (B) Last Packet Signature Integrity -->
                <div class="grid grid-cols-1 lg:grid-cols-12 gap-4">
                  <!-- (A) Current Sensor Readings -->
                  <div class="lg:col-span-6 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-3.5 space-y-3">
                    <div class="flex items-center justify-between">
                      <span class="text-xs font-semibold text-slate-800 dark:text-slate-200 inline-flex items-center gap-1.5">
                        <mat-icon class="!text-sm !w-4 !h-4 leading-none text-sky-700 dark:text-sky-400">sensors</mat-icon>
                        <span>Aktualne odczyty czujników</span>
                      </span>
                      <span class="text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                        r(Ustka) = {{ clickedSt.spatialCorrelationToUstka.toFixed(3) }}
                      </span>
                    </div>

                    <div class="grid grid-cols-3 gap-2 text-xs">
                      <div class="bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded p-2">
                        <div class="text-[11px] text-slate-500 dark:text-slate-400">PM2.5</div>
                        <div class="font-mono font-bold text-slate-900 dark:text-slate-100 tabular-nums mt-0.5">
                          {{ clickedSt.latestData.pm25.toFixed(1) }} <span class="text-[10px] font-normal text-slate-500 dark:text-slate-400">µg/m³</span>
                        </div>
                      </div>
                      <div class="bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded p-2">
                        <div class="text-[11px] text-slate-500 dark:text-slate-400">PM10</div>
                        <div class="font-mono font-bold text-slate-900 dark:text-slate-100 tabular-nums mt-0.5">
                          {{ clickedSt.latestData.pm10.toFixed(1) }} <span class="text-[10px] font-normal text-slate-500 dark:text-slate-400">µg/m³</span>
                        </div>
                      </div>
                      <div class="bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded p-2">
                        <div class="text-[11px] text-slate-500 dark:text-slate-400">NO₂</div>
                        <div class="font-mono font-bold text-slate-900 dark:text-slate-100 tabular-nums mt-0.5">
                          {{ clickedSt.latestData.no2.toFixed(1) }} <span class="text-[10px] font-normal text-slate-500 dark:text-slate-400">ppb</span>
                        </div>
                      </div>
                      <div class="bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded p-2">
                        <div class="text-[11px] text-slate-500 dark:text-slate-400">O₃</div>
                        <div class="font-mono font-bold text-slate-900 dark:text-slate-100 tabular-nums mt-0.5">
                          {{ clickedSt.latestData.o3.toFixed(1) }} <span class="text-[10px] font-normal text-slate-500 dark:text-slate-400">ppb</span>
                        </div>
                      </div>
                      <div class="bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded p-2">
                        <div class="text-[11px] text-slate-500 dark:text-slate-400">SO₂</div>
                        <div class="font-mono font-bold text-slate-900 dark:text-slate-100 tabular-nums mt-0.5">
                          {{ clickedSt.latestData.so2.toFixed(1) }} <span class="text-[10px] font-normal text-slate-500 dark:text-slate-400">ppb</span>
                        </div>
                      </div>
                      <div class="bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded p-2">
                        <div class="text-[11px] text-slate-500 dark:text-slate-400">CO</div>
                        <div class="font-mono font-bold text-slate-900 dark:text-slate-100 tabular-nums mt-0.5">
                          {{ clickedSt.latestData.co.toFixed(2) }} <span class="text-[10px] font-normal text-slate-500 dark:text-slate-400">ppm</span>
                        </div>
                      </div>
                    </div>

                    <div class="pt-2 border-t border-slate-100 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-600 dark:text-slate-400 tabular-nums">
                      <span>Temp: <strong class="text-slate-900 dark:text-slate-100">{{ clickedSt.latestData.temp.toFixed(1) }} °C</strong></span>
                      <span>Wilgotność: <strong class="text-slate-900 dark:text-slate-100">{{ clickedSt.latestData.hum }} %</strong></span>
                      <span>Wiatr: <strong class="text-slate-900 dark:text-slate-100">{{ clickedSt.latestData.wind_speed.toFixed(1) }} m/s ({{ clickedSt.latestData.wind_dir }}°)</strong></span>
                    </div>
                  </div>

                  <!-- (B) Last Packet Signature Integrity Status -->
                  <div
                    data-testid="map-station-packet-integrity"
                    [class]="
                      clickedPacket.signatureValid && clickedPacket.mtlsValid && clickedPacket.nonceUnique
                        ? 'lg:col-span-6 bg-white dark:bg-slate-900 border border-emerald-200 dark:border-emerald-800/70 rounded-lg p-3.5 space-y-2.5'
                        : 'lg:col-span-6 bg-white dark:bg-slate-900 border border-rose-300 dark:border-rose-800/80 rounded-lg p-3.5 space-y-2.5'
                    "
                  >
                    <div class="flex items-start justify-between gap-2">
                      <span class="text-xs font-semibold text-slate-800 dark:text-slate-200 inline-flex items-center gap-1.5">
                        @if (clickedPacket.signatureValid && clickedPacket.mtlsValid && clickedPacket.nonceUnique) {
                          <mat-icon class="!text-sm !w-4 !h-4 leading-none text-emerald-700 dark:text-emerald-400">verified_user</mat-icon>
                        } @else {
                          <mat-icon class="!text-sm !w-4 !h-4 leading-none text-rose-700 dark:text-rose-400">gpp_bad</mat-icon>
                        }
                        <span>Integralność podpisu ostatniego pakietu</span>
                      </span>
                      @if (clickedSt.signatureStatus === 'verified') {
                        <span class="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-emerald-50 dark:bg-emerald-950/70 text-emerald-800 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-800 whitespace-nowrap">
                          ● Ed25519 OK
                        </span>
                      } @else if (clickedSt.signatureStatus === 'external_api') {
                        <span class="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-sky-50 dark:bg-sky-950/70 text-sky-800 dark:text-sky-300 border border-sky-200 dark:border-sky-800 whitespace-nowrap">
                          ◆ TLS 1.3 OK
                        </span>
                      } @else {
                        <span class="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-rose-50 dark:bg-rose-950/70 text-rose-800 dark:text-rose-300 border border-rose-300 dark:border-rose-800 whitespace-nowrap">
                          ✖ ODRZUCONO
                        </span>
                      }
                    </div>

                    <div
                      [class]="
                        clickedPacket.signatureValid && clickedPacket.mtlsValid && clickedPacket.nonceUnique
                          ? 'rounded-md bg-emerald-50/70 dark:bg-emerald-950/50 border border-emerald-200 dark:border-emerald-800/70 px-2.5 py-2 text-[11px]'
                          : 'rounded-md bg-rose-50/80 dark:bg-rose-950/50 border border-rose-200 dark:border-rose-800/70 px-2.5 py-2 text-[11px]'
                      "
                    >
                      <div
                        [class]="
                          clickedPacket.signatureValid && clickedPacket.mtlsValid && clickedPacket.nonceUnique
                            ? 'font-mono font-bold text-emerald-900 dark:text-emerald-300'
                            : 'font-mono font-bold text-rose-900 dark:text-rose-300'
                        "
                      >
                        {{ clickedPacket.verdictLabel }}
                      </div>
                      <p class="text-slate-700 dark:text-slate-300 mt-0.5 leading-snug">
                        {{ clickedPacket.verdictDetail }}
                      </p>
                    </div>

                    <div class="space-y-1.5 text-[11px] font-mono text-slate-600 dark:text-slate-400">
                      <div class="flex items-baseline justify-between gap-2">
                        <span class="text-slate-400 dark:text-slate-500 shrink-0">Algorytm / Podpis:</span>
                        <span class="text-slate-900 dark:text-slate-100 truncate text-right" [title]="clickedPacket.signaturePreview">
                          {{ clickedPacket.algorithm }} · {{ clickedPacket.signaturePreview }}
                        </span>
                      </div>
                      <div class="flex items-baseline justify-between gap-2">
                        <span class="text-slate-400 dark:text-slate-500 shrink-0">Nonce pakietu:</span>
                        <span class="text-slate-900 dark:text-slate-100 text-right">
                          {{ clickedPacket.nonce }}
                          <span
                            [class]="
                              clickedPacket.nonceUnique
                                ? 'ml-1 text-emerald-700 dark:text-emerald-400 font-semibold'
                                : 'ml-1 text-rose-700 dark:text-rose-400 font-semibold'
                            "
                          >
                            ({{ clickedPacket.nonceUnique ? 'Unikalny' : 'Replay!' }})
                          </span>
                        </span>
                      </div>
                      <div class="flex items-baseline justify-between gap-2">
                        <span class="text-slate-400 dark:text-slate-500 shrink-0">Czas pakietu:</span>
                        <span class="text-slate-900 dark:text-slate-100 text-right tabular-nums">{{ clickedPacket.timestamp }}</span>
                      </div>
                      <div class="flex items-baseline justify-between gap-2">
                        <span class="text-slate-400 dark:text-slate-500 shrink-0">mTLS X.509:</span>
                        <span class="text-right">
                          <span
                            [class]="
                              clickedPacket.mtlsValid
                                ? 'text-emerald-700 dark:text-emerald-400 font-semibold'
                                : 'text-rose-700 dark:text-rose-400 font-semibold'
                            "
                          >
                            {{ clickedPacket.mtlsValid ? 'Zaufany' : 'Odrzucony' }}
                          </span>
                          <span class="text-slate-500 dark:text-slate-400 ml-1">({{ clickedSt.mtlsCertSerial }})</span>
                        </span>
                      </div>
                      <div class="flex items-baseline justify-between gap-2">
                        <span class="text-slate-400 dark:text-slate-500 shrink-0">SHA-256 / WORM:</span>
                        <span class="text-slate-900 dark:text-slate-100 truncate text-right" [title]="clickedPacket.payloadHash">
                          {{ clickedPacket.payloadHash.slice(0, 22) }}…
                          @if (clickedPacket.wormLogId !== null) {
                            <span class="ml-1 text-sky-700 dark:text-sky-400 font-semibold">· #{{ clickedPacket.wormLogId }}</span>
                          }
                        </span>
                      </div>
                    </div>

                    <div class="pt-1 flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        (click)="openSimulatorForStation(clickedSt)"
                        class="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-[11px] font-semibold text-white bg-sky-700 hover:bg-sky-800 dark:bg-sky-600 dark:hover:bg-sky-500 rounded-md transition-colors cursor-pointer"
                      >
                        <mat-icon class="!text-xs !w-3.5 !h-3.5 leading-none">security</mat-icon>
                        <span>Weryfikuj w Symulatorze</span>
                      </button>
                      <button
                        type="button"
                        (click)="store.openAuditWorkspace('mtls')"
                        class="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-[11px] font-semibold text-slate-800 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-md transition-colors cursor-pointer"
                      >
                        <mat-icon class="!text-xs !w-3.5 !h-3.5 leading-none">vpn_key</mat-icon>
                        <span>Panel mTLS</span>
                      </button>
                      <button
                        type="button"
                        (click)="openWormAudit()"
                        class="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-[11px] font-semibold text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-md transition-colors cursor-pointer"
                      >
                        <mat-icon class="!text-xs !w-3.5 !h-3.5 leading-none">receipt_long</mat-icon>
                        <span>Audyt / WORM</span>
                      </button>
                    </div>
                  </div>
                </div>
              </section>
            } @else {
              <div
                data-testid="map-click-prompt"
                class="mt-3 rounded-lg border border-dashed border-slate-300 dark:border-slate-700 bg-slate-50/70 dark:bg-slate-950/60 px-3.5 py-2.5 flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400"
              >
                <mat-icon class="!text-base !w-4 !h-4 leading-none text-sky-700 dark:text-sky-400 shrink-0">touch_app</mat-icon>
                <span>
                  Kliknij dowolny punkt stacji na mapie powyżej, aby otworzyć kartę z aktualnymi odczytami czujników i statusem integralności podpisu ostatniego pakietu.
                </span>
              </div>
            }

            <!-- Air Quality Color Legend + Real-Time Heatmap Locality Strip + TimescaleDB Query Metadata Strip -->
            <div class="mt-3 pt-3 border-t border-slate-200 dark:border-slate-800 space-y-2.5">
              @if (showPollutionHeatmap()) {
                @let hm = pollutionHeatmapField();
                <div
                  data-testid="heatmap-legend-strip"
                  class="rounded-lg border border-amber-200/80 dark:border-amber-900/60 bg-amber-50/50 dark:bg-amber-950/20 px-3 py-2.5 space-y-2"
                >
                  <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 text-[11px] font-mono">
                    <div class="flex flex-wrap items-center gap-2 text-slate-800 dark:text-slate-200">
                      <span class="font-semibold inline-flex items-center gap-1 text-amber-800 dark:text-amber-300">
                        <mat-icon class="!text-xs !w-3.5 !h-3.5 leading-none">whatshot</mat-icon>
                        <span>Heatmapa na żywo ({{ hm.metricLabel }})</span>
                      </span>
                      <span class="text-slate-500 dark:text-slate-400 tabular-nums">
                        · Śr. Pomorze: <strong class="text-slate-900 dark:text-slate-100">{{ hm.corridorAverageValue }} {{ hm.unit }}</strong>
                      </span>
                      <span class="text-slate-500 dark:text-slate-400 tabular-nums">
                        · Szczyt: <strong class="text-slate-900 dark:text-slate-100">{{ hm.peakLocalityName }} ({{ hm.peakValue }} {{ hm.unit }})</strong>
                      </span>
                      @if (hm.excludedUntrustedCount > 0) {
                        <span class="text-rose-700 dark:text-rose-400 tabular-nums">
                          · Wykluczono {{ hm.excludedUntrustedCount }} sfałsz.
                        </span>
                      }
                    </div>
                    <div class="flex items-center gap-1.5 text-[10px] text-slate-600 dark:text-slate-400 tabular-nums shrink-0">
                      <span>0</span>
                      <span
                        class="inline-block h-2.5 w-28 rounded-sm border border-black/10 dark:border-white/10"
                        style="background: linear-gradient(90deg, #059669 0%, #16a34a 25%, #d97706 50%, #ea580c 75%, #dc2626 100%);"
                        aria-hidden="true"
                      ></span>
                      <span>{{ hm.scaleMax }}+ {{ hm.unit }}</span>
                    </div>
                  </div>

                  @if (hm.locationAverages.length > 0) {
                    <div class="flex flex-wrap items-center gap-1.5">
                      @for (loc of hm.locationAverages; track loc.localityId) {
                        <button
                          type="button"
                          [attr.data-testid]="'heatmap-locality-' + loc.localityId"
                          (click)="focusLocalityOnMap(loc.localityId)"
                          class="inline-flex items-center gap-1.5 px-2 py-1 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-[11px] font-mono text-slate-800 dark:text-slate-200 transition-colors cursor-pointer tabular-nums"
                        >
                          <span
                            class="inline-block w-2 h-2 rounded-xs shrink-0"
                            [style.background-color]="loc.colorHex"
                          ></span>
                          <span class="font-semibold">{{ loc.localityName }}:</span>
                          <span>{{ loc.activeMetricValue }} {{ hm.unit }}</span>
                          <span class="text-slate-400 dark:text-slate-500">({{ loc.stationCount }})</span>
                        </button>
                      }
                    </div>
                  }
                </div>
              }

              <div class="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[11px] font-mono text-slate-700 dark:text-slate-300">
                <span class="font-semibold text-slate-500 dark:text-slate-400">Kodowanie AQI:</span>
                @for (legend of aqiLegendItems; track legend.label) {
                  <span class="inline-flex items-center gap-1.5">
                    <span
                      class="inline-block w-2.5 h-2.5 rounded-full shrink-0"
                      [style.background-color]="legend.hex"
                    ></span>
                    <span>{{ legend.label }}</span>
                  </span>
                }
              </div>

              <div class="bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg px-3 py-2 text-[11px] font-mono text-slate-600 dark:text-slate-400 flex flex-col gap-1">
                <div class="flex flex-wrap items-center justify-between gap-2">
                  <span class="font-semibold text-slate-800 dark:text-slate-200">
                    Źródło danych: {{ store.timescaledbMeta().engine }}
                  </span>
                  <span class="tabular-nums text-slate-500 dark:text-slate-400">
                    Wiersze: {{ store.timescaledbMeta().rowCount }} · Czas zapytania: {{ store.timescaledbMeta().queryTimeMs }} ms · {{ store.timescaledbMeta().spatialIndex }}
                  </span>
                </div>
                <div class="text-slate-500 dark:text-slate-400 truncate" [title]="store.timescaledbMeta().sqlPreview">
                  SQL: {{ store.timescaledbMeta().sqlPreview }}
                </div>
              </div>
            </div>
          </div>

          <!-- High-Density Station Telemetry Table -->
          <div
            data-testid="dashboard-station-registry-card"
            class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden transition-colors duration-200"
          >
            <div class="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
              <div class="min-w-0">
                <h2 class="text-base font-semibold text-slate-900 dark:text-slate-100">
                  Rejestr Węzłów Pomiarowych ({{ store.filteredStations().length }})
                </h2>
                <p class="text-xs font-mono text-slate-500 dark:text-slate-400 mt-0.5">
                  Jednostki: PM2.5 / PM10 [µg/m³] · Korelacja r względem Ustki
                </p>
                @if (store.lastMeasurementsAuditExport(); as lastExport) {
                  <p
                    data-testid="dashboard-last-audit-csv-meta"
                    class="text-[11px] font-mono text-emerald-700 dark:text-emerald-400 mt-1 tabular-nums"
                  >
                    Ostatni audyt CSV: {{ lastExport.recordCount }} węzłów · WORM #{{ lastExport.wormLogId }} · SHA-256 {{ lastExport.reportSha256.slice(0, 14) }}…
                  </p>
                }
              </div>
              <button
                type="button"
                data-testid="dashboard-export-measurements-csv-btn"
                [disabled]="store.filteredStations().length === 0"
                (click)="exportCurrentMeasurementsAuditCsv()"
                class="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-emerald-700 hover:bg-emerald-800 dark:bg-emerald-600 dark:hover:bg-emerald-500 rounded-lg transition-colors whitespace-nowrap shrink-0 self-start sm:self-center cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
              >
                <mat-icon class="!text-sm !w-4 !h-4 leading-none">fact_check</mat-icon>
                <span>Eksportuj pomiary CSV (Audyt)</span>
              </button>
            </div>

            @if (store.filteredStations().length === 0) {
              <div class="p-8 text-center">
                <p class="text-sm text-slate-600 dark:text-slate-400">
                  Brak stacji spełniających wybrane kryteria filtrowania.
                </p>
                <button
                  type="button"
                  (click)="resetFilters()"
                  class="mt-3 inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-sky-700 dark:text-sky-300 bg-sky-50 dark:bg-sky-950/60 hover:bg-sky-100 dark:hover:bg-sky-900/60 rounded-lg cursor-pointer"
                >
                  <mat-icon class="!text-sm !w-4 !h-4">restart_alt</mat-icon>
                  <span>Przywróć wszystkie stacje</span>
                </button>
              </div>
            } @else {
              <div class="overflow-x-auto">
                <table class="w-full text-left border-collapse">
                  <thead>
                    <tr class="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                      <th class="py-2.5 px-4 font-semibold whitespace-nowrap">Węzeł / Region</th>
                      <th class="py-2.5 px-3 font-semibold whitespace-nowrap">Źródło</th>
                      <th class="py-2.5 px-3 font-semibold text-right whitespace-nowrap">PM2.5</th>
                      <th class="py-2.5 px-3 font-semibold text-right whitespace-nowrap">PM10</th>
                      <th class="py-2.5 px-3 font-semibold text-right whitespace-nowrap">AQI</th>
                      <th class="py-2.5 px-3 font-semibold text-right whitespace-nowrap">Korelacja r</th>
                      <th class="py-2.5 px-4 font-semibold whitespace-nowrap">Status Zero Trust</th>
                    </tr>
                  </thead>
                  <tbody class="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                    @for (st of store.filteredStations(); track st.stationCode) {
                      @let rowStyle = getStationStyle(st);
                      <tr
                        (click)="onSelectStationFromTable(st)"
                        [class]="
                          store.selectedStationCode() === st.stationCode
                            ? 'bg-sky-50/70 dark:bg-sky-950/40 cursor-pointer transition-colors'
                            : 'hover:bg-slate-50 dark:hover:bg-slate-800/60 cursor-pointer transition-colors'
                        "
                      >
                        <td class="py-3 px-4">
                          <div class="font-mono font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                            <span
                              class="inline-block w-2 h-2 rounded-full shrink-0"
                              [style.background-color]="rowStyle.hexColor"
                            ></span>
                            <span>{{ st.stationCode }}</span>
                          </div>
                          <div class="text-slate-500 dark:text-slate-400 truncate max-w-[220px]">
                            {{ st.region }} · {{ st.name }}
                          </div>
                        </td>
                        <td class="py-3 px-3 font-mono text-slate-600 dark:text-slate-400 whitespace-nowrap">
                          @if (st.source === 'own') {
                            <span>Edge Własny</span>
                          } @else if (st.source === 'gios') {
                            <span>GIOŚ API</span>
                          } @else {
                            <span>Airly API</span>
                          }
                        </td>
                        <td class="py-3 px-3 text-right font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                          {{ st.latestData.pm25.toFixed(1) }}
                        </td>
                        <td class="py-3 px-3 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                          {{ st.latestData.pm10.toFixed(1) }}
                        </td>
                        <td class="py-3 px-3 text-right font-mono tabular-nums">
                          <span class="font-semibold" [style.color]="getAqiScoreTextColor(rowStyle)">{{ st.aqi }}</span>
                          <span class="text-slate-500 dark:text-slate-400"> · {{ st.aqiCategory }}</span>
                        </td>
                        <td class="py-3 px-3 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                          {{ st.spatialCorrelationToUstka.toFixed(3) }}
                        </td>
                        <td class="py-3 px-4 font-mono whitespace-nowrap">
                          @if (st.signatureStatus === 'verified') {
                            <span class="text-emerald-700 dark:text-emerald-400 font-medium">● Ed25519 + mTLS OK</span>
                          } @else if (st.signatureStatus === 'external_api') {
                            <span class="text-sky-700 dark:text-sky-400 font-medium">◆ Ingest TLS (API)</span>
                          } @else {
                            <span class="text-rose-700 dark:text-rose-400 font-semibold">✖ Naruszenie podpisu</span>
                          }
                        </td>
                      </tr>
                    }
                  </tbody>
                </table>
              </div>
            }
          </div>
        </div>

        <!-- Right 5 Columns: Selected Station Cryptographic & Multi-Channel Telemetry Inspector -->
        <aside class="xl:col-span-5 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-6 transition-colors duration-200">
          @let sel = store.selectedStation();
          @let selStyle = getStationStyle(sel);
          <div class="pb-4 border-b border-slate-200 dark:border-slate-800">
            <div class="flex items-center justify-between text-xs font-mono text-slate-500 dark:text-slate-400">
              <span>{{ sel.region }} · {{ sel.location.lat.toFixed(4) }}°N, {{ sel.location.lon.toFixed(4) }}°E</span>
              <span>Wysokość: {{ sel.altitudeM }} m n.p.m.</span>
            </div>
            <div class="mt-1.5 flex items-start justify-between gap-3">
              <h2 class="text-lg font-bold text-slate-900 dark:text-slate-100">{{ sel.name }}</h2>
              <span
                class="px-2.5 py-1 rounded-md text-xs font-mono font-bold text-white shrink-0 tabular-nums"
                [style.background-color]="selStyle.hexColor"
              >
                AQI {{ sel.aqi }} · {{ sel.aqiCategory }}
              </span>
            </div>
            <p class="text-xs font-mono text-slate-600 dark:text-slate-400 mt-1">
              Kod węzła: <strong class="text-slate-900 dark:text-slate-100">{{ sel.stationCode }}</strong> ·
              Odległość od tła Ustki: <strong class="text-slate-900 dark:text-slate-100">{{ sel.distanceToUstkaKm }} km</strong>
            </p>
          </div>

          <!-- Zero Trust Cryptographic Identity & Last Packet Box -->
          @let selPacket = store.getStationLastPacketIntegrity(sel);
          <div class="bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg p-4 space-y-2.5">
            <div class="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span class="font-semibold text-slate-800 dark:text-slate-200">Tożsamość Kryptograficzna Węzła</span>
              @if (sel.signatureStatus === 'verified') {
                <span class="font-mono font-semibold text-emerald-700 dark:text-emerald-400 whitespace-nowrap">● Zweryfikowano Ed25519</span>
              } @else if (sel.signatureStatus === 'external_api') {
                <span class="font-mono font-semibold text-sky-700 dark:text-sky-400 whitespace-nowrap">◆ Zewnętrzne API Referencyjne</span>
              } @else {
                <span class="font-mono font-semibold text-rose-700 dark:text-rose-400 whitespace-nowrap">✖ Alert Spoofingu Poziomu 2</span>
              }
            </div>
            <div class="text-xs font-mono text-slate-600 dark:text-slate-400 space-y-1 break-all">
              <div>
                <span class="text-slate-400 dark:text-slate-500">Temat MQTT: </span>
                <span class="text-slate-800 dark:text-slate-200">{{ sel.mqttTopic }}</span>
              </div>
              <div>
                <span class="text-slate-400 dark:text-slate-500">Klucz publiczny Ed25519: </span>
                <span class="text-slate-800 dark:text-slate-200">{{ sel.publicKeyHex.slice(0, 36) }}…</span>
              </div>
              <div>
                <span class="text-slate-400 dark:text-slate-500">Certyfikat mTLS X.509: </span>
                <span class="text-slate-800 dark:text-slate-200">{{ sel.mtlsCertSerial }} (ważny do {{ sel.mtlsCertValidUntil.slice(0, 10) }})</span>
              </div>
            </div>

            <div class="pt-2.5 mt-2 border-t border-slate-200 dark:border-slate-800 space-y-1.5">
              <div class="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
                <span class="font-semibold text-slate-700 dark:text-slate-300">Ostatni pakiet:</span>
                <span
                  [class]="
                    selPacket.signatureValid && selPacket.mtlsValid && selPacket.nonceUnique
                      ? 'text-emerald-700 dark:text-emerald-400 font-bold'
                      : 'text-rose-700 dark:text-rose-400 font-bold'
                  "
                >
                  {{ selPacket.verdictLabel }}
                </span>
              </div>
              <div class="grid grid-cols-2 gap-2 text-[11px] font-mono text-slate-600 dark:text-slate-400">
                <div class="truncate">
                  <span class="text-slate-400 dark:text-slate-500">Nonce: </span>
                  <span class="text-slate-800 dark:text-slate-200">{{ selPacket.nonce }}</span>
                </div>
                <div class="truncate">
                  <span class="text-slate-400 dark:text-slate-500">Algorytm: </span>
                  <span class="text-slate-800 dark:text-slate-200">{{ selPacket.algorithm }}</span>
                </div>
                <div class="col-span-2 truncate" [title]="selPacket.signaturePreview">
                  <span class="text-slate-400 dark:text-slate-500">Podpis: </span>
                  <span class="text-slate-800 dark:text-slate-200">{{ selPacket.signaturePreview }}</span>
                </div>
              </div>
            </div>
          </div>

          <!-- Sensor Readings Grid (Tabular Numerals + Scientific Units) -->
          <div>
            <h3 class="text-xs font-semibold text-slate-500 dark:text-slate-400 mb-3">
              Ostatni zweryfikowany wektor pomiarowy ({{ sel.lastUpdated }})
            </h3>
            <div class="grid grid-cols-2 sm:grid-cols-3 gap-3">
              <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-3 bg-white dark:bg-slate-950/60">
                <div class="text-xs text-slate-500 dark:text-slate-400">Pył zawieszony PM2.5</div>
                <div class="mt-1 flex items-baseline">
                  <span class="text-xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                    {{ sel.latestData.pm25.toFixed(1) }}
                  </span>
                  <span class="text-xs font-mono text-slate-400 dark:text-slate-500 ml-1.5">µg/m³</span>
                </div>
              </div>

              <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-3 bg-white dark:bg-slate-950/60">
                <div class="text-xs text-slate-500 dark:text-slate-400">Pył zawieszony PM10</div>
                <div class="mt-1 flex items-baseline">
                  <span class="text-xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                    {{ sel.latestData.pm10.toFixed(1) }}
                  </span>
                  <span class="text-xs font-mono text-slate-400 dark:text-slate-500 ml-1.5">µg/m³</span>
                </div>
              </div>

              <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-3 bg-white dark:bg-slate-950/60">
                <div class="text-xs text-slate-500 dark:text-slate-400">Dwutlenek azotu NO₂</div>
                <div class="mt-1 flex items-baseline">
                  <span class="text-xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                    {{ sel.latestData.no2.toFixed(1) }}
                  </span>
                  <span class="text-xs font-mono text-slate-400 dark:text-slate-500 ml-1.5">ppb</span>
                </div>
              </div>

              <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-3 bg-white dark:bg-slate-950/60">
                <div class="text-xs text-slate-500 dark:text-slate-400">Ozon troposferyczny O₃</div>
                <div class="mt-1 flex items-baseline">
                  <span class="text-xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                    {{ sel.latestData.o3.toFixed(1) }}
                  </span>
                  <span class="text-xs font-mono text-slate-400 dark:text-slate-500 ml-1.5">ppb</span>
                </div>
              </div>

              <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-3 bg-white dark:bg-slate-950/60">
                <div class="text-xs text-slate-500 dark:text-slate-400">Dwutlenek siarki SO₂</div>
                <div class="mt-1 flex items-baseline">
                  <span class="text-xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                    {{ sel.latestData.so2.toFixed(1) }}
                  </span>
                  <span class="text-xs font-mono text-slate-400 dark:text-slate-500 ml-1.5">ppb</span>
                </div>
              </div>

              <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-3 bg-white dark:bg-slate-950/60">
                <div class="text-xs text-slate-500 dark:text-slate-400">Tlenek węgla CO</div>
                <div class="mt-1 flex items-baseline">
                  <span class="text-xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                    {{ sel.latestData.co.toFixed(2) }}
                  </span>
                  <span class="text-xs font-mono text-slate-400 dark:text-slate-500 ml-1.5">ppm</span>
                </div>
              </div>
            </div>

            <div class="mt-3 pt-3 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-slate-600 dark:text-slate-400">
              <span>Temp: {{ sel.latestData.temp.toFixed(1) }} °C</span>
              <span>·</span>
              <span>Wilgotność: {{ sel.latestData.hum }} %</span>
              <span>·</span>
              <span>Wiatr: {{ sel.latestData.wind_speed.toFixed(1) }} m/s ({{ sel.latestData.wind_dir }}°)</span>
            </div>
          </div>

          <!-- Dual-Curve SVG Chart: Selected Station PM2.5 vs. Ustka Coastal Background -->
          <div class="pt-4 border-t border-slate-200 dark:border-slate-800">
            <div class="flex items-center justify-between text-xs mb-2">
              <span class="font-semibold text-slate-800 dark:text-slate-200">
                Porównanie profilu PM2.5 z tłem nadmorskim Ustki (ostatnie 8 cykli)
              </span>
              <span class="font-mono text-slate-500 dark:text-slate-400">
                r = {{ sel.spatialCorrelationToUstka.toFixed(3) }}
              </span>
            </div>

            <svg
              viewBox="0 0 360 120"
              class="w-full h-28 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg p-2"
              role="img"
              aria-label="Wykres porównawczy PM2.5 wybranej stacji względem tła nadmorskiego w Ustce"
            >
              <line x1="20" y1="20" x2="340" y2="20" [attr.stroke]="store.isDarkMode() ? '#334155' : '#e2e8f0'" stroke-width="1" />
              <line x1="20" y1="60" x2="340" y2="60" [attr.stroke]="store.isDarkMode() ? '#334155' : '#e2e8f0'" stroke-width="1" />
              <line x1="20" y1="100" x2="340" y2="100" [attr.stroke]="store.isDarkMode() ? '#334155' : '#e2e8f0'" stroke-width="1" />

              <!-- Ustka Baseline Dashed Line -->
              <polyline
                fill="none"
                [attr.stroke]="store.isDarkMode() ? '#94a3b8' : '#64748b'"
                stroke-width="1.75"
                stroke-dasharray="4 3"
                [attr.points]="ustkaSvgPoints()"
              />

              <!-- Selected Station Solid Line -->
              <polyline
                fill="none"
                [attr.stroke]="store.isDarkMode() ? '#38bdf8' : '#0284c7'"
                stroke-width="2.5"
                [attr.points]="selectedStationSvgPoints()"
              />
            </svg>
            <div class="mt-2 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-500 dark:text-slate-400">
              <span>Linia ciągła (niebieska): {{ sel.stationCode }}</span>
              <span>Linia przerywana: Tło Ustka (aq-ustka-001)</span>
            </div>
          </div>
        </aside>
      </div>

      <!-- Filtered Dashboard Anomaly Logs Section & CSV Export -->
      @let visibleAnomalies = filteredDashboardAnomalies();
      <section
        data-testid="dashboard-anomaly-logs-section"
        aria-label="Dziennik anomalii Zero Trust dla bieżącego widoku Dashboard"
        class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden transition-colors duration-200"
      >
        <div class="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
          <div>
            <p class="text-xs font-mono text-slate-500 dark:text-slate-400">
              Korelacja Przestrzenno-Czasowa i Integralność Podpisów · Zsynchronizowane z filtrami widoku
            </p>
            <h2 class="text-base font-bold text-slate-900 dark:text-slate-100 mt-0.5">
              Dziennik Anomalii Zero Trust w Widoku Bieżącym ({{ visibleAnomalies.length }} / {{ store.anomalies().length }})
            </h2>
          </div>

          <div class="flex flex-wrap items-center gap-2 shrink-0">
            <span
              data-testid="dashboard-csv-row-summary"
              class="text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums mr-1"
            >
              Zakres CSV: {{ store.filteredStations().length }} stacji · {{ visibleAnomalies.length }} anomalii
            </span>
            <button
              type="button"
              data-testid="dashboard-anomaly-export-csv-btn"
              [disabled]="store.filteredStations().length === 0 && visibleAnomalies.length === 0"
              (click)="exportDashboardCsv()"
              class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-emerald-900 dark:text-emerald-200 bg-emerald-50 dark:bg-emerald-950/60 hover:bg-emerald-100 dark:hover:bg-emerald-900/60 border border-emerald-200 dark:border-emerald-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <mat-icon class="!text-sm !w-4 !h-4 leading-none">download</mat-icon>
              <span>Pobierz CSV (AQI + Anomalie)</span>
            </button>
            <button
              type="button"
              (click)="openAnomaliesWorkspace()"
              class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <mat-icon class="!text-sm !w-4 !h-4 leading-none">open_in_new</mat-icon>
              <span>Pełna analiza anomalii</span>
            </button>
          </div>
        </div>

        @if (visibleAnomalies.length === 0) {
          <div class="p-8 text-center space-y-3">
            <p class="text-xs text-slate-600 dark:text-slate-400">
              Brak zarejestrowanych anomalii dla bieżących filtrów regionu, źródła lub zapytania.
            </p>
            @if (store.selectedRegion() !== 'ALL' || store.selectedSource() !== 'ALL' || store.searchQuery()) {
              <button
                type="button"
                (click)="resetFilters()"
                class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-sky-700 dark:text-sky-300 bg-sky-50 dark:bg-sky-950/60 hover:bg-sky-100 dark:hover:bg-sky-900/60 rounded-lg transition-colors cursor-pointer"
              >
                <mat-icon class="!text-sm !w-4 !h-4 leading-none">restart_alt</mat-icon>
                <span>Wyczyść filtry widoku</span>
              </button>
            }
          </div>
        } @else {
          <div class="overflow-x-auto">
            <table class="w-full text-left border-collapse">
              <thead>
                <tr class="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                  <th class="py-2.5 px-4 font-semibold">Czas UTC / ID</th>
                  <th class="py-2.5 px-3 font-semibold">Stacja / Region</th>
                  <th class="py-2.5 px-3 font-semibold">Poziom / Typ</th>
                  <th class="py-2.5 px-3 font-semibold text-right">PM2.5</th>
                  <th class="py-2.5 px-3 font-semibold text-right">Score</th>
                  <th class="py-2.5 px-3 font-semibold">Opis i mitygacja</th>
                  <th class="py-2.5 px-4 font-semibold">Status</th>
                </tr>
              </thead>
              <tbody class="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                @for (anom of visibleAnomalies; track anom.anomalyId) {
                  <tr
                    (click)="onAnomalyRowClick(anom)"
                    class="hover:bg-slate-50 dark:hover:bg-slate-800/60 cursor-pointer transition-colors"
                  >
                    <td class="py-3 px-4 font-mono whitespace-nowrap">
                      <div class="font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                        {{ anom.time.slice(0, 19).replace('T', ' ') }}
                      </div>
                      <div class="text-[11px] text-slate-500 dark:text-slate-400">{{ anom.anomalyId }}</div>
                    </td>
                    <td class="py-3 px-3 whitespace-nowrap">
                      <div class="font-mono font-semibold text-slate-900 dark:text-slate-100">{{ anom.stationCode }}</div>
                      <div class="text-[11px] text-slate-500 dark:text-slate-400">{{ anom.region }}</div>
                    </td>
                    <td class="py-3 px-3 font-mono whitespace-nowrap">
                      <span
                        [class]="
                          anom.severity === 'critical'
                            ? 'text-rose-700 dark:text-rose-400 font-semibold'
                            : anom.severity === 'high'
                              ? 'text-amber-700 dark:text-amber-400 font-semibold'
                              : 'text-sky-700 dark:text-sky-400 font-medium'
                        "
                      >
                        L{{ anom.level }} · {{ getAnomalyTypeLabel(anom.type) }}
                      </span>
                    </td>
                    <td class="py-3 px-3 text-right font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      {{ anom.details.measuredPm25.toFixed(1) }} µg/m³
                    </td>
                    <td class="py-3 px-3 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                      {{ anom.score.toFixed(2) }}
                    </td>
                    <td class="py-3 px-3 max-w-md">
                      <div class="text-slate-900 dark:text-slate-100 font-medium line-clamp-1" [title]="anom.description">
                        {{ anom.description }}
                      </div>
                      <div class="text-[11px] font-mono text-slate-500 dark:text-slate-400 truncate" [title]="anom.details.mitigationAction">
                        {{ anom.details.mitigationAction }}
                      </div>
                    </td>
                    <td class="py-3 px-4 font-mono whitespace-nowrap">
                      @if (anom.isResolved) {
                        <span class="text-emerald-700 dark:text-emerald-400 font-medium">● Rozwiązano</span>
                      } @else {
                        <span class="text-rose-700 dark:text-rose-400 font-semibold">▲ Aktywny</span>
                      }
                    </td>
                  </tr>
                }
              </tbody>
            </table>
          </div>
        }
      </section>

      <!-- Recharts Last-Hour AQI Panel for Pomorskie Region -->
      <app-recharts-last-hour-aqi-panel
        [stations]="store.stations()"
        [selectedRegion]="store.selectedRegion()"
        [thresholds]="store.aqiSafetyThresholds()"
        [isDark]="store.isDarkMode()"
        (regionSelected)="setRegionFilter($event)"
      />

      <!-- Full-Width D3.js Historical 24h AQI & Air Quality Trends Section -->
      @let trendData = historicalTrendBundle();
      <section
        data-testid="d3-historical-trends-section"
        class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5 transition-colors duration-200"
      >
        <div class="flex flex-col xl:flex-row xl:items-center xl:justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
          <div>
            <p class="text-xs font-mono text-slate-500 dark:text-slate-400">
              TimescaleDB Continuous Aggregates (aqi_hourly_verified) · Wizualizacja D3.js
            </p>
            <h2 class="text-base font-bold text-slate-900 dark:text-slate-100 mt-0.5">
              Historyczne Dane AQI (Ostatnie 24h) i Trendy Jakości Powietrza — D3.js
            </h2>
            <p class="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Interaktywny wykres liniowy D3.js prezentujący historyczne przebiegi AQI z ostatnich 24 godzin (oraz PM2.5 / PM10 dla okien 7 i 14 dni) wzdłuż korytarza Ustka — Słupsk — Trójmiasto. Najedź kursorem na wykres, aby odczytać dokładne wartości ze znacznikiem czasu UTC lub kliknij linię stacji.
            </p>
          </div>

          <div class="flex flex-wrap items-center gap-2.5 shrink-0">
            <!-- Metric Switcher -->
            <div
              class="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg"
              role="group"
              aria-label="Wybór parametru jakości powietrza"
            >
              @for (mOpt of trendMetricOptions; track mOpt.id) {
                <button
                  type="button"
                  [attr.data-testid]="'d3-metric-' + mOpt.id"
                  (click)="trendMetric.set(mOpt.id)"
                  [class]="
                    trendMetric() === mOpt.id
                      ? 'px-3 py-1.5 text-xs font-semibold rounded-md bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs transition-colors whitespace-nowrap shrink-0 cursor-pointer'
                      : 'px-3 py-1.5 text-xs font-medium rounded-md text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap shrink-0 cursor-pointer'
                  "
                >
                  {{ mOpt.label }}
                </button>
              }
            </div>

            <!-- Horizon Switcher -->
            <div
              class="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg"
              role="group"
              aria-label="Wybór zakresu czasu trendu"
            >
              @for (hOpt of trendHorizonOptions; track hOpt.id) {
                <button
                  type="button"
                  [attr.data-testid]="'d3-horizon-' + hOpt.id"
                  (click)="setTrendHorizon(hOpt.id)"
                  [class]="
                    trendHorizon() === hOpt.id
                      ? 'px-3 py-1.5 text-xs font-semibold rounded-md bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs transition-colors whitespace-nowrap shrink-0 cursor-pointer'
                      : 'px-3 py-1.5 text-xs font-medium rounded-md text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap shrink-0 cursor-pointer'
                  "
                >
                  {{ hOpt.label }}
                </button>
              }
            </div>
          </div>
        </div>

        <!-- Analytical D3 Overlays, Brush Reset & CSV Export Strip -->
        <div class="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-2.5 px-3.5 py-2.5 bg-slate-50/80 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 rounded-lg">
          <div class="flex flex-wrap items-center gap-2">
            <button
              type="button"
              data-testid="d3-toggle-threshold"
              [attr.aria-pressed]="showTrendThreshold()"
              (click)="toggleTrendThreshold()"
              [class]="
                showTrendThreshold()
                  ? 'inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/60 text-amber-900 dark:text-amber-300 hover:bg-amber-100 dark:hover:bg-amber-900/60 transition-colors whitespace-nowrap shrink-0 cursor-pointer'
                  : 'inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer'
              "
            >
              <mat-icon class="!text-sm !w-4 !h-4 leading-none">show_chart</mat-icon>
              <span>{{ showTrendThreshold() ? 'Progi WHO/AQI: Wł.' : 'Progi WHO/AQI: Wył.' }}</span>
            </button>

            <button
              type="button"
              data-testid="d3-toggle-corridor-mean"
              [attr.aria-pressed]="showTrendCorridorMean()"
              (click)="toggleTrendCorridorMean()"
              [class]="
                showTrendCorridorMean()
                  ? 'inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border border-sky-300 dark:border-sky-800 bg-sky-50 dark:bg-sky-950/60 text-sky-900 dark:text-sky-300 hover:bg-sky-100 dark:hover:bg-sky-900/60 transition-colors whitespace-nowrap shrink-0 cursor-pointer'
                  : 'inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer'
              "
            >
              <mat-icon class="!text-sm !w-4 !h-4 leading-none">stacked_line_chart</mat-icon>
              <span>Średnia korytarza</span>
            </button>

            <button
              type="button"
              data-testid="d3-toggle-zones"
              [attr.aria-pressed]="showTrendQualityZones()"
              (click)="toggleTrendQualityZones()"
              [class]="
                showTrendQualityZones()
                  ? 'inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border border-emerald-300 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/60 text-emerald-900 dark:text-emerald-300 hover:bg-emerald-100 dark:hover:bg-emerald-900/60 transition-colors whitespace-nowrap shrink-0 cursor-pointer'
                  : 'inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer'
              "
            >
              <mat-icon class="!text-sm !w-4 !h-4 leading-none">layers</mat-icon>
              <span>Strefy jakości</span>
            </button>

            @if (trendZoomRange() !== null) {
              <button
                type="button"
                data-testid="d3-reset-zoom-btn"
                (click)="resetTrendZoom()"
                class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border border-sky-300 dark:border-sky-700 bg-white dark:bg-slate-900 text-sky-800 dark:text-sky-300 hover:bg-sky-50 dark:hover:bg-sky-950/60 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <mat-icon class="!text-sm !w-4 !h-4 leading-none">zoom_out_map</mat-icon>
                <span>Resetuj zoom</span>
              </button>
            }
          </div>

          <div class="flex items-center gap-2 shrink-0">
            <span class="text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
              {{ trendZoomRange() ? 'Zakres przybliżony (Brush D3)' : 'Pełne okno czasowe' }}
            </span>
            <button
              type="button"
              data-testid="d3-export-csv-btn"
              [disabled]="trendData.series.length === 0"
              (click)="exportTrendCsv()"
              class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-40"
            >
              <mat-icon class="!text-sm !w-4 !h-4 leading-none">download</mat-icon>
              <span>Eksportuj CSV</span>
            </button>
          </div>
        </div>

        <!-- Station Selector Toolbar -->
        <div class="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
          <div
            class="flex flex-wrap items-center gap-2"
            role="group"
            aria-label="Wybór stacji na wykresie D3"
          >
            <span class="text-xs font-medium text-slate-500 dark:text-slate-400 mr-1">Stacje na wykresie:</span>
            @for (st of store.stations(); track st.stationCode) {
              @let isTrendActive = isStationInTrend(st.stationCode);
              <button
                type="button"
                (click)="toggleTrendStation(st.stationCode)"
                [attr.aria-pressed]="isTrendActive"
                [attr.data-testid]="'trend-station-toggle-' + st.stationCode"
                [class]="
                  isTrendActive
                    ? 'inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-mono font-semibold rounded-lg border border-slate-900 dark:border-sky-500 bg-slate-900 dark:bg-sky-950 text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer'
                    : 'inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-mono font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:border-slate-300 dark:hover:border-slate-600 transition-colors whitespace-nowrap shrink-0 cursor-pointer'
                "
              >
                <span
                  class="inline-block w-2 h-2 rounded-full shrink-0"
                  [style.background-color]="getTrendSeriesColor(st.stationCode)"
                ></span>
                <span>{{ st.stationCode }}</span>
              </button>
            }
          </div>

          <div class="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              (click)="applyTrendPreset('corridor')"
              class="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-sky-800 dark:text-sky-300 bg-sky-50 dark:bg-sky-950/60 hover:bg-sky-100 dark:hover:bg-sky-900/60 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <mat-icon class="!text-sm !w-4 !h-4 leading-none">route</mat-icon>
              <span>Korytarz Ustka–Trójmiasto</span>
            </button>
            <button
              type="button"
              (click)="applyTrendPreset('edge')"
              class="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <mat-icon class="!text-sm !w-4 !h-4 leading-none">sensors</mat-icon>
              <span>Wszystkie Edge ({{ ownEdgeCount() }})</span>
            </button>
            <button
              type="button"
              (click)="applyTrendPreset('clear')"
              class="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-slate-100 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <mat-icon class="!text-sm !w-4 !h-4 leading-none">clear_all</mat-icon>
              <span>Wyczyść</span>
            </button>
          </div>
        </div>

        <!-- Rendered D3 SVG Line Chart -->
        <app-d3-historical-trend-chart
          [bundle]="trendData"
          [highlightedStationCode]="store.selectedStationCode()"
          [showThreshold]="showTrendThreshold()"
          [showCorridorMean]="showTrendCorridorMean()"
          [showQualityZones]="showTrendQualityZones()"
          [zoomRange]="trendZoomRange()"
          [isDark]="store.isDarkMode()"
          (stationSelected)="onTrendStationSelect($event)"
          (zoomRangeChange)="trendZoomRange.set($event)"
        />

        <!-- Station Historical Statistics Table / Summary -->
        @if (trendData.series.length === 0) {
          <div class="flex justify-center">
            <button
              type="button"
              (click)="applyTrendPreset('corridor')"
              class="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-sky-700 hover:bg-sky-800 dark:bg-sky-600 dark:hover:bg-sky-500 rounded-lg transition-colors cursor-pointer"
            >
              <mat-icon class="!text-sm !w-4 !h-4 leading-none">restart_alt</mat-icon>
              <span>Przywróć stacje domyślne korytarza</span>
            </button>
          </div>
        } @else {
          <div class="border-t border-slate-200 dark:border-slate-800 pt-4 overflow-x-auto">
            <table class="w-full text-left border-collapse">
              <thead>
                <tr class="border-b border-slate-200 dark:border-slate-800 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                  <th class="py-2 pr-4 font-semibold">Wybrana stacja (kliknij, aby wyróżnić)</th>
                  <th class="py-2 px-3 font-semibold">Region</th>
                  <th class="py-2 px-3 font-semibold text-right">Bieżący</th>
                  <th class="py-2 px-3 font-semibold text-right">Średnia okna</th>
                  <th class="py-2 px-3 font-semibold text-right">Minimum</th>
                  <th class="py-2 px-3 font-semibold text-right">Maksimum</th>
                  <th class="py-2 px-3 font-semibold text-right">Amplituda (Δ)</th>
                  <th class="py-2 px-3 font-semibold text-right">Przekroczenia</th>
                  <th class="py-2 pl-3 font-semibold text-right">Zmiana w oknie</th>
                </tr>
              </thead>
              <tbody class="divide-y divide-slate-100 dark:divide-slate-800/80 text-xs">
                @for (row of windowedTrendRows(); track row.series.stationCode) {
                  @let s = row.series;
                  @let stats = row.stats;
                  <tr
                    (click)="onTrendStationSelect(s.stationCode)"
                    [class]="
                      store.selectedStationCode() === s.stationCode
                        ? 'bg-sky-50/70 dark:bg-sky-950/40 cursor-pointer transition-colors'
                        : 'hover:bg-slate-50 dark:hover:bg-slate-800/60 cursor-pointer transition-colors'
                    "
                  >
                    <td class="py-2.5 pr-4 font-mono">
                      <div class="flex items-center gap-2">
                        <span
                          class="inline-block w-3 h-1 rounded-full shrink-0"
                          [style.background-color]="getTrendSeriesColor(s.stationCode)"
                        ></span>
                        <span class="font-semibold text-slate-900 dark:text-slate-100">{{ s.stationCode }}</span>
                        @if (s.isBaseline) {
                          <span class="text-[11px] text-slate-500 dark:text-slate-400">· Tło nadmorskie</span>
                        }
                      </div>
                    </td>
                    <td class="py-2.5 px-3 text-slate-600 dark:text-slate-400">{{ s.region }}</td>
                    <td class="py-2.5 px-3 text-right font-mono tabular-nums font-bold text-slate-900 dark:text-slate-100">
                      {{ stats.latestValue }} {{ trendData.unit }}
                    </td>
                    <td class="py-2.5 px-3 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                      {{ stats.avgValue }}
                    </td>
                    <td class="py-2.5 px-3 text-right font-mono tabular-nums text-slate-600 dark:text-slate-400">
                      {{ stats.minValue }}
                    </td>
                    <td class="py-2.5 px-3 text-right font-mono tabular-nums text-slate-600 dark:text-slate-400">
                      {{ stats.maxValue }}
                    </td>
                    <td class="py-2.5 px-3 text-right font-mono tabular-nums font-semibold text-slate-800 dark:text-slate-200">
                      {{ formatTrendSpread(stats.maxValue - stats.minValue, trendData.metric === 'aqi') }}
                    </td>
                    <td
                      [class]="
                        stats.exceedanceCount > 0
                          ? 'py-2.5 px-3 text-right font-mono tabular-nums font-semibold text-rose-700 dark:text-rose-400'
                          : 'py-2.5 px-3 text-right font-mono tabular-nums text-slate-500 dark:text-slate-400'
                      "
                    >
                      {{ stats.exceedanceCount }} / {{ stats.pointCount }}
                    </td>
                    <td
                      [class]="
                        stats.deltaPct > 0
                          ? 'py-2.5 pl-3 text-right font-mono tabular-nums font-semibold text-amber-700 dark:text-amber-400'
                          : 'py-2.5 pl-3 text-right font-mono tabular-nums font-semibold text-emerald-700 dark:text-emerald-400'
                      "
                    >
                      {{ stats.deltaPct > 0 ? '+' + stats.deltaPct : stats.deltaPct }}%
                    </td>
                  </tr>
                }
              </tbody>
            </table>
          </div>
        }
      </section>
    </div>
  `,
})
export class DashboardView implements OnInit, OnDestroy {
  readonly store = inject(TelemetryStore);
  readonly mapsLoader = inject(GoogleMapsLoader);
  private readonly platformId = inject(PLATFORM_ID);

  readonly googleMapRef = viewChild(GoogleMap);
  readonly infoWindowRef = viewChild(MapInfoWindow);

  readonly mapViewMode = signal<'google' | 'svg'>('google');
  readonly showCorrelationLines = signal<boolean>(true);
  readonly showPollutionHeatmap = signal<boolean>(true);
  readonly heatmapMetric = signal<HeatmapMetricKey>('aqi');
  readonly activeInfoStationCode = signal<string | null>(null);
  readonly clickedMapStationCode = signal<string | null>(null);

  readonly heatmapMetricOptions: readonly { id: HeatmapMetricKey; label: string }[] = [
    { id: 'aqi', label: 'AQI' },
    { id: 'pm25', label: 'PM2.5' },
    { id: 'pm10', label: 'PM10' },
  ];

  readonly trendMetric = signal<TrendMetricKey>('aqi');
  readonly trendHorizon = signal<TrendHorizonKey>('24h');
  readonly showTrendThreshold = signal<boolean>(true);
  readonly showTrendCorridorMean = signal<boolean>(true);
  readonly showTrendQualityZones = signal<boolean>(true);
  readonly trendZoomRange = signal<[number, number] | null>(null);
  readonly selectedTrendStationCodes = signal<readonly string[]>([
    'aq-ustka-001',
    'aq-slupsk-001',
    'aq-gdansk-001',
    'aq-sopot-001',
  ]);

  readonly trendMetricOptions: readonly { id: TrendMetricKey; label: string }[] = [
    { id: 'aqi', label: 'Indeks AQI' },
    { id: 'pm25', label: 'PM2.5 (µg/m³)' },
    { id: 'pm10', label: 'PM10 (µg/m³)' },
  ];

  readonly trendHorizonOptions: readonly { id: TrendHorizonKey; label: string }[] = [
    { id: '24h', label: '24h (1h)' },
    { id: '7d', label: '7 dni (6h)' },
    { id: '14d', label: '14 dni (1d)' },
  ];

  readonly ownEdgeCount = computed(
    () => this.store.stations().filter((s) => s.source === 'own').length
  );

  readonly filteredDashboardAnomalies = computed(() =>
    filterDashboardAnomalies(
      this.store.anomalies(),
      this.store.stations(),
      this.store.filteredStations(),
      {
        region: this.store.selectedRegion(),
        source: this.store.selectedSource(),
        searchQuery: this.store.searchQuery(),
      }
    )
  );

  readonly historicalTrendBundle = computed(() => {
    const stations = this.store.stations();
    let latestMs = 0;
    let anchorIso = '2026-11-12T14:00:00Z';
    for (const st of stations) {
      const ms = Date.parse(st.lastUpdated);
      if (Number.isFinite(ms) && ms > latestMs) {
        latestMs = ms;
        anchorIso = st.lastUpdated;
      }
    }
    const thresholds = this.store.aqiSafetyThresholds();
    return buildStationHistoricalTrends(
      stations,
      this.selectedTrendStationCodes(),
      this.trendMetric(),
      this.trendHorizon(),
      {
        anchorIso,
        warningThreshold: thresholds.warningThreshold,
        criticalThreshold: thresholds.criticalThreshold,
      }
    );
  });

  readonly windowedTrendRows = computed(() => {
    const bundle = this.historicalTrendBundle();
    const zoom = this.trendZoomRange();
    const isInt = bundle.metric === 'aqi';
    return bundle.series.map((series) => ({
      series,
      stats: computeWindowedSeriesStats(series.points, bundle.thresholdValue, isInt, zoom),
    }));
  });

  private mapInstance: google.maps.Map | null = null;
  private heatmapOverlay: PollutionHeatmapOverlayHandle | null = null;

  readonly pollutionHeatmapField = computed<PomeraniaHeatmapField>(() => {
    const tickSeed = this.store.mqttStreamLivePaused() ? 0 : this.store.mqttStreamTickCount();
    return buildPomeraniaPollutionHeatmapField(
      this.store.filteredStations(),
      this.heatmapMetric(),
      tickSeed
    );
  });

  readonly svgHeatmapPlumes = computed(() => {
    const field = this.pollutionHeatmapField();
    const coords = this.mapCoordinates();
    const coordMap = new Map(coords.map((c) => [c.station.stationCode, c]));
    return field.points
      .filter((pt) => !pt.isRegionalAggregate)
      .map((pt) => {
        const node = coordMap.get(pt.stationCode);
        const intensity = pt.normalizedIntensity;
        const colorHex =
          intensity >= 0.78
            ? '#dc2626'
            : intensity >= 0.56
              ? '#ea580c'
              : intensity >= 0.36
                ? '#d97706'
                : intensity >= 0.2
                  ? '#16a34a'
                  : '#059669';
        return {
          id: pt.stationCode,
          x: node?.x ?? 380,
          y: node?.y ?? 150,
          radiusPx: Math.round(36 + intensity * 38),
          colorHex,
          centerOpacity: Number((0.28 + intensity * 0.42).toFixed(2)),
          midOpacity: Number((0.12 + intensity * 0.22).toFixed(2)),
        };
      });
  });

  readonly mapCenter: google.maps.LatLngLiteral = { lat: 54.475, lng: 17.75 };
  readonly mapZoom = 9;
  readonly mapOptions: google.maps.MapOptions = {
    mapTypeControl: true,
    streetViewControl: false,
    fullscreenControl: true,
    gestureHandling: 'cooperative',
    internalUsageAttributionIds: ['gmp_mcp_codeassist_v1_aistudio'],
  };

  readonly aqiLegendItems: { label: string; hex: string }[] = [
    { label: 'Bardzo dobry (≤25)', hex: '#059669' },
    { label: 'Dobry (26–50)', hex: '#16a34a' },
    { label: 'Umiarkowany (51–75)', hex: '#d97706' },
    { label: 'Dostateczny (76–100)', hex: '#ea580c' },
    { label: 'Zły (>100)', hex: '#dc2626' },
    { label: 'Naruszenie Ed25519 / Spoofing', hex: '#e11d48' },
  ];

  readonly regionOptions: { label: string; value: 'ALL' | PomeranianRegion }[] = [
    { label: 'Wszystkie regiony', value: 'ALL' },
    { label: 'Ustka (Tło)', value: 'Ustka' },
    { label: 'Słupsk', value: 'Słupsk' },
    { label: 'Trójmiasto', value: 'Trójmiasto' },
  ];

  readonly sourceOptions: { label: string; value: 'ALL' | StationSource }[] = [
    { label: 'Wszystkie źródła', value: 'ALL' },
    { label: 'Węzły własne Edge', value: 'own' },
    { label: 'GIOŚ API', value: 'gios' },
    { label: 'Airly API', value: 'airly' },
  ];

  readonly activeInfoWindowStation = computed(() => {
    const code = this.activeInfoStationCode();
    if (!code) return null;
    return this.store.stations().find((s) => s.stationCode === code) ?? null;
  });

  readonly clickedMapStation = computed(() => {
    const code = this.clickedMapStationCode();
    if (!code) return null;
    return this.store.stations().find((s) => s.stationCode === code) ?? null;
  });

  readonly clickedMapLastPacket = computed<LastPacketIntegrityMeta | null>(() => {
    const station = this.clickedMapStation();
    if (!station) return null;
    return this.store.getStationLastPacketIntegrity(station);
  });

  readonly mapMarkerViewModels = computed<MapStationMarkerVm[]>(() => {
    const filtered = this.store.filteredStations();
    const selectedCode = this.store.selectedStationCode();
    const canBuildDom = isPlatformBrowser(this.platformId) && this.mapsLoader.isReady();

    return filtered.map((station) => {
      const style = getAqiMapVisualStyle(station.aqi, station.signatureStatus);
      const isSelected = station.stationCode === selectedCode;
      return {
        station,
        style,
        position: { lat: station.location.lat, lng: station.location.lon },
        zIndex: isSelected ? 200 : station.signatureStatus === 'tampered' ? 150 : 50,
        content: canBuildDom ? this.createMarkerPinElement(station, style, isSelected) : null,
      };
    });
  });

  readonly correlationPolylines = computed<CorrelationPolylineVm[]>(() => {
    const visible = this.store.filteredStations();
    const byCode = new Map<string, StationNode>();
    for (const st of visible) {
      byCode.set(st.stationCode, st);
    }
    const ustka = byCode.get('aq-ustka-001');
    if (!ustka) return [];

    const targets: { code: string; color: string }[] = [
      { code: 'aq-slupsk-001', color: '#0284c7' },
      { code: 'aq-sopot-001', color: '#059669' },
      { code: 'aq-gdansk-001', color: '#d97706' },
    ];

    const lines: CorrelationPolylineVm[] = [];
    for (const target of targets) {
      const peer = byCode.get(target.code);
      if (!peer) continue;
      lines.push({
        id: `corr-${ustka.stationCode}-${peer.stationCode}`,
        path: [
          { lat: ustka.location.lat, lng: ustka.location.lon },
          { lat: peer.location.lat, lng: peer.location.lon },
        ],
        options: {
          strokeColor: target.color,
          strokeOpacity: 0.72,
          strokeWeight: 2,
          geodesic: true,
        },
      });
    }
    return lines;
  });

  readonly mapCoordinates = computed(() => {
    const stations = this.store.filteredStations();
    const layoutMap: Record<string, { x: number; y: number; labelDx: number; labelDy: number }> = {
      'aq-ustka-001': { x: 140, y: 102, labelDx: -65, labelDy: -16 },
      'gios-ustka-02': { x: 225, y: 122, labelDx: 14, labelDy: 4 },
      'aq-slupsk-001': { x: 165, y: 185, labelDx: 14, labelDy: -4 },
      'aq-slupsk-002': { x: 118, y: 215, labelDx: -102, labelDy: 18 },
      'airly-slupsk-09': { x: 220, y: 225, labelDx: 14, labelDy: 10 },
      'aq-gdynia-001': { x: 555, y: 108, labelDx: 14, labelDy: -4 },
      'aq-sopot-001': { x: 585, y: 155, labelDx: 14, labelDy: 4 },
      'aq-gdansk-001': { x: 615, y: 202, labelDx: -148, labelDy: -8 },
      'gios-gdansk-04': { x: 645, y: 232, labelDx: -145, labelDy: 16 },
    };

    return stations.map((station) => ({
      station,
      style: getAqiMapVisualStyle(station.aqi, station.signatureStatus),
      ...(layoutMap[station.stationCode] ?? { x: 380, y: 150, labelDx: 10, labelDy: 4 }),
    }));
  });

  readonly selectedStationSvgPoints = computed(() => {
    return this.buildSparklinePoints(this.store.selectedStation().historyPm25);
  });

  readonly ustkaSvgPoints = computed(() => {
    return this.buildSparklinePoints(this.store.ustkaBaselineStation().historyPm25);
  });

  constructor() {
    if (isPlatformBrowser(this.platformId)) {
      effect(() => {
        const breaches = this.store.activeAqiBreaches();
        const muted = this.store.aqiAlertsMuted();
        if (breaches.length > 0 && !muted) {
          untracked(() => {
            this.store.notifyNewAqiBreaches();
          });
        }
      });

      effect(() => {
        const field = this.pollutionHeatmapField();
        const visible = this.showPollutionHeatmap() && this.mapViewMode() === 'google';
        this.heatmapOverlay?.updateField(field, visible);
      });
    }
  }

  ngOnInit(): void {
    if (isPlatformBrowser(this.platformId)) {
      void this.mapsLoader.ensureLoaded();
      void this.store.loadStationsFromTimescaleDb(false);
    }
  }

  ngOnDestroy(): void {
    this.destroyHeatmapOverlay();
  }

  private destroyHeatmapOverlay(): void {
    if (this.heatmapOverlay) {
      this.heatmapOverlay.destroy();
      this.heatmapOverlay = null;
    }
  }

  focusStationOnMap(stationCode: string): void {
    const station = this.store.stations().find((s) => s.stationCode === stationCode);
    if (!station) return;
    this.onSelectStationFromTable(station);
  }

  focusLocalityOnMap(localityId: string): void {
    const match = this.store.filteredStations().find((s) => s.stationCode.includes(localityId));
    if (!match) return;
    this.onSelectStationFromTable(match);
  }

  formatTrendSpread(spread: number, isInt: boolean): string {
    return isInt ? String(Math.round(spread)) : spread.toFixed(1);
  }

  getStationStyle(station: StationNode): AqiMapVisualStyle {
    return getAqiMapVisualStyle(station.aqi, station.signatureStatus);
  }

  getAqiScoreTextColor(style: AqiMapVisualStyle): string {
    if (!this.store.isDarkMode()) {
      return style.textColorHex;
    }
    const darkTextMap: Record<string, string> = {
      '#047857': '#34d399',
      '#15803d': '#4ade80',
      '#b45309': '#fbbf24',
      '#c2410c': '#fb923c',
      '#b91c1c': '#f87171',
      '#be123c': '#fb7185',
    };
    return darkTextMap[style.textColorHex] ?? '#e2e8f0';
  }

  onGoogleMapInitialized(map: google.maps.Map): void {
    this.mapInstance = map;
    this.destroyHeatmapOverlay();
    this.heatmapOverlay = createPollutionHeatmapOverlay(map);
    this.heatmapOverlay?.updateField(
      this.pollutionHeatmapField(),
      this.showPollutionHeatmap()
    );
    this.fitPomeraniaBounds();
  }

  onMarkerClick(station: StationNode, markerRef: MapAdvancedMarker): void {
    this.store.selectStation(station.stationCode);
    this.clickedMapStationCode.set(station.stationCode);
    this.activeInfoStationCode.set(station.stationCode);
    this.infoWindowRef()?.open(markerRef);
  }

  onSvgNodeClick(station: StationNode): void {
    this.store.selectStation(station.stationCode);
    this.clickedMapStationCode.set(station.stationCode);
  }

  closeMapStationCard(): void {
    this.clickedMapStationCode.set(null);
  }

  onSelectStationFromTable(station: StationNode): void {
    this.store.selectStation(station.stationCode);
    this.clickedMapStationCode.set(station.stationCode);
    if (this.mapInstance && this.mapsLoader.isReady()) {
      this.mapInstance.panTo({ lat: station.location.lat, lng: station.location.lon });
    }
  }

  fitPomeraniaBounds(): void {
    const map = this.mapInstance ?? this.googleMapRef()?.googleMap;
    const list = this.store.filteredStations();
    if (!map || list.length === 0 || typeof google === 'undefined') {
      return;
    }
    if (list.length === 1) {
      map.setCenter({ lat: list[0].location.lat, lng: list[0].location.lon });
      map.setZoom(12);
      return;
    }
    const bounds = new google.maps.LatLngBounds();
    for (const st of list) {
      bounds.extend({ lat: st.location.lat, lng: st.location.lon });
    }
    map.fitBounds(bounds, 48);
  }

  setMapViewMode(mode: 'google' | 'svg'): void {
    if (mode === 'svg') {
      this.destroyHeatmapOverlay();
      this.mapInstance = null;
    }
    this.mapViewMode.set(mode);
    if (mode === 'google' && isPlatformBrowser(this.platformId)) {
      void this.mapsLoader.ensureLoaded();
    }
  }

  toggleCorrelationLines(): void {
    this.showCorrelationLines.update((v) => !v);
  }

  togglePollutionHeatmap(): void {
    this.showPollutionHeatmap.update((v) => !v);
  }

  setHeatmapMetric(metric: HeatmapMetricKey): void {
    this.heatmapMetric.set(metric);
  }

  refreshTimescaleStations(): void {
    void this.store.loadStationsFromTimescaleDb(true);
  }

  private createMarkerPinElement(
    station: StationNode,
    style: AqiMapVisualStyle,
    isSelected: boolean
  ): HTMLElement {
    const wrapper = document.createElement('div');
    wrapper.setAttribute('data-station-code', station.stationCode);
    wrapper.setAttribute('data-testid', `map-marker-${station.stationCode}`);
    wrapper.setAttribute('role', 'button');
    wrapper.setAttribute(
      'aria-label',
      `Stacja ${station.stationCode} ${station.name}, AQI ${station.aqi}`
    );
    wrapper.style.display = 'flex';
    wrapper.style.flexDirection = 'column';
    wrapper.style.alignItems = 'center';
    wrapper.style.cursor = 'pointer';
    wrapper.style.transform = isSelected ? 'scale(1.16)' : 'scale(1)';
    wrapper.style.transition = 'transform 140ms ease';

    const showBadgeLabel = isSelected || station.signatureStatus === 'tampered';

    if (showBadgeLabel) {
      const tag = document.createElement('div');
      tag.textContent =
        station.signatureStatus === 'tampered'
          ? `✖ ${station.stationCode}`
          : station.stationCode;
      tag.style.marginBottom = '3px';
      tag.style.padding = '2px 6px';
      tag.style.borderRadius = '6px';
      tag.style.backgroundColor = '#0f172a';
      tag.style.color = '#f8fafc';
      tag.style.fontFamily = '"JetBrains Mono", monospace';
      tag.style.fontSize = '10px';
      tag.style.fontWeight = '600';
      tag.style.whiteSpace = 'nowrap';
      tag.style.boxShadow = '0 2px 6px rgba(15, 23, 42, 0.32)';
      wrapper.appendChild(tag);
    }

    const dot = document.createElement('div');
    dot.style.display = 'flex';
    dot.style.alignItems = 'center';
    dot.style.justifyContent = 'center';
    dot.style.width = isSelected ? '30px' : '24px';
    dot.style.height = isSelected ? '30px' : '24px';
    dot.style.borderRadius = '9999px';
    dot.style.backgroundColor = style.hexColor;
    dot.style.color = '#ffffff';
    dot.style.fontFamily = '"JetBrains Mono", monospace';
    dot.style.fontSize = isSelected ? '11px' : '10px';
    dot.style.fontWeight = '700';
    dot.style.lineHeight = '1';
    dot.style.border = isSelected ? '2.5px solid #ffffff' : '2px solid #ffffff';
    dot.style.boxShadow = isSelected
      ? '0 0 0 3px #0284c7, 0 4px 10px rgba(15, 23, 42, 0.4)'
      : '0 2px 6px rgba(15, 23, 42, 0.35)';
    dot.textContent = station.signatureStatus === 'tampered' ? '!' : String(station.aqi);

    wrapper.appendChild(dot);
    return wrapper;
  }

  private buildSparklinePoints(series: number[]): string {
    if (!series.length) return '';
    const maxVal = 50;
    const minVal = 0;
    return series
      .map((val, idx) => {
        const x = 25 + (idx / Math.max(1, series.length - 1)) * 310;
        const clamped = Math.max(minVal, Math.min(maxVal, val));
        const y = 102 - ((clamped - minVal) / (maxVal - minVal)) * 80;
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(' ');
  }

  setRegionFilter(region: 'ALL' | PomeranianRegion): void {
    this.store.selectedRegion.set(region);
  }

  setSourceFilter(source: 'ALL' | StationSource): void {
    this.store.selectedSource.set(source);
  }

  onSearchInput(event: Event): void {
    const target = event.target as HTMLInputElement;
    this.store.searchQuery.set(target.value);
  }

  clearSearch(): void {
    this.store.searchQuery.set('');
  }

  resetFilters(): void {
    this.store.selectedRegion.set('ALL');
    this.store.selectedSource.set('ALL');
    this.store.searchQuery.set('');
  }

  openSimulatorForSelected(): void {
    this.openSimulatorForStation(this.store.selectedStation());
  }

  openSimulatorForStation(station: StationNode): void {
    this.store.simulatorStationCode.set(station.stationCode);
    this.store.simulatorPm25.set(station.latestData.pm25);
    this.store.simulatorPm10.set(station.latestData.pm10);
    this.store.setActiveTab('simulator');
  }

  openWormAudit(): void {
    this.store.setActiveTab('worm-audit');
  }

  scrollToMqttBrokerPanel(): void {
    if (!isPlatformBrowser(this.platformId)) {
      return;
    }
    const el = document.getElementById('mqtt-mtls-streams');
    el?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  isStationInTrend(stationCode: string): boolean {
    return this.selectedTrendStationCodes().includes(stationCode);
  }

  getTrendSeriesColor(stationCode: string): string {
    if (stationCode === 'aq-ustka-001' && this.store.isDarkMode()) {
      return '#94a3b8';
    }
    const colorMap: Record<string, string> = {
      'aq-ustka-001': '#475569',
      'gios-ustka-02': '#0f766e',
      'aq-slupsk-001': '#0284c7',
      'aq-slupsk-002': '#2563eb',
      'airly-slupsk-09': '#6366f1',
      'aq-gdansk-001': '#d97706',
      'aq-sopot-001': '#059669',
      'aq-gdynia-001': '#7c3aed',
      'gios-gdansk-04': '#dc2626',
    };
    return colorMap[stationCode] ?? '#0284c7';
  }

  toggleTrendStation(stationCode: string): void {
    this.selectedTrendStationCodes.update((list) =>
      list.includes(stationCode)
        ? list.filter((code) => code !== stationCode)
        : [...list, stationCode]
    );
  }

  applyTrendPreset(preset: 'corridor' | 'edge' | 'clear'): void {
    if (preset === 'corridor') {
      this.selectedTrendStationCodes.set([
        'aq-ustka-001',
        'aq-slupsk-001',
        'aq-gdansk-001',
        'aq-sopot-001',
      ]);
      return;
    }
    if (preset === 'edge') {
      this.selectedTrendStationCodes.set(
        this.store
          .stations()
          .filter((s) => s.source === 'own')
          .map((s) => s.stationCode)
      );
      return;
    }
    this.selectedTrendStationCodes.set([]);
  }

  setTrendHorizon(horizon: TrendHorizonKey): void {
    this.trendHorizon.set(horizon);
    this.trendZoomRange.set(null);
  }

  toggleTrendThreshold(): void {
    this.showTrendThreshold.update((v) => !v);
  }

  toggleTrendCorridorMean(): void {
    this.showTrendCorridorMean.update((v) => !v);
  }

  toggleTrendQualityZones(): void {
    this.showTrendQualityZones.update((v) => !v);
  }

  resetTrendZoom(): void {
    this.trendZoomRange.set(null);
  }

  exportTrendCsv(): void {
    if (!isPlatformBrowser(this.platformId)) {
      return;
    }
    const bundle = this.historicalTrendBundle();
    const csv = buildHistoricalTrendCsv(bundle, this.trendZoomRange());
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `pomorskie-${bundle.metric}-${bundle.horizon}-trend.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  }

  onTrendStationSelect(stationCode: string): void {
    this.store.selectStation(stationCode);
    if (!this.isStationInTrend(stationCode)) {
      this.toggleTrendStation(stationCode);
    }
  }

  onWarningThresholdChange(event: Event): void {
    const val = Number((event.target as HTMLInputElement).value);
    if (Number.isFinite(val)) {
      this.store.updateAqiSafetyThresholds({ warningThreshold: val });
    }
  }

  onCriticalThresholdChange(event: Event): void {
    const val = Number((event.target as HTMLInputElement).value);
    if (Number.isFinite(val)) {
      this.store.updateAqiSafetyThresholds({ criticalThreshold: val });
    }
  }

  applyAqiThresholdPreset(warningThreshold: number, criticalThreshold: number): void {
    this.store.updateAqiSafetyThresholds({ warningThreshold, criticalThreshold });
  }

  openAnomaliesWorkspace(): void {
    this.store.setActiveTab('anomalies');
  }

  onAnomalyRowClick(anom: AnomalyRecord): void {
    this.store.selectStation(anom.stationCode);
    this.clickedMapStationCode.set(anom.stationCode);
  }

  getAnomalyTypeLabel(type: AnomalyRecord['type']): string {
    if (type === 'spoofing') return 'Spoofing / Replay';
    if (type === 'sensor_fault') return 'Dryft / Błąd czujnika';
    return 'Fizyczna (Smog)';
  }

  exportCurrentMeasurementsAuditCsv(): void {
    if (!isPlatformBrowser(this.platformId)) {
      return;
    }

    const stations = this.store.filteredStations();
    const regionFilter = this.store.selectedRegion();
    const sourceFilter = this.store.selectedSource();
    const searchQuery = this.store.searchQuery();

    const exportResult = exportDashboardMeasurementsToAuditCsv({
      stations,
      thresholds: this.store.aqiSafetyThresholds(),
      wormLogs: this.store.wormLogs(),
      simulatedStationCodes: this.store.simulatedStationCodes(),
      revokedCertSerials: this.store.revokedCertSerials(),
      filters: {
        region: regionFilter,
        source: sourceFilter,
        searchQuery,
      },
    });

    const bomCsv = '\uFEFF' + exportResult.csv;
    const blob = new Blob([bomCsv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = exportResult.filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);

    const wormLogId = this.store.recordMeasurementCsvAuditExport({
      filename: exportResult.filename,
      exportedAtIso: exportResult.exportedAtIso,
      recordCount: exportResult.recordCount,
      verifiedCount: exportResult.verifiedCount,
      untrustedCount: exportResult.untrustedCount,
      exceedanceCount: exportResult.exceedanceCount,
      reportSha256: exportResult.reportSha256,
      regionFilter,
      sourceFilter,
      searchQuery,
    });

    this.store.showToast(
      exportResult.untrustedCount > 0 ? 'warning' : 'success',
      'Wyeksportowano pomiary do pliku CSV (Audyt)',
      `Zapisano ${exportResult.recordCount} węzłów (SHA-256: ${exportResult.reportSha256.slice(0, 12)}…) · Zarejestrowano w WORM #${wormLogId}.`,
      {
        badgeLabel: `WORM #${wormLogId}`,
      }
    );
  }

  exportDashboardCsv(): void {
    if (!isPlatformBrowser(this.platformId)) {
      return;
    }
    const stations = this.store.filteredStations();
    const anomalies = this.filteredDashboardAnomalies();
    const csv = buildDashboardTelemetryAndAnomaliesCsv({
      stations,
      anomalies,
      thresholds: this.store.aqiSafetyThresholds(),
      simulatedStationCodes: this.store.simulatedStationCodes(),
    });
    const bomCsv = '\uFEFF' + csv;
    const blob = new Blob([bomCsv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'pomorskie-aqi-anomalie-2026-11-12.csv';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);

    this.store.showToast(
      'info',
      'Wyeksportowano raport CSV (AQI + Anomalie)',
      `Zapisano ${stations.length} stacji AQI oraz ${anomalies.length} wpisów anomalii do pliku pomorskie-aqi-anomalie-2026-11-12.csv.`
    );
  }
}

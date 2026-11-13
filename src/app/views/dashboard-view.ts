import { isPlatformBrowser } from '@angular/common';
import {
  ChangeDetectionStrategy,
  Component,
  OnInit,
  PLATFORM_ID,
  computed,
  inject,
  signal,
  viewChild,
} from '@angular/core';
import {
  GoogleMap,
  MapAdvancedMarker,
  MapInfoWindow,
  MapPolyline,
} from '@angular/google-maps';
import { MatIconModule } from '@angular/material/icon';
import { GoogleMapsLoader } from '../core/google-maps-loader';
import { TelemetryStore } from '../core/telemetry-store';
import {
  AqiMapVisualStyle,
  LastPacketIntegrityMeta,
  PomeranianRegion,
  StationNode,
  StationSource,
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
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="space-y-8">
      <!-- Top Architectural Context & Regional Telemetry Strip -->
      <section class="bg-white border border-slate-200 rounded-xl p-6">
        <div class="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 pb-6 border-b border-slate-200">
          <div>
            <p class="text-xs font-mono text-slate-500">
              Województwo Pomorskie · Architektura Zero Trust (Ed25519 + mTLS MQTT :8883 + TimescaleDB)
            </p>
            <h1 class="text-2xl font-bold tracking-tight text-slate-900 mt-1" style="text-wrap: balance;">
              Monitoring Jakości Powietrza (AQI) i Integralności Telemetrii
            </h1>
          </div>
          <div class="flex flex-wrap items-center gap-3">
            <button
              type="button"
              (click)="openSimulatorForSelected()"
              class="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-sky-700 hover:bg-sky-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <mat-icon class="!text-base !w-4 !h-4 leading-none">verified_user</mat-icon>
              <span>Testuj pakiet ze stacji {{ store.selectedStation().stationCode }}</span>
            </button>
            <button
              type="button"
              (click)="store.triggerPublicApiSync()"
              class="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <mat-icon class="!text-base !w-4 !h-4 leading-none">sync</mat-icon>
              <span>Synchronizuj GIOŚ / Airly</span>
            </button>
          </div>
        </div>

        <!-- 4-Column Regional & Security KPI Strip -->
        <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-6 pt-6">
          @for (reg of store.regionalSummary(); track reg.region) {
            <div class="border border-slate-200 rounded-lg p-4 bg-slate-50/60">
              <div class="flex items-center justify-between text-xs text-slate-500">
                <span class="font-semibold text-slate-700">Region: {{ reg.region }}</span>
                <span class="font-mono tabular-nums">{{ reg.ownEdgeCount }} edge · {{ reg.stationsCount }} łącznie</span>
              </div>
              <div class="mt-2 flex items-baseline gap-2">
                <span class="text-2xl font-bold font-mono tabular-nums text-slate-900">{{ reg.avgPm25.toFixed(1) }}</span>
                <span class="text-xs font-mono text-slate-500">µg/m³ śr. PM2.5</span>
              </div>
              <p class="mt-1.5 text-xs text-slate-600 font-mono tabular-nums">
                Średni indeks AQI: {{ reg.avgAqi }}
                @if (reg.region === 'Ustka') {
                  <span>· Baza referencyjna tła</span>
                }
              </p>
            </div>
          }

          <div class="border border-slate-200 rounded-lg p-4 bg-slate-50/60">
            <div class="flex items-center justify-between text-xs text-slate-500">
              <span class="font-semibold text-slate-700">Łańcuch WORM i Detekcja</span>
              <span class="font-mono text-emerald-700 font-semibold">● Integralny</span>
            </div>
            <div class="mt-2 flex items-baseline gap-2">
              <span class="text-2xl font-bold font-mono tabular-nums text-slate-900">
                {{ store.wormIntegrityStatus().checkedCount }}
              </span>
              <span class="text-xs font-mono text-slate-500">bloków SHA-256 WORM</span>
            </div>
            <p class="mt-1.5 text-xs text-slate-600 font-mono tabular-nums">
              Aktywne anomalie: {{ store.unresolvedAnomaliesCount() }} · Podpisy: Ed25519
            </p>
          </div>
        </div>
      </section>

      <!-- Filter & Control Bar -->
      <section class="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 bg-white border border-slate-200 rounded-xl p-4">
        <div class="flex flex-wrap items-center gap-3">
          <div class="flex items-center gap-1 p-1 bg-slate-100 rounded-lg" role="group" aria-label="Filtr regionu">
            @for (regOpt of regionOptions; track regOpt.value) {
              <button
                type="button"
                (click)="setRegionFilter(regOpt.value)"
                [class]="
                  store.selectedRegion() === regOpt.value
                    ? 'px-3 py-1.5 text-xs font-semibold rounded-md bg-white text-slate-900 shadow-xs transition-colors whitespace-nowrap shrink-0 cursor-pointer'
                    : 'px-3 py-1.5 text-xs font-medium rounded-md text-slate-600 hover:text-slate-900 transition-colors whitespace-nowrap shrink-0 cursor-pointer'
                "
              >
                {{ regOpt.label }}
              </button>
            }
          </div>

          <div class="flex items-center gap-1 p-1 bg-slate-100 rounded-lg" role="group" aria-label="Filtr źródła danych">
            @for (srcOpt of sourceOptions; track srcOpt.value) {
              <button
                type="button"
                (click)="setSourceFilter(srcOpt.value)"
                [class]="
                  store.selectedSource() === srcOpt.value
                    ? 'px-3 py-1.5 text-xs font-semibold rounded-md bg-white text-slate-900 shadow-xs transition-colors whitespace-nowrap shrink-0 cursor-pointer'
                    : 'px-3 py-1.5 text-xs font-medium rounded-md text-slate-600 hover:text-slate-900 transition-colors whitespace-nowrap shrink-0 cursor-pointer'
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
              class="w-full pl-3 pr-8 py-1.5 text-xs bg-slate-50 border border-slate-200 rounded-lg text-slate-900 placeholder:text-slate-400 focus:outline-none focus:border-sky-600"
            />
            @if (store.searchQuery()) {
              <button
                type="button"
                (click)="clearSearch()"
                aria-label="Wyczyść wyszukiwanie"
                class="absolute right-2 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 cursor-pointer"
              >
                <mat-icon class="!text-sm !w-4 !h-4">close</mat-icon>
              </button>
            }
          </div>
        </div>
      </section>

      <!-- Main Split Workspace: Left (Interactive Pomerania Map + Station Table) / Right (Selected Station Inspector) -->
      <div class="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <!-- Left 7 Columns: Interactive Google Map (TimescaleDB + PostGIS) + Station Table -->
        <div class="xl:col-span-7 space-y-6">
          <div class="bg-white border border-slate-200 rounded-xl p-5">
            <div class="flex flex-col gap-3 pb-4 border-b border-slate-200">
              <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                <h2 class="text-base font-semibold text-slate-900">
                  Mapa Stacji AQI Województwa Pomorskiego (TimescaleDB + PostGIS)
                </h2>
                <div class="flex flex-wrap items-center gap-2 shrink-0">
                  <div class="flex items-center gap-1 p-1 bg-slate-100 rounded-lg" role="group" aria-label="Tryb mapy">
                    <button
                      type="button"
                      (click)="setMapViewMode('google')"
                      [class]="
                        mapViewMode() === 'google'
                          ? 'inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-semibold rounded-md bg-white text-slate-900 shadow-xs cursor-pointer'
                          : 'inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded-md text-slate-600 hover:text-slate-900 cursor-pointer'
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
                          ? 'inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-semibold rounded-md bg-white text-slate-900 shadow-xs cursor-pointer'
                          : 'inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded-md text-slate-600 hover:text-slate-900 cursor-pointer'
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
                    class="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-semibold text-sky-800 bg-sky-50 hover:bg-sky-100 border border-sky-200 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
                  >
                    <mat-icon class="!text-sm !w-3.5 !h-3.5 leading-none">refresh</mat-icon>
                    <span>{{ store.timescaledbLoading() ? 'Pobieranie…' : 'Odśwież TimescaleDB' }}</span>
                  </button>
                </div>
              </div>
              <p class="text-xs text-slate-500">
                Wizualizacja punktowa stacji z kolorystycznym kodowaniem stanu powietrza (AQI). Kliknij punkt na mapie, aby otworzyć szczegóły i audyt Ed25519.
              </p>
            </div>

            <!-- Interactive Map Controls Bar -->
            @if (mapViewMode() === 'google') {
              <div class="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs">
                <div class="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    (click)="fitPomeraniaBounds()"
                    [disabled]="!mapsLoader.isReady()"
                    class="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-md transition-colors cursor-pointer disabled:opacity-40"
                  >
                    <mat-icon class="!text-sm !w-3.5 !h-3.5 leading-none">zoom_out_map</mat-icon>
                    <span>Dopasuj widok Pomorza</span>
                  </button>
                  <button
                    type="button"
                    (click)="toggleCorrelationLines()"
                    [class]="
                      showCorrelationLines()
                        ? 'inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-emerald-800 bg-emerald-50 border border-emerald-200 rounded-md transition-colors cursor-pointer'
                        : 'inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-slate-600 bg-slate-100 hover:bg-slate-200 rounded-md transition-colors cursor-pointer'
                    "
                  >
                    <mat-icon class="!text-sm !w-3.5 !h-3.5 leading-none">timeline</mat-icon>
                    <span>Korelacje z Ustką (Poziom 1)</span>
                  </button>
                </div>
                <span class="font-mono text-[11px] text-slate-500 tabular-nums">
                  Widoczne stacje: {{ mapMarkerViewModels().length }} / {{ store.stations().length }}
                </span>
              </div>

              <!-- Interactive Google Map Viewport (Explicit Non-Zero Height) -->
              <div class="mt-3 h-[400px] w-full rounded-lg overflow-hidden border border-slate-200 bg-slate-100 relative">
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
                  <div class="h-full w-full flex flex-col items-center justify-center gap-2 text-slate-600 p-6 text-center">
                    <mat-icon class="!text-2xl !w-6 !h-6 animate-spin text-sky-700">progress_activity</mat-icon>
                    <p class="text-xs font-medium">Ładowanie Google Maps JavaScript API i współrzędnych PostGIS z TimescaleDB…</p>
                  </div>
                } @else {
                  <div class="h-full w-full flex flex-col items-center justify-center gap-3 text-slate-700 p-6 text-center bg-slate-50">
                    <mat-icon class="!text-3xl !w-8 !h-8 text-amber-600">map</mat-icon>
                    <div class="max-w-md space-y-1">
                      <p class="text-sm font-semibold text-slate-900">Mapa Google Maps oczekuje na konfigurację lub połączenie sieciowe</p>
                      <p class="text-xs text-slate-600">
                        {{ mapsLoader.errorMessage() ?? 'Sprawdź konfigurację Google Maps Platform API Key lub przełącz widok na schemat topologii SVG.' }}
                      </p>
                    </div>
                    <button
                      type="button"
                      (click)="setMapViewMode('svg')"
                      class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 rounded-lg cursor-pointer"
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
                class="mt-4 rounded-xl border border-sky-200 bg-slate-50/90 p-4 space-y-4"
              >
                <div class="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-3 pb-3 border-b border-slate-200">
                  <div class="space-y-1">
                    <div class="flex flex-wrap items-center gap-2">
                      <span class="inline-flex items-center gap-1.5 text-xs font-mono font-bold text-sky-800">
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
                        <span class="px-2 py-0.5 rounded text-[11px] font-mono font-semibold bg-amber-100 text-amber-900 border border-amber-300 tabular-nums">
                          Anomalie 24h: {{ clickedAnomalies24h }}
                        </span>
                      }
                    </div>
                    <h3 class="text-sm font-bold text-slate-900">{{ clickedSt.name }}</h3>
                    <p class="text-[11px] font-mono text-slate-500 tabular-nums">
                      {{ clickedSt.region }} · {{ clickedSt.location.lat.toFixed(4) }}°N, {{ clickedSt.location.lon.toFixed(4) }}°E · {{ clickedSt.altitudeM }} m n.p.m. · Pomiar: {{ clickedSt.lastUpdated }}
                    </p>
                  </div>

                  <button
                    type="button"
                    (click)="closeMapStationCard()"
                    aria-label="Zamknij kartę punktu mapy"
                    class="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-slate-600 bg-white hover:bg-slate-100 border border-slate-200 rounded-lg transition-colors self-start shrink-0 cursor-pointer"
                  >
                    <mat-icon class="!text-sm !w-4 !h-4 leading-none">close</mat-icon>
                    <span>Zamknij kartę</span>
                  </button>
                </div>

                <!-- Two-Part Content: (A) Live Sensor Readings + (B) Last Packet Signature Integrity -->
                <div class="grid grid-cols-1 lg:grid-cols-12 gap-4">
                  <!-- (A) Current Sensor Readings -->
                  <div class="lg:col-span-6 bg-white border border-slate-200 rounded-lg p-3.5 space-y-3">
                    <div class="flex items-center justify-between">
                      <span class="text-xs font-semibold text-slate-800 inline-flex items-center gap-1.5">
                        <mat-icon class="!text-sm !w-4 !h-4 leading-none text-sky-700">sensors</mat-icon>
                        <span>Aktualne odczyty czujników</span>
                      </span>
                      <span class="text-[11px] font-mono text-slate-500 tabular-nums">
                        r(Ustka) = {{ clickedSt.spatialCorrelationToUstka.toFixed(3) }}
                      </span>
                    </div>

                    <div class="grid grid-cols-3 gap-2 text-xs">
                      <div class="bg-slate-50 border border-slate-200 rounded p-2">
                        <div class="text-[11px] text-slate-500">PM2.5</div>
                        <div class="font-mono font-bold text-slate-900 tabular-nums mt-0.5">
                          {{ clickedSt.latestData.pm25.toFixed(1) }} <span class="text-[10px] font-normal text-slate-500">µg/m³</span>
                        </div>
                      </div>
                      <div class="bg-slate-50 border border-slate-200 rounded p-2">
                        <div class="text-[11px] text-slate-500">PM10</div>
                        <div class="font-mono font-bold text-slate-900 tabular-nums mt-0.5">
                          {{ clickedSt.latestData.pm10.toFixed(1) }} <span class="text-[10px] font-normal text-slate-500">µg/m³</span>
                        </div>
                      </div>
                      <div class="bg-slate-50 border border-slate-200 rounded p-2">
                        <div class="text-[11px] text-slate-500">NO₂</div>
                        <div class="font-mono font-bold text-slate-900 tabular-nums mt-0.5">
                          {{ clickedSt.latestData.no2.toFixed(1) }} <span class="text-[10px] font-normal text-slate-500">ppb</span>
                        </div>
                      </div>
                      <div class="bg-slate-50 border border-slate-200 rounded p-2">
                        <div class="text-[11px] text-slate-500">O₃</div>
                        <div class="font-mono font-bold text-slate-900 tabular-nums mt-0.5">
                          {{ clickedSt.latestData.o3.toFixed(1) }} <span class="text-[10px] font-normal text-slate-500">ppb</span>
                        </div>
                      </div>
                      <div class="bg-slate-50 border border-slate-200 rounded p-2">
                        <div class="text-[11px] text-slate-500">SO₂</div>
                        <div class="font-mono font-bold text-slate-900 tabular-nums mt-0.5">
                          {{ clickedSt.latestData.so2.toFixed(1) }} <span class="text-[10px] font-normal text-slate-500">ppb</span>
                        </div>
                      </div>
                      <div class="bg-slate-50 border border-slate-200 rounded p-2">
                        <div class="text-[11px] text-slate-500">CO</div>
                        <div class="font-mono font-bold text-slate-900 tabular-nums mt-0.5">
                          {{ clickedSt.latestData.co.toFixed(2) }} <span class="text-[10px] font-normal text-slate-500">ppm</span>
                        </div>
                      </div>
                    </div>

                    <div class="pt-2 border-t border-slate-100 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-600 tabular-nums">
                      <span>Temp: <strong class="text-slate-900">{{ clickedSt.latestData.temp.toFixed(1) }} °C</strong></span>
                      <span>Wilgotność: <strong class="text-slate-900">{{ clickedSt.latestData.hum }} %</strong></span>
                      <span>Wiatr: <strong class="text-slate-900">{{ clickedSt.latestData.wind_speed.toFixed(1) }} m/s ({{ clickedSt.latestData.wind_dir }}°)</strong></span>
                    </div>
                  </div>

                  <!-- (B) Last Packet Signature Integrity Status -->
                  <div
                    data-testid="map-station-packet-integrity"
                    [class]="
                      clickedPacket.signatureValid && clickedPacket.mtlsValid && clickedPacket.nonceUnique
                        ? 'lg:col-span-6 bg-white border border-emerald-200 rounded-lg p-3.5 space-y-2.5'
                        : 'lg:col-span-6 bg-white border border-rose-300 rounded-lg p-3.5 space-y-2.5'
                    "
                  >
                    <div class="flex items-start justify-between gap-2">
                      <span class="text-xs font-semibold text-slate-800 inline-flex items-center gap-1.5">
                        @if (clickedPacket.signatureValid && clickedPacket.mtlsValid && clickedPacket.nonceUnique) {
                          <mat-icon class="!text-sm !w-4 !h-4 leading-none text-emerald-700">verified_user</mat-icon>
                        } @else {
                          <mat-icon class="!text-sm !w-4 !h-4 leading-none text-rose-700">gpp_bad</mat-icon>
                        }
                        <span>Integralność podpisu ostatniego pakietu</span>
                      </span>
                      @if (clickedSt.signatureStatus === 'verified') {
                        <span class="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-emerald-50 text-emerald-800 border border-emerald-200 whitespace-nowrap">
                          ● Ed25519 OK
                        </span>
                      } @else if (clickedSt.signatureStatus === 'external_api') {
                        <span class="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-sky-50 text-sky-800 border border-sky-200 whitespace-nowrap">
                          ◆ TLS 1.3 OK
                        </span>
                      } @else {
                        <span class="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-rose-50 text-rose-800 border border-rose-300 whitespace-nowrap">
                          ✖ ODRZUCONO
                        </span>
                      }
                    </div>

                    <div
                      [class]="
                        clickedPacket.signatureValid && clickedPacket.mtlsValid && clickedPacket.nonceUnique
                          ? 'rounded-md bg-emerald-50/70 border border-emerald-200 px-2.5 py-2 text-[11px]'
                          : 'rounded-md bg-rose-50/80 border border-rose-200 px-2.5 py-2 text-[11px]'
                      "
                    >
                      <div
                        [class]="
                          clickedPacket.signatureValid && clickedPacket.mtlsValid && clickedPacket.nonceUnique
                            ? 'font-mono font-bold text-emerald-900'
                            : 'font-mono font-bold text-rose-900'
                        "
                      >
                        {{ clickedPacket.verdictLabel }}
                      </div>
                      <p class="text-slate-700 mt-0.5 leading-snug">
                        {{ clickedPacket.verdictDetail }}
                      </p>
                    </div>

                    <div class="space-y-1.5 text-[11px] font-mono text-slate-600">
                      <div class="flex items-baseline justify-between gap-2">
                        <span class="text-slate-400 shrink-0">Algorytm / Podpis:</span>
                        <span class="text-slate-900 truncate text-right" [title]="clickedPacket.signaturePreview">
                          {{ clickedPacket.algorithm }} · {{ clickedPacket.signaturePreview }}
                        </span>
                      </div>
                      <div class="flex items-baseline justify-between gap-2">
                        <span class="text-slate-400 shrink-0">Nonce pakietu:</span>
                        <span class="text-slate-900 text-right">
                          {{ clickedPacket.nonce }}
                          <span
                            [class]="
                              clickedPacket.nonceUnique
                                ? 'ml-1 text-emerald-700 font-semibold'
                                : 'ml-1 text-rose-700 font-semibold'
                            "
                          >
                            ({{ clickedPacket.nonceUnique ? 'Unikalny' : 'Replay!' }})
                          </span>
                        </span>
                      </div>
                      <div class="flex items-baseline justify-between gap-2">
                        <span class="text-slate-400 shrink-0">Czas pakietu:</span>
                        <span class="text-slate-900 text-right tabular-nums">{{ clickedPacket.timestamp }}</span>
                      </div>
                      <div class="flex items-baseline justify-between gap-2">
                        <span class="text-slate-400 shrink-0">mTLS X.509:</span>
                        <span class="text-right">
                          <span
                            [class]="
                              clickedPacket.mtlsValid
                                ? 'text-emerald-700 font-semibold'
                                : 'text-rose-700 font-semibold'
                            "
                          >
                            {{ clickedPacket.mtlsValid ? 'Zaufany' : 'Odrzucony' }}
                          </span>
                          <span class="text-slate-500 ml-1">({{ clickedSt.mtlsCertSerial }})</span>
                        </span>
                      </div>
                      <div class="flex items-baseline justify-between gap-2">
                        <span class="text-slate-400 shrink-0">SHA-256 / WORM:</span>
                        <span class="text-slate-900 truncate text-right" [title]="clickedPacket.payloadHash">
                          {{ clickedPacket.payloadHash.slice(0, 22) }}…
                          @if (clickedPacket.wormLogId !== null) {
                            <span class="ml-1 text-sky-700 font-semibold">· #{{ clickedPacket.wormLogId }}</span>
                          }
                        </span>
                      </div>
                    </div>

                    <div class="pt-1 flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        (click)="openSimulatorForStation(clickedSt)"
                        class="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-[11px] font-semibold text-white bg-sky-700 hover:bg-sky-800 rounded-md transition-colors cursor-pointer"
                      >
                        <mat-icon class="!text-xs !w-3.5 !h-3.5 leading-none">security</mat-icon>
                        <span>Weryfikuj w Symulatorze</span>
                      </button>
                      <button
                        type="button"
                        (click)="openWormAudit()"
                        class="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-[11px] font-semibold text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-md transition-colors cursor-pointer"
                      >
                        <mat-icon class="!text-xs !w-3.5 !h-3.5 leading-none">receipt_long</mat-icon>
                        <span>Zobacz w Logu WORM</span>
                      </button>
                    </div>
                  </div>
                </div>
              </section>
            } @else {
              <div
                data-testid="map-click-prompt"
                class="mt-3 rounded-lg border border-dashed border-slate-300 bg-slate-50/70 px-3.5 py-2.5 flex items-center gap-2 text-xs text-slate-600"
              >
                <mat-icon class="!text-base !w-4 !h-4 leading-none text-sky-700 shrink-0">touch_app</mat-icon>
                <span>
                  Kliknij dowolny punkt stacji na mapie powyżej, aby otworzyć kartę z aktualnymi odczytami czujników i statusem integralności podpisu ostatniego pakietu.
                </span>
              </div>
            }

            <!-- Air Quality Color Legend + TimescaleDB Query Metadata Strip -->
            <div class="mt-3 pt-3 border-t border-slate-200 space-y-2.5">
              <div class="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[11px] font-mono text-slate-700">
                <span class="font-semibold text-slate-500">Kodowanie AQI:</span>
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

              <div class="bg-slate-50 border border-slate-200 rounded-lg px-3 py-2 text-[11px] font-mono text-slate-600 flex flex-col gap-1">
                <div class="flex flex-wrap items-center justify-between gap-2">
                  <span class="font-semibold text-slate-800">
                    Źródło danych: {{ store.timescaledbMeta().engine }}
                  </span>
                  <span class="tabular-nums text-slate-500">
                    Wiersze: {{ store.timescaledbMeta().rowCount }} · Czas zapytania: {{ store.timescaledbMeta().queryTimeMs }} ms · {{ store.timescaledbMeta().spatialIndex }}
                  </span>
                </div>
                <div class="text-slate-500 truncate" [title]="store.timescaledbMeta().sqlPreview">
                  SQL: {{ store.timescaledbMeta().sqlPreview }}
                </div>
              </div>
            </div>
          </div>

          <!-- High-Density Station Telemetry Table -->
          <div class="bg-white border border-slate-200 rounded-xl overflow-hidden">
            <div class="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
              <h2 class="text-base font-semibold text-slate-900">
                Rejestr Węzłów Pomiarowych ({{ store.filteredStations().length }})
              </h2>
              <span class="text-xs font-mono text-slate-500">
                Jednostki: PM2.5 / PM10 [µg/m³] · Korelacja r względem Ustki
              </span>
            </div>

            @if (store.filteredStations().length === 0) {
              <div class="p-8 text-center">
                <p class="text-sm text-slate-600">
                  Brak stacji spełniających wybrane kryteria filtrowania.
                </p>
                <button
                  type="button"
                  (click)="resetFilters()"
                  class="mt-3 inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-sky-700 bg-sky-50 hover:bg-sky-100 rounded-lg cursor-pointer"
                >
                  <mat-icon class="!text-sm !w-4 !h-4">restart_alt</mat-icon>
                  <span>Przywróć wszystkie stacje</span>
                </button>
              </div>
            } @else {
              <div class="overflow-x-auto">
                <table class="w-full text-left border-collapse">
                  <thead>
                    <tr class="border-b border-slate-200 bg-slate-50 text-[11px] font-mono text-slate-500">
                      <th class="py-2.5 px-4 font-semibold">Węzeł / Region</th>
                      <th class="py-2.5 px-3 font-semibold">Źródło</th>
                      <th class="py-2.5 px-3 font-semibold text-right">PM2.5</th>
                      <th class="py-2.5 px-3 font-semibold text-right">PM10</th>
                      <th class="py-2.5 px-3 font-semibold text-right">AQI</th>
                      <th class="py-2.5 px-3 font-semibold text-right">Korelacja r</th>
                      <th class="py-2.5 px-4 font-semibold">Status Zero Trust</th>
                    </tr>
                  </thead>
                  <tbody class="divide-y divide-slate-200 text-xs">
                    @for (st of store.filteredStations(); track st.stationCode) {
                      @let rowStyle = getStationStyle(st);
                      <tr
                        (click)="onSelectStationFromTable(st)"
                        [class]="
                          store.selectedStationCode() === st.stationCode
                            ? 'bg-sky-50/70 cursor-pointer transition-colors'
                            : 'hover:bg-slate-50 cursor-pointer transition-colors'
                        "
                      >
                        <td class="py-3 px-4">
                          <div class="font-mono font-semibold text-slate-900 flex items-center gap-1.5">
                            <span
                              class="inline-block w-2 h-2 rounded-full shrink-0"
                              [style.background-color]="rowStyle.hexColor"
                            ></span>
                            <span>{{ st.stationCode }}</span>
                          </div>
                          <div class="text-slate-500 truncate max-w-[220px]">
                            {{ st.region }} · {{ st.name }}
                          </div>
                        </td>
                        <td class="py-3 px-3 font-mono text-slate-600 whitespace-nowrap">
                          @if (st.source === 'own') {
                            <span>Edge Własny</span>
                          } @else if (st.source === 'gios') {
                            <span>GIOŚ API</span>
                          } @else {
                            <span>Airly API</span>
                          }
                        </td>
                        <td class="py-3 px-3 text-right font-mono tabular-nums font-semibold text-slate-900">
                          {{ st.latestData.pm25.toFixed(1) }}
                        </td>
                        <td class="py-3 px-3 text-right font-mono tabular-nums text-slate-700">
                          {{ st.latestData.pm10.toFixed(1) }}
                        </td>
                        <td class="py-3 px-3 text-right font-mono tabular-nums">
                          <span class="font-semibold" [style.color]="rowStyle.textColorHex">{{ st.aqi }}</span>
                          <span class="text-slate-500"> · {{ st.aqiCategory }}</span>
                        </td>
                        <td class="py-3 px-3 text-right font-mono tabular-nums text-slate-700">
                          {{ st.spatialCorrelationToUstka.toFixed(3) }}
                        </td>
                        <td class="py-3 px-4 font-mono whitespace-nowrap">
                          @if (st.signatureStatus === 'verified') {
                            <span class="text-emerald-700 font-medium">● Ed25519 + mTLS OK</span>
                          } @else if (st.signatureStatus === 'external_api') {
                            <span class="text-sky-700 font-medium">◆ Ingest TLS (API)</span>
                          } @else {
                            <span class="text-rose-700 font-semibold">✖ Naruszenie podpisu</span>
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
        <aside class="xl:col-span-5 bg-white border border-slate-200 rounded-xl p-6 space-y-6">
          @let sel = store.selectedStation();
          @let selStyle = getStationStyle(sel);
          <div class="pb-4 border-b border-slate-200">
            <div class="flex items-center justify-between text-xs font-mono text-slate-500">
              <span>{{ sel.region }} · {{ sel.location.lat.toFixed(4) }}°N, {{ sel.location.lon.toFixed(4) }}°E</span>
              <span>Wysokość: {{ sel.altitudeM }} m n.p.m.</span>
            </div>
            <div class="mt-1.5 flex items-start justify-between gap-3">
              <h2 class="text-lg font-bold text-slate-900">{{ sel.name }}</h2>
              <span
                class="px-2.5 py-1 rounded-md text-xs font-mono font-bold text-white shrink-0 tabular-nums"
                [style.background-color]="selStyle.hexColor"
              >
                AQI {{ sel.aqi }} · {{ sel.aqiCategory }}
              </span>
            </div>
            <p class="text-xs font-mono text-slate-600 mt-1">
              Kod węzła: <strong class="text-slate-900">{{ sel.stationCode }}</strong> ·
              Odległość od tła Ustki: <strong class="text-slate-900">{{ sel.distanceToUstkaKm }} km</strong>
            </p>
          </div>

          <!-- Zero Trust Cryptographic Identity & Last Packet Box -->
          @let selPacket = store.getStationLastPacketIntegrity(sel);
          <div class="bg-slate-50 border border-slate-200 rounded-lg p-4 space-y-2.5">
            <div class="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span class="font-semibold text-slate-800">Tożsamość Kryptograficzna Węzła</span>
              @if (sel.signatureStatus === 'verified') {
                <span class="font-mono font-semibold text-emerald-700 whitespace-nowrap">● Zweryfikowano Ed25519</span>
              } @else if (sel.signatureStatus === 'external_api') {
                <span class="font-mono font-semibold text-sky-700 whitespace-nowrap">◆ Zewnętrzne API Referencyjne</span>
              } @else {
                <span class="font-mono font-semibold text-rose-700 whitespace-nowrap">✖ Alert Spoofingu Poziomu 2</span>
              }
            </div>
            <div class="text-xs font-mono text-slate-600 space-y-1 break-all">
              <div>
                <span class="text-slate-400">Temat MQTT: </span>
                <span class="text-slate-800">{{ sel.mqttTopic }}</span>
              </div>
              <div>
                <span class="text-slate-400">Klucz publiczny Ed25519: </span>
                <span class="text-slate-800">{{ sel.publicKeyHex.slice(0, 36) }}…</span>
              </div>
              <div>
                <span class="text-slate-400">Certyfikat mTLS X.509: </span>
                <span class="text-slate-800">{{ sel.mtlsCertSerial }} (ważny do {{ sel.mtlsCertValidUntil.slice(0, 10) }})</span>
              </div>
            </div>

            <div class="pt-2.5 mt-2 border-t border-slate-200 space-y-1.5">
              <div class="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
                <span class="font-semibold text-slate-700">Ostatni pakiet:</span>
                <span
                  [class]="
                    selPacket.signatureValid && selPacket.mtlsValid && selPacket.nonceUnique
                      ? 'text-emerald-700 font-bold'
                      : 'text-rose-700 font-bold'
                  "
                >
                  {{ selPacket.verdictLabel }}
                </span>
              </div>
              <div class="grid grid-cols-2 gap-2 text-[11px] font-mono text-slate-600">
                <div class="truncate">
                  <span class="text-slate-400">Nonce: </span>
                  <span class="text-slate-800">{{ selPacket.nonce }}</span>
                </div>
                <div class="truncate">
                  <span class="text-slate-400">Algorytm: </span>
                  <span class="text-slate-800">{{ selPacket.algorithm }}</span>
                </div>
                <div class="col-span-2 truncate" [title]="selPacket.signaturePreview">
                  <span class="text-slate-400">Podpis: </span>
                  <span class="text-slate-800">{{ selPacket.signaturePreview }}</span>
                </div>
              </div>
            </div>
          </div>

          <!-- Sensor Readings Grid (Tabular Numerals + Scientific Units) -->
          <div>
            <h3 class="text-xs font-semibold text-slate-500 mb-3">
              Ostatni zweryfikowany wektor pomiarowy ({{ sel.lastUpdated }})
            </h3>
            <div class="grid grid-cols-2 sm:grid-cols-3 gap-3">
              <div class="border border-slate-200 rounded-lg p-3">
                <div class="text-xs text-slate-500">Pył zawieszony PM2.5</div>
                <div class="mt-1 flex items-baseline">
                  <span class="text-xl font-bold font-mono tabular-nums text-slate-900">
                    {{ sel.latestData.pm25.toFixed(1) }}
                  </span>
                  <span class="text-xs font-mono text-slate-400 ml-1.5">µg/m³</span>
                </div>
              </div>

              <div class="border border-slate-200 rounded-lg p-3">
                <div class="text-xs text-slate-500">Pył zawieszony PM10</div>
                <div class="mt-1 flex items-baseline">
                  <span class="text-xl font-bold font-mono tabular-nums text-slate-900">
                    {{ sel.latestData.pm10.toFixed(1) }}
                  </span>
                  <span class="text-xs font-mono text-slate-400 ml-1.5">µg/m³</span>
                </div>
              </div>

              <div class="border border-slate-200 rounded-lg p-3">
                <div class="text-xs text-slate-500">Dwutlenek azotu NO₂</div>
                <div class="mt-1 flex items-baseline">
                  <span class="text-xl font-bold font-mono tabular-nums text-slate-900">
                    {{ sel.latestData.no2.toFixed(1) }}
                  </span>
                  <span class="text-xs font-mono text-slate-400 ml-1.5">ppb</span>
                </div>
              </div>

              <div class="border border-slate-200 rounded-lg p-3">
                <div class="text-xs text-slate-500">Ozon troposferyczny O₃</div>
                <div class="mt-1 flex items-baseline">
                  <span class="text-xl font-bold font-mono tabular-nums text-slate-900">
                    {{ sel.latestData.o3.toFixed(1) }}
                  </span>
                  <span class="text-xs font-mono text-slate-400 ml-1.5">ppb</span>
                </div>
              </div>

              <div class="border border-slate-200 rounded-lg p-3">
                <div class="text-xs text-slate-500">Dwutlenek siarki SO₂</div>
                <div class="mt-1 flex items-baseline">
                  <span class="text-xl font-bold font-mono tabular-nums text-slate-900">
                    {{ sel.latestData.so2.toFixed(1) }}
                  </span>
                  <span class="text-xs font-mono text-slate-400 ml-1.5">ppb</span>
                </div>
              </div>

              <div class="border border-slate-200 rounded-lg p-3">
                <div class="text-xs text-slate-500">Tlenek węgla CO</div>
                <div class="mt-1 flex items-baseline">
                  <span class="text-xl font-bold font-mono tabular-nums text-slate-900">
                    {{ sel.latestData.co.toFixed(2) }}
                  </span>
                  <span class="text-xs font-mono text-slate-400 ml-1.5">ppm</span>
                </div>
              </div>
            </div>

            <div class="mt-3 pt-3 border-t border-slate-200 flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-slate-600">
              <span>Temp: {{ sel.latestData.temp.toFixed(1) }} °C</span>
              <span>·</span>
              <span>Wilgotność: {{ sel.latestData.hum }} %</span>
              <span>·</span>
              <span>Wiatr: {{ sel.latestData.wind_speed.toFixed(1) }} m/s ({{ sel.latestData.wind_dir }}°)</span>
            </div>
          </div>

          <!-- Dual-Curve SVG Chart: Selected Station PM2.5 vs. Ustka Coastal Background -->
          <div class="pt-4 border-t border-slate-200">
            <div class="flex items-center justify-between text-xs mb-2">
              <span class="font-semibold text-slate-800">
                Porównanie profilu PM2.5 z tłem nadmorskim Ustki (ostatnie 8 cykli)
              </span>
              <span class="font-mono text-slate-500">
                r = {{ sel.spatialCorrelationToUstka.toFixed(3) }}
              </span>
            </div>

            <svg
              viewBox="0 0 360 120"
              class="w-full h-28 bg-slate-50 border border-slate-200 rounded-lg p-2"
              role="img"
              aria-label="Wykres porównawczy PM2.5 wybranej stacji względem tła nadmorskiego w Ustce"
            >
              <line x1="20" y1="20" x2="340" y2="20" stroke="#e2e8f0" stroke-width="1" />
              <line x1="20" y1="60" x2="340" y2="60" stroke="#e2e8f0" stroke-width="1" />
              <line x1="20" y1="100" x2="340" y2="100" stroke="#e2e8f0" stroke-width="1" />

              <!-- Ustka Baseline Dashed Line -->
              <polyline
                fill="none"
                stroke="#64748b"
                stroke-width="1.75"
                stroke-dasharray="4 3"
                [attr.points]="ustkaSvgPoints()"
              />

              <!-- Selected Station Solid Line -->
              <polyline
                fill="none"
                stroke="#0284c7"
                stroke-width="2.5"
                [attr.points]="selectedStationSvgPoints()"
              />
            </svg>
            <div class="mt-2 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-500">
              <span>Linia ciągła (niebieska): {{ sel.stationCode }}</span>
              <span>Linia przerywana: Tło Ustka (aq-ustka-001)</span>
            </div>
          </div>
        </aside>
      </div>
    </div>
  `,
})
export class DashboardView implements OnInit {
  readonly store = inject(TelemetryStore);
  readonly mapsLoader = inject(GoogleMapsLoader);
  private readonly platformId = inject(PLATFORM_ID);

  readonly googleMapRef = viewChild(GoogleMap);
  readonly infoWindowRef = viewChild(MapInfoWindow);

  readonly mapViewMode = signal<'google' | 'svg'>('google');
  readonly showCorrelationLines = signal<boolean>(true);
  readonly activeInfoStationCode = signal<string | null>(null);
  readonly clickedMapStationCode = signal<string | null>(null);

  private mapInstance: google.maps.Map | null = null;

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

  ngOnInit(): void {
    if (isPlatformBrowser(this.platformId)) {
      void this.mapsLoader.ensureLoaded();
      void this.store.loadStationsFromTimescaleDb(false);
    }
  }

  getStationStyle(station: StationNode): AqiMapVisualStyle {
    return getAqiMapVisualStyle(station.aqi, station.signatureStatus);
  }

  onGoogleMapInitialized(map: google.maps.Map): void {
    this.mapInstance = map;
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
    this.mapViewMode.set(mode);
    if (mode === 'google' && isPlatformBrowser(this.platformId)) {
      void this.mapsLoader.ensureLoaded();
    }
  }

  toggleCorrelationLines(): void {
    this.showCorrelationLines.update((v) => !v);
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
}

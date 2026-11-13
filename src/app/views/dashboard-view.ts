import { ChangeDetectionStrategy, Component, computed, inject } from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { TelemetryStore } from '../core/telemetry-store';
import { PomeranianRegion, StationSource } from '../core/zero-trust-engine';

@Component({
  selector: 'app-dashboard-view',
  imports: [MatIconModule],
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

      <!-- Main Split Workspace: Left (Spatial Map + Station Table) / Right (Selected Station Cryptographic & Telemetry Inspector) -->
      <div class="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <!-- Left 7 Columns: Pomeranian Spatial Telemetry Map + Station Table -->
        <div class="xl:col-span-7 space-y-6">
          <!-- Pomeranian Zero Trust Spatial Topology Map -->
          <div class="bg-white border border-slate-200 rounded-xl p-5">
            <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 pb-4 border-b border-slate-200">
              <div>
                <h2 class="text-base font-semibold text-slate-900">
                  Topologia Przestrzenna Pomorza (Poziom 1: Tło Nadmorskie Ustka vs. Aglomeracje)
                </h2>
                <p class="text-xs text-slate-500 mt-0.5">
                  Kliknij węzeł na schemacie, aby zbadać certyfikat mTLS, podpis Ed25519 oraz korelację Pearsona z Ustką.
                </p>
              </div>
              <span class="text-xs font-mono text-slate-500 whitespace-nowrap">
                Wiatr dominujący: 275° WNW (napływ bałtycki)
              </span>
            </div>

            <!-- Interactive SVG Map of Pomeranian Corridor (Ustka -> Słupsk -> Trójmiasto) -->
            <div class="mt-4 bg-slate-900 rounded-lg p-4 text-slate-100 relative overflow-hidden">
              <svg
                viewBox="0 0 760 280"
                class="w-full h-60 select-none"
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
                <!-- Ustka to Słupsk (165, 195) -->
                <line
                  x1="140"
                  y1="102"
                  x2="165"
                  y2="195"
                  stroke="#38bdf8"
                  stroke-width="1.5"
                  stroke-dasharray="5 3"
                />
                <text x="68" y="158" fill="#94a3b8" font-size="10" font-family="JetBrains Mono, monospace">
                  r=0.78 (17.8 km)
                </text>

                <!-- Ustka to Gdynia (555, 108) -->
                <line
                  x1="140"
                  y1="102"
                  x2="555"
                  y2="108"
                  stroke="#34d399"
                  stroke-width="1.5"
                  stroke-dasharray="5 3"
                />
                <text x="310" y="96" fill="#6ee7b7" font-size="10" font-family="JetBrains Mono, monospace">
                  Pas nadmorski r=0.94 (112 km)
                </text>

                <!-- Ustka to Gdańsk (625, 210) -->
                <line
                  x1="140"
                  y1="102"
                  x2="625"
                  y2="210"
                  stroke="#f59e0b"
                  stroke-width="1.5"
                  stroke-dasharray="4 4"
                />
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

                <!-- Station Nodes on Map -->
                @for (node of mapCoordinates(); track node.station.stationCode) {
                  <g
                    class="cursor-pointer"
                    (click)="store.selectStation(node.station.stationCode)"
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
                      [attr.fill]="
                        node.station.signatureStatus === 'tampered'
                          ? '#ef4444'
                          : node.station.source === 'own'
                          ? '#0284c7'
                          : '#64748b'
                      "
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
                      {{ node.station.stationCode }} ({{ node.station.latestData.pm25.toFixed(1) }})
                    </text>
                  </g>
                }
              </svg>

              <div class="mt-2 pt-2 border-t border-slate-800 flex flex-wrap items-center justify-between gap-3 text-xs font-mono text-slate-300">
                <span>● Niebieski: Węzeł własny Edge (Ed25519 + mTLS)</span>
                <span>● Szary: Stacja referencyjna (GIOŚ / Airly API)</span>
                <span>● Czerwony: Wykryto naruszenie podpisu / Spoofing</span>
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
                      <tr
                        (click)="store.selectStation(st.stationCode)"
                        [class]="
                          store.selectedStationCode() === st.stationCode
                            ? 'bg-sky-50/70 cursor-pointer transition-colors'
                            : 'hover:bg-slate-50 cursor-pointer transition-colors'
                        "
                      >
                        <td class="py-3 px-4">
                          <div class="font-mono font-semibold text-slate-900">{{ st.stationCode }}</div>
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
                          <span class="font-semibold text-slate-900">{{ st.aqi }}</span>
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
          <div class="pb-4 border-b border-slate-200">
            <div class="flex items-center justify-between text-xs font-mono text-slate-500">
              <span>{{ sel.region }} · {{ sel.location.lat.toFixed(4) }}°N, {{ sel.location.lon.toFixed(4) }}°E</span>
              <span>Wysokość: {{ sel.altitudeM }} m n.p.m.</span>
            </div>
            <h2 class="text-lg font-bold text-slate-900 mt-1">{{ sel.name }}</h2>
            <p class="text-xs font-mono text-slate-600 mt-1">
              Kod węzła: <strong class="text-slate-900">{{ sel.stationCode }}</strong> ·
              Odległość od tła Ustki: <strong class="text-slate-900">{{ sel.distanceToUstkaKm }} km</strong>
            </p>
          </div>

          <!-- Zero Trust Cryptographic Identity Box -->
          <div class="bg-slate-50 border border-slate-200 rounded-lg p-4 space-y-2.5">
            <div class="flex items-center justify-between text-xs">
              <span class="font-semibold text-slate-800">Tożsamość Kryptograficzna Węzła (Warstwa 2 i 3)</span>
              @if (sel.signatureStatus === 'verified') {
                <span class="font-mono font-semibold text-emerald-700">● Zweryfikowano Ed25519</span>
              } @else if (sel.signatureStatus === 'external_api') {
                <span class="font-mono font-semibold text-sky-700">◆ Zewnętrzne API Referencyjne</span>
              } @else {
                <span class="font-mono font-semibold text-rose-700">✖ Alert Spoofingu Poziomu 2</span>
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
            <div class="mt-2 flex items-center justify-between text-[11px] font-mono text-slate-500">
              <span>Linia ciągła (niebieska): {{ sel.stationCode }}</span>
              <span>Linia przerywana: Tło Ustka (aq-ustka-001)</span>
            </div>
          </div>
        </aside>
      </div>
    </div>
  `,
})
export class DashboardView {
  readonly store = inject(TelemetryStore);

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

  readonly mapCoordinates = computed(() => {
    const stations = this.store.stations();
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
      ...(layoutMap[station.stationCode] ?? { x: 380, y: 150, labelDx: 10, labelDy: 4 }),
    }));
  });

  readonly selectedStationSvgPoints = computed(() => {
    return this.buildSparklinePoints(this.store.selectedStation().historyPm25);
  });

  readonly ustkaSvgPoints = computed(() => {
    return this.buildSparklinePoints(this.store.ustkaBaselineStation().historyPm25);
  });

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
    const sel = this.store.selectedStation();
    this.store.simulatorStationCode.set(sel.stationCode);
    this.store.simulatorPm25.set(sel.latestData.pm25);
    this.store.simulatorPm10.set(sel.latestData.pm10);
    this.store.setActiveTab('simulator');
  }
}

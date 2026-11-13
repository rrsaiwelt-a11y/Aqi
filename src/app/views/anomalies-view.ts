import { isPlatformBrowser } from '@angular/common';
import {
  AfterViewInit,
  ChangeDetectionStrategy,
  Component,
  ElementRef,
  OnDestroy,
  PLATFORM_ID,
  ViewChild,
  computed,
  effect,
  inject,
  signal,
} from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import * as React from 'react';
import { createRoot, Root } from 'react-dom/client';
import { Cell, Pie, PieChart, Tooltip } from 'recharts';
import { TelemetryStore } from '../core/telemetry-store';
import {
  AnomalyType,
  AnomalyTypeStatSlice,
  computeAnomalyWeeklySummary,
  filterAnomalies,
} from '../core/zero-trust-engine';

@Component({
  selector: 'app-anomalies-view',
  imports: [MatIconModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="space-y-8">
      <!-- Header -->
      <section class="bg-white border border-slate-200 rounded-xl p-6">
        <div class="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div>
            <p class="text-xs font-mono text-slate-500">
              Warstwa 6 · Dwupoziomowa Detekcja Anomalii (Tło Nadmorskie Ustka vs. Aglomeracje + Walidacja Spoofingu)
            </p>
            <h1 class="text-xl font-bold text-slate-900 mt-1">
              Korelacje Przestrzenne (Poziom 1) oraz Incydenty Czujników i Spoofingu (Poziom 2)
            </h1>
          </div>
          <div class="flex items-center gap-1 p-1 bg-slate-100 rounded-lg" role="group" aria-label="Filtr poziomu anomalii">
            <button
              type="button"
              (click)="setLevelFilter('ALL')"
              [class]="
                levelFilter() === 'ALL' && typeFilter() === 'ALL'
                  ? 'px-3 py-1.5 text-xs font-semibold rounded-md bg-white text-slate-900 shadow-xs cursor-pointer whitespace-nowrap shrink-0'
                  : 'px-3 py-1.5 text-xs font-medium rounded-md text-slate-600 hover:text-slate-900 cursor-pointer whitespace-nowrap shrink-0'
              "
            >
              Wszystkie ({{ store.anomalies().length }})
            </button>
            <button
              type="button"
              (click)="setLevelFilter(1)"
              [class]="
                levelFilter() === 1
                  ? 'px-3 py-1.5 text-xs font-semibold rounded-md bg-white text-slate-900 shadow-xs cursor-pointer whitespace-nowrap shrink-0'
                  : 'px-3 py-1.5 text-xs font-medium rounded-md text-slate-600 hover:text-slate-900 cursor-pointer whitespace-nowrap shrink-0'
              "
            >
              Poziom 1: Przestrzenne
            </button>
            <button
              type="button"
              (click)="setLevelFilter(2)"
              [class]="
                levelFilter() === 2
                  ? 'px-3 py-1.5 text-xs font-semibold rounded-md bg-white text-slate-900 shadow-xs cursor-pointer whitespace-nowrap shrink-0'
                  : 'px-3 py-1.5 text-xs font-medium rounded-md text-slate-600 hover:text-slate-900 cursor-pointer whitespace-nowrap shrink-0'
              "
            >
              Poziom 2: Spoofing / Dryft
            </button>
          </div>
        </div>
      </section>

      <!-- 7-Day Statistical Summary & Recharts PieChart Section -->
      @let summary = weeklySummary();
      <section class="bg-white border border-slate-200 rounded-xl p-6 space-y-6">
        <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 pb-4 border-b border-slate-200">
          <div>
            <h2 class="text-base font-semibold text-slate-900">
              Podsumowanie Statystyczne Wykrytych Anomalii — Wykres Kołowy Recharts (Ostatni Tydzień)
            </h2>
            <p class="text-xs text-slate-500 mt-0.5">
              Rozkład typów anomalii (Spoofing vs. Awaria Czujnika vs. Anomalia Przestrzenna) z ostatnich 7 dni wyrenderowany przy użyciu biblioteki Recharts. Kliknij wycinek wykresu lub wiersz kategorii, aby przefiltrować listę incydentów.
            </p>
          </div>
          <span class="text-xs font-mono text-slate-500 whitespace-nowrap">
            Okno analityczne: {{ summary.windowLabel }}
          </span>
        </div>

        <!-- Top 4 KPI Summary Strip -->
        <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <div class="border border-slate-200 rounded-lg p-4 bg-slate-50/60">
            <div class="text-xs text-slate-500 font-medium">Łączna liczba incydentów (7 dni)</div>
            <div class="mt-1.5 flex items-baseline gap-2">
              <span class="text-2xl font-bold font-mono tabular-nums text-slate-900">{{ summary.totalCount }}</span>
              <span class="text-xs font-mono text-slate-500">zdarzeń</span>
            </div>
            <p class="mt-1 text-xs font-mono text-slate-600 tabular-nums">
              Aktywne: {{ summary.unresolvedCount }} · Rozwiązane: {{ summary.resolvedCount }}
            </p>
          </div>

          <div class="border border-slate-200 rounded-lg p-4 bg-slate-50/60">
            <div class="text-xs text-slate-500 font-medium">Relacja Spoofing vs. Awaria Czujnika</div>
            <div class="mt-1.5 flex items-baseline gap-2">
              <span class="text-2xl font-bold font-mono tabular-nums text-slate-900">{{ summary.spoofingVsFaultLabel }}</span>
              <span class="text-xs font-mono text-slate-500">Poziom 2</span>
            </div>
            <p class="mt-1 text-xs font-mono text-slate-600 tabular-nums">
              ✖ {{ summary.spoofingCount }} spoofing · ▲ {{ summary.sensorFaultCount }} awarie sensora
            </p>
          </div>

          <div class="border border-slate-200 rounded-lg p-4 bg-slate-50/60">
            <div class="text-xs text-slate-500 font-medium">Anomalie Przestrzenne (Poziom 1)</div>
            <div class="mt-1.5 flex items-baseline gap-2">
              <span class="text-2xl font-bold font-mono tabular-nums text-slate-900">{{ summary.physicalCount }}</span>
              <span class="text-xs font-mono text-slate-500">epizodów</span>
            </div>
            <p class="mt-1 text-xs font-mono text-slate-600 tabular-nums">
              Gradient względem tła nadmorskiego w Ustce
            </p>
          </div>

          <div class="border border-slate-200 rounded-lg p-4 bg-slate-50/60">
            <div class="text-xs text-slate-500 font-medium">Średni Wskaźnik Anomalii (Score)</div>
            <div class="mt-1.5 flex items-baseline gap-2">
              <span class="text-2xl font-bold font-mono tabular-nums text-slate-900">{{ summary.meanScore.toFixed(3) }}</span>
              <span class="text-xs font-mono text-slate-500">w skali [0–1]</span>
            </div>
            <p class="mt-1 text-xs font-mono text-slate-600 tabular-nums">
              Próg alarmowy Poziomu 2: score ≥ 0.800
            </p>
          </div>
        </div>

        <!-- Split Grid: Left (Recharts PieChart Mount + Interactive Legend) / Right (Statistical Category Breakdown Table) -->
        <div class="grid grid-cols-1 lg:grid-cols-12 gap-6 items-center pt-2">
          <!-- Left 5 Columns: Recharts PieChart Container -->
          <div class="lg:col-span-5 flex flex-col sm:flex-row lg:flex-col xl:flex-row items-center justify-center gap-5 p-4 bg-slate-50/60 border border-slate-200 rounded-lg">
            <div class="relative shrink-0 flex items-center justify-center min-w-[230px] min-h-[220px]">
              <div
                #rechartsPieHost
                data-testid="recharts-anomaly-pie"
                aria-label="Wykres kołowy Recharts przedstawiający rozkład typów anomalii w ostatnim tygodniu"
                class="flex items-center justify-center"
              ></div>
              <!-- Center KPI overlay inside the Recharts donut/pie hub -->
              <div class="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                <span class="text-base font-bold font-mono tabular-nums text-slate-900 leading-none">
                  {{ summary.totalCount }}
                </span>
                <span class="text-[10px] font-mono text-slate-500 mt-0.5">7 DNI</span>
              </div>
            </div>

            <!-- Interactive Legend next to Recharts PieChart -->
            <div class="space-y-2.5 text-xs w-full">
              <div class="font-semibold text-slate-800">Rozkład typów (Recharts):</div>
              @for (slice of summary.slices; track slice.type) {
                <button
                  type="button"
                  (click)="toggleTypeFilter(slice.type)"
                  [class]="
                    typeFilter() === slice.type
                      ? 'w-full flex items-center justify-between gap-2 p-2 rounded-md bg-white border border-slate-300 shadow-2xs text-left cursor-pointer'
                      : 'w-full flex items-center justify-between gap-2 p-2 rounded-md hover:bg-white/80 border border-transparent text-left cursor-pointer'
                  "
                >
                  <span class="flex items-center gap-2 font-medium text-slate-800">
                    <span
                      class="w-3 h-3 rounded-xs shrink-0"
                      [style.backgroundColor]="slice.colorHex"
                    ></span>
                    <span>{{ slice.glyph }} {{ slice.shortLabel }}</span>
                  </span>
                  <span class="font-mono tabular-nums font-semibold text-slate-900 whitespace-nowrap">
                    {{ slice.count }} ({{ slice.percentage.toFixed(1) }}%)
                  </span>
                </button>
              }
              @if (typeFilter() !== 'ALL') {
                <button
                  type="button"
                  (click)="setTypeFilter('ALL')"
                  class="inline-flex items-center gap-1 text-xs font-semibold text-sky-700 hover:text-sky-900 pt-1 cursor-pointer"
                >
                  <mat-icon class="!text-sm !w-4 !h-4">filter_alt_off</mat-icon>
                  <span>Pokaż wszystkie kategorie</span>
                </button>
              }
            </div>
          </div>

          <!-- Right 7 Columns: Statistical Breakdown Table by Anomaly Category -->
          <div class="lg:col-span-7 border border-slate-200 rounded-lg overflow-hidden">
            <table class="w-full text-left border-collapse">
              <thead>
                <tr class="border-b border-slate-200 bg-slate-50 text-[11px] font-mono text-slate-500">
                  <th class="py-2.5 px-4 font-semibold">Kategoria Anomalii (7 dni)</th>
                  <th class="py-2.5 px-3 font-semibold">Poziom</th>
                  <th class="py-2.5 px-3 font-semibold text-right">Zdarzenia</th>
                  <th class="py-2.5 px-3 font-semibold text-right">Udział [%]</th>
                  <th class="py-2.5 px-3 font-semibold text-right">Śr. Score</th>
                  <th class="py-2.5 px-4 font-semibold text-right">Nierozwiązane</th>
                </tr>
              </thead>
              <tbody class="divide-y divide-slate-200 text-xs">
                @for (slice of summary.slices; track slice.type) {
                  <tr
                    (click)="toggleTypeFilter(slice.type)"
                    [class]="
                      typeFilter() === slice.type
                        ? 'bg-sky-50/70 cursor-pointer transition-colors'
                        : 'hover:bg-slate-50 cursor-pointer transition-colors'
                    "
                  >
                    <td class="py-3 px-4">
                      <div class="flex items-center gap-2 font-semibold text-slate-900">
                        <span
                          class="w-2.5 h-2.5 rounded-xs shrink-0"
                          [style.backgroundColor]="slice.colorHex"
                        ></span>
                        <span>{{ slice.glyph }} {{ slice.label }}</span>
                      </div>
                    </td>
                    <td class="py-3 px-3 font-mono text-slate-600 whitespace-nowrap">
                      Poziom {{ slice.level }}
                    </td>
                    <td class="py-3 px-3 text-right font-mono tabular-nums font-bold text-slate-900">
                      {{ slice.count }}
                    </td>
                    <td class="py-3 px-3 text-right font-mono tabular-nums text-slate-700">
                      {{ slice.percentage.toFixed(1) }} %
                    </td>
                    <td class="py-3 px-3 text-right font-mono tabular-nums text-slate-700">
                      {{ slice.avgScore.toFixed(3) }}
                    </td>
                    <td class="py-3 px-4 text-right font-mono tabular-nums">
                      @if (slice.unresolvedCount > 0) {
                        <span class="font-bold text-rose-700">{{ slice.unresolvedCount }} aktywne</span>
                      } @else {
                        <span class="text-emerald-700">0 (wszystkie zamknięte)</span>
                      }
                    </td>
                  </tr>
                }
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- Level 1: Spatial Correlation Matrix Table (spatial_correlations) -->
      <section class="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div class="px-6 py-4 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <div>
            <h2 class="text-base font-semibold text-slate-900">
              Poziom 1 — Macierz Korelacji Przestrzennych (Tabela <code class="font-mono text-xs">spatial_correlations</code>)
            </h2>
            <p class="text-xs text-slate-500 mt-0.5">
              Porównanie szeregów czasowych stacji zurbanizowanych z tłem nadmorskim w Ustce oraz stacjami referencyjnymi GIOŚ/Airly.
            </p>
          </div>
          <span class="text-xs font-mono text-slate-500">Okno: 24h · Metryka: Pearson r</span>
        </div>

        <div class="overflow-x-auto">
          <table class="w-full text-left border-collapse">
            <thead>
              <tr class="border-b border-slate-200 bg-slate-50 text-[11px] font-mono text-slate-500">
                <th class="py-2.5 px-4 font-semibold">Stacja Bazowa (A)</th>
                <th class="py-2.5 px-4 font-semibold">Stacja Porównywana (B)</th>
                <th class="py-2.5 px-3 font-semibold">Parametr</th>
                <th class="py-2.5 px-3 font-semibold text-right">Dystans [km]</th>
                <th class="py-2.5 px-3 font-semibold text-right">Próg min. r</th>
                <th class="py-2.5 px-3 font-semibold text-right">Współczynnik r</th>
                <th class="py-2.5 px-4 font-semibold">Ocena Poziomu 1</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-200 text-xs">
              @for (corr of store.spatialCorrelations(); track corr.corrId) {
                <tr class="hover:bg-slate-50">
                  <td class="py-3 px-4">
                    <span class="font-mono font-semibold text-slate-900">{{ corr.stationCodeA }}</span>
                    <span class="text-slate-500"> · {{ corr.stationNameA }}</span>
                  </td>
                  <td class="py-3 px-4">
                    <span class="font-mono font-semibold text-slate-900">{{ corr.stationCodeB }}</span>
                    <span class="text-slate-500"> · {{ corr.stationNameB }}</span>
                  </td>
                  <td class="py-3 px-3 font-mono text-slate-700">{{ corr.pollutant }}</td>
                  <td class="py-3 px-3 text-right font-mono tabular-nums text-slate-700">
                    {{ corr.distanceKm.toFixed(1) }}
                  </td>
                  <td class="py-3 px-3 text-right font-mono tabular-nums text-slate-500">
                    {{ corr.expectedCorrelationMin.toFixed(2) }}
                  </td>
                  <td class="py-3 px-3 text-right font-mono tabular-nums font-bold text-slate-900">
                    {{ corr.correlationScore.toFixed(3) }}
                  </td>
                  <td class="py-3 px-4 font-mono">
                    @if (corr.status === 'nominal') {
                      <span class="text-emerald-700 font-medium">● Wysoka zbieżność</span>
                    } @else if (corr.status === 'divergence') {
                      <span class="text-amber-700 font-medium">▲ Gradient aglomeracyjny</span>
                    } @else {
                      <span class="text-rose-700 font-semibold">✖ Brak korelacji (Dryft)</span>
                    }
                  </td>
                </tr>
              }
            </tbody>
          </table>
        </div>
      </section>

      <!-- Level 1 & Level 2 Detected Anomalies Register (anomalies table) -->
      <section class="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
        <div class="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 pb-4 border-b border-slate-200">
          <div>
            <div class="flex flex-wrap items-center gap-2">
              <h2 class="text-base font-semibold text-slate-900">
                Rejestr Wykrytych Anomalii i Incydentów (Tabela <code class="font-mono text-xs">anomalies</code>)
              </h2>
              @if (typeFilter() !== 'ALL') {
                <span class="text-xs font-mono text-sky-700">
                  · Filtr typu: {{ typeFilter() }}
                </span>
              }
            </div>
            <p class="text-xs font-mono text-slate-500 mt-0.5">
              Wyświetlane: {{ filteredAnomalies().length }} z {{ store.anomalies().length }} · Nierozwiązane: {{ store.unresolvedAnomaliesCount() }}
            </p>
          </div>

          <!-- Search Bar by Station ID or Incident Type -->
          <div class="flex items-center gap-2 w-full lg:w-96">
            <label for="anomaly-search-input" class="sr-only">
              Filtruj anomalie po ID stacji lub typie incydentu
            </label>
            <div class="relative w-full">
              <input
                id="anomaly-search-input"
                type="text"
                [value]="searchQuery()"
                (input)="onSearchInput($event)"
                placeholder="Szukaj po ID stacji (np. aq-gdansk-001) lub typie (spoofing, awaria)…"
                class="w-full pl-3 pr-8 py-2 text-xs bg-slate-50 border border-slate-200 rounded-lg text-slate-900 placeholder:text-slate-400 focus:outline-none focus:border-sky-600"
              />
              @if (searchQuery()) {
                <button
                  type="button"
                  (click)="clearSearch()"
                  aria-label="Wyczyść wyszukiwanie anomalii"
                  class="absolute right-2 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 cursor-pointer"
                >
                  <mat-icon class="!text-sm !w-4 !h-4">close</mat-icon>
                </button>
              }
            </div>
          </div>
        </div>

        @if (filteredAnomalies().length === 0) {
          <div class="p-8 text-center border border-slate-200 rounded-lg bg-slate-50/40">
            <p class="text-sm text-slate-600">
              Brak anomalii pasujących do zapytania „{{ searchQuery() }}” oraz wybranych filtrów.
            </p>
            <button
              type="button"
              (click)="resetAllFilters()"
              class="mt-3 inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-sky-700 bg-sky-50 hover:bg-sky-100 rounded-lg cursor-pointer"
            >
              <mat-icon class="!text-sm !w-4 !h-4">restart_alt</mat-icon>
              <span>Wyczyść wszystkie filtry</span>
            </button>
          </div>
        } @else {
          <div class="space-y-3">
            @for (anom of filteredAnomalies(); track anom.anomalyId) {
            <div class="border border-slate-200 rounded-lg p-4 bg-slate-50/50 space-y-2.5">
              <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                <div class="flex flex-wrap items-center gap-2 text-xs font-mono">
                  @if (anom.type === 'spoofing') {
                    <span class="text-rose-700 font-bold">✖ POZIOM 2 · SPOOFING / INTEGRALNOŚĆ</span>
                  } @else if (anom.type === 'sensor_fault') {
                    <span class="text-amber-700 font-bold">▲ POZIOM 2 · USZKODZENIE / DRYFT SENSORA</span>
                  } @else {
                    <span class="text-sky-700 font-bold">◆ POZIOM 1 · ANOMALIA PRZESTRZENNA</span>
                  }
                  <span class="text-slate-400">·</span>
                  <span class="font-semibold text-slate-900">{{ anom.stationCode }} ({{ anom.region }})</span>
                  <span class="text-slate-400">·</span>
                  <span class="text-slate-500">{{ anom.time }}</span>
                </div>

                <div class="flex items-center gap-3">
                  <span class="text-xs font-mono tabular-nums text-slate-600">
                    Score: <strong class="text-slate-900">{{ anom.score.toFixed(3) }}</strong>
                  </span>
                  <button
                    type="button"
                    (click)="store.toggleAnomalyResolved(anom.anomalyId)"
                    class="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium border border-slate-200 rounded-md bg-white hover:bg-slate-100 text-slate-700 cursor-pointer"
                  >
                    <mat-icon class="!text-sm !w-4 !h-4">
                      {{ anom.isResolved ? 'replay' : 'check_circle' }}
                    </mat-icon>
                    <span>{{ anom.isResolved ? 'Przywróć jako aktywny' : 'Oznacz jako rozwiązane' }}</span>
                  </button>
                </div>
              </div>

              <p class="text-xs text-slate-800 leading-relaxed">
                {{ anom.description }}
              </p>

              <div class="pt-2 border-t border-slate-200/80 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-600">
                <span>
                  Zmierzone PM2.5: <strong>{{ anom.details.measuredPm25.toFixed(1) }} µg/m³</strong>
                  (oczekiwane: {{ anom.details.expectedRange[0].toFixed(1) }}–{{ anom.details.expectedRange[1].toFixed(1) }} µg/m³)
                </span>
                <span>
                  Podpis Ed25519:
                  @if (anom.details.signatureOk) {
                    <strong class="text-emerald-700">POPRAWNY</strong>
                  } @else {
                    <strong class="text-rose-700">ODRZUCONY</strong>
                  }
                </span>
                <span>Reakcja: {{ anom.details.mitigationAction }}</span>
              </div>
              </div>
            }
          </div>
        }
      </section>
    </div>
  `,
})
export class AnomaliesView implements AfterViewInit, OnDestroy {
  readonly store = inject(TelemetryStore);
  private readonly platformId = inject(PLATFORM_ID);

  @ViewChild('rechartsPieHost', { static: false })
  rechartsPieHost?: ElementRef<HTMLDivElement>;

  private reactRoot: Root | null = null;

  readonly levelFilter = signal<'ALL' | 1 | 2>('ALL');
  readonly typeFilter = signal<'ALL' | AnomalyType>('ALL');
  readonly searchQuery = signal<string>('');

  readonly weeklySummary = computed(() => {
    return computeAnomalyWeeklySummary(this.store.anomalies());
  });

  readonly filteredAnomalies = computed(() => {
    return filterAnomalies(this.store.anomalies(), {
      level: this.levelFilter(),
      type: this.typeFilter(),
      searchQuery: this.searchQuery(),
    });
  });

  constructor() {
    effect(() => {
      const slices = this.weeklySummary().slices;
      const activeType = this.typeFilter();
      this.renderRechartsPie(slices, activeType);
    });
  }

  ngAfterViewInit(): void {
    if (isPlatformBrowser(this.platformId) && this.rechartsPieHost?.nativeElement) {
      this.reactRoot = createRoot(this.rechartsPieHost.nativeElement);
      this.renderRechartsPie(this.weeklySummary().slices, this.typeFilter());
    }
  }

  ngOnDestroy(): void {
    if (this.reactRoot) {
      this.reactRoot.unmount();
      this.reactRoot = null;
    }
  }

  private renderRechartsPie(
    slices: AnomalyTypeStatSlice[],
    activeType: 'ALL' | AnomalyType
  ): void {
    if (!this.reactRoot) return;

    const chartData = slices.map((s) => ({
      name: s.shortLabel,
      fullName: s.label,
      value: s.count,
      percentage: s.percentage,
      colorHex: s.colorHex,
      type: s.type,
    }));

    const cellElements = chartData.map((entry, idx) =>
      React.createElement(Cell, {
        key: `cell-${idx}`,
        fill: entry.colorHex,
        stroke: '#ffffff',
        strokeWidth: 2.5,
        fillOpacity: activeType === 'ALL' || activeType === entry.type ? 1 : 0.4,
        style: { cursor: 'pointer', outline: 'none' },
      })
    );

    const pieElement = React.createElement(
      Pie as unknown as React.ComponentType<Record<string, unknown>>,
      {
        data: chartData,
        dataKey: 'value',
        nameKey: 'name',
        cx: 115,
        cy: 110,
        innerRadius: 34,
        outerRadius: 88,
        paddingAngle: 2,
        isAnimationActive: false,
        labelLine: false,
        label: (props: { cx?: number; cy?: number; midAngle?: number; innerRadius?: number; outerRadius?: number; percent?: number }) => {
          const cx = props.cx ?? 115;
          const cy = props.cy ?? 110;
          const midAngle = props.midAngle ?? 0;
          const innerRadius = props.innerRadius ?? 34;
          const outerRadius = props.outerRadius ?? 88;
          const percent = props.percent ?? 0;
          if (percent < 0.1) return null;
          const rad = Math.PI / 180;
          const r = innerRadius + (outerRadius - innerRadius) * 0.52;
          const x = cx + r * Math.cos(-midAngle * rad);
          const y = cy + r * Math.sin(-midAngle * rad);
          return React.createElement(
            'text',
            {
              x,
              y,
              fill: '#ffffff',
              textAnchor: 'middle',
              dominantBaseline: 'central',
              fontSize: 11,
              fontFamily: 'JetBrains Mono, monospace',
              fontWeight: 700,
              style: { pointerEvents: 'none' },
            },
            `${Math.round(percent * 100)}%`
          );
        },
        onClick: (data: { type?: AnomalyType }) => {
          if (data?.type) {
            this.toggleTypeFilter(data.type);
          }
        },
      },
      ...cellElements
    );

    const tooltipElement = React.createElement(Tooltip, {
      formatter: (value: unknown, name: unknown) => [`${String(value)} zdarzeń`, String(name)],
      contentStyle: {
        backgroundColor: '#0f172a',
        border: '1px solid #334155',
        borderRadius: '8px',
        color: '#f8fafc',
        fontSize: '11px',
        fontFamily: 'JetBrains Mono, monospace',
      },
      itemStyle: { color: '#f8fafc' },
    });

    const chartElement = React.createElement(
      PieChart,
      { width: 230, height: 220 },
      pieElement,
      tooltipElement
    );

    this.reactRoot.render(chartElement);
  }

  setLevelFilter(level: 'ALL' | 1 | 2): void {
    this.levelFilter.set(level);
    this.typeFilter.set('ALL');
  }

  setTypeFilter(type: 'ALL' | AnomalyType): void {
    this.typeFilter.set(type);
  }

  toggleTypeFilter(type: AnomalyType): void {
    if (this.typeFilter() === type) {
      this.typeFilter.set('ALL');
    } else {
      this.levelFilter.set('ALL');
      this.typeFilter.set(type);
    }
  }

  onSearchInput(event: Event): void {
    const target = event.target as HTMLInputElement;
    this.searchQuery.set(target.value);
  }

  clearSearch(): void {
    this.searchQuery.set('');
  }

  resetAllFilters(): void {
    this.levelFilter.set('ALL');
    this.typeFilter.set('ALL');
    this.searchQuery.set('');
  }
}




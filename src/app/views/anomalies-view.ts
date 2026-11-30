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
import {
  CartesianGrid,
  Cell,
  Line,
  LineChart,
  Pie,
  PieChart,
  ReferenceLine,
  Scatter,
  ScatterChart,
  Tooltip,
  XAxis,
  YAxis,
  ZAxis,
} from 'recharts';
import { ENERGY_SECTOR_GO_RUST_MASTER_PROMPT } from '../core/architecture-blueprints';
import { TelemetryStore } from '../core/telemetry-store';
import {
  AnomalyDailyPoint,
  AnomalyRecord,
  AnomalyRiskCategory,
  AnomalyRiskCategorySlice,
  AnomalyType,
  AnomalyTypeStatSlice,
  ScatterStationPairId,
  StationScatterAnalysis,
  StationScatterPoint,
  classifyAnomalyRiskCategory,
  computeAnomalyRiskCategorySummary,
  computeAnomalyWeeklySummary,
  computeMonthlyAnomalyTimeline,
  computeStationCorrelationScatter,
  filterAnomalies,
} from '../core/zero-trust-engine';

@Component({
  selector: 'app-anomalies-view',
  imports: [MatIconModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="space-y-8">
      <!-- Header -->
      <section class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 transition-colors duration-200">
        <div class="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div>
            <p class="text-xs font-mono text-slate-500 dark:text-slate-400">
              Warstwa 6 · Dwupoziomowa Detekcja Anomalii (Tło Nadmorskie Ustka vs. Aglomeracje + Walidacja Spoofingu)
            </p>
            <h1 class="text-xl font-bold text-slate-900 dark:text-slate-100 mt-1">
              Korelacje Przestrzenne (Poziom 1) oraz Incydenty Czujników i Spoofingu (Poziom 2)
            </h1>
          </div>
          <div class="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg" role="group" aria-label="Filtr poziomu anomalii">
            <button
              type="button"
              (click)="setLevelFilter('ALL')"
              [class]="
                levelFilter() === 'ALL' && typeFilter() === 'ALL' && riskCategoryFilter() === 'ALL'
                  ? 'px-3 py-1.5 text-xs font-semibold rounded-md bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs cursor-pointer whitespace-nowrap shrink-0'
                  : 'px-3 py-1.5 text-xs font-medium rounded-md text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer whitespace-nowrap shrink-0'
              "
            >
              Wszystkie ({{ store.anomalies().length }})
            </button>
            <button
              type="button"
              (click)="setLevelFilter(1)"
              [class]="
                levelFilter() === 1
                  ? 'px-3 py-1.5 text-xs font-semibold rounded-md bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs cursor-pointer whitespace-nowrap shrink-0'
                  : 'px-3 py-1.5 text-xs font-medium rounded-md text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer whitespace-nowrap shrink-0'
              "
            >
              Poziom 1: Przestrzenne
            </button>
            <button
              type="button"
              (click)="setLevelFilter(2)"
              [class]="
                levelFilter() === 2
                  ? 'px-3 py-1.5 text-xs font-semibold rounded-md bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs cursor-pointer whitespace-nowrap shrink-0'
                  : 'px-3 py-1.5 text-xs font-medium rounded-md text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer whitespace-nowrap shrink-0'
              "
            >
              Poziom 2: Spoofing / Dryft
            </button>
          </div>
        </div>
      </section>

      <!-- 7-Day Statistical Summary & Recharts PieChart Section (Grouped by Risk Category) -->
      @let summary = weeklySummary();
      @let riskSummary = riskCategorySummary();
      <section
        data-testid="recharts-anomaly-pie-section"
        class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-6 transition-colors duration-200"
      >
        <div class="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
          <div>
            <h2 class="text-base font-semibold text-slate-900 dark:text-slate-100">
              @if (pieGroupingMode() === 'risk') {
                Kategorie Ryzyka Wykrytych Anomalii — Wykres Kołowy Recharts (Urządzenie · Podpis · Sieć)
              } @else {
                Podsumowanie Statystyczne Wykrytych Anomalii — Wykres Kołowy Recharts (Ostatni Tydzień)
              }
            </h2>
            <p class="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              @if (pieGroupingMode() === 'risk') {
                Grupowanie wykrytych anomalii według kategorii ryzyka operacyjnego: Urządzenie (czujniki SPS30), Podpis (Ed25519/MITM) oraz Sieć (mTLS/Replay/korelacja) przy użyciu Recharts. Kliknij wycinek lub kategorię, aby przefiltrować rejestr poniżej.
              } @else {
                Rozkład typów anomalii (Spoofing vs. Awaria Czujnika vs. Anomalia Przestrzenna) z ostatnich 7 dni wyrenderowany przy użyciu biblioteki Recharts. Kliknij wycinek wykresu lub wiersz kategorii, aby przefiltrować listę incydentów.
              }
            </p>
          </div>

          <div class="flex flex-wrap items-center gap-3 shrink-0">
            <div
              data-testid="pie-grouping-mode-toggle"
              class="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg"
              role="group"
              aria-label="Grupowanie wykresu kołowego"
            >
              <button
                type="button"
                data-testid="pie-mode-risk"
                (click)="setPieGroupingMode('risk')"
                [class]="
                  pieGroupingMode() === 'risk'
                    ? 'px-3 py-1.5 text-xs font-semibold rounded-md bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs cursor-pointer whitespace-nowrap shrink-0'
                    : 'px-3 py-1.5 text-xs font-medium rounded-md text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer whitespace-nowrap shrink-0'
                "
              >
                Kategorie ryzyka
              </button>
              <button
                type="button"
                data-testid="pie-mode-type"
                (click)="setPieGroupingMode('type')"
                [class]="
                  pieGroupingMode() === 'type'
                    ? 'px-3 py-1.5 text-xs font-semibold rounded-md bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs cursor-pointer whitespace-nowrap shrink-0'
                    : 'px-3 py-1.5 text-xs font-medium rounded-md text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer whitespace-nowrap shrink-0'
                "
              >
                Typ detekcji
              </button>
            </div>

            <span class="text-xs font-mono text-slate-500 dark:text-slate-400 whitespace-nowrap tabular-nums">
              Okno: {{ riskSummary.windowLabel }}
            </span>
          </div>
        </div>

        <!-- Top 4 KPI Summary Strip -->
        <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-4 bg-slate-50/60 dark:bg-slate-950/60">
            <div class="text-xs text-slate-500 dark:text-slate-400 font-medium">Łączna liczba incydentów (7 dni)</div>
            <div class="mt-1.5 flex items-baseline gap-2">
              <span class="text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">{{ summary.totalCount }}</span>
              <span class="text-xs font-mono text-slate-500 dark:text-slate-400">zdarzeń</span>
            </div>
            <p class="mt-1 text-xs font-mono text-slate-600 dark:text-slate-400 tabular-nums">
              Aktywne: {{ summary.unresolvedCount }} · Rozwiązane: {{ summary.resolvedCount }}
            </p>
          </div>

          <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-4 bg-slate-50/60 dark:bg-slate-950/60">
            <div class="text-xs text-slate-500 dark:text-slate-400 font-medium">Relacja Spoofing vs. Awaria Czujnika</div>
            <div class="mt-1.5 flex items-baseline gap-2">
              <span class="text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">{{ summary.spoofingVsFaultLabel }}</span>
              <span class="text-xs font-mono text-slate-500 dark:text-slate-400">Poziom 2</span>
            </div>
            <p class="mt-1 text-xs font-mono text-slate-600 dark:text-slate-400 tabular-nums">
              ✖ {{ summary.spoofingCount }} spoofing · ▲ {{ summary.sensorFaultCount }} awarie sensora
            </p>
          </div>

          <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-4 bg-slate-50/60 dark:bg-slate-950/60">
            <div class="text-xs text-slate-500 dark:text-slate-400 font-medium">Dominująca kategoria ryzyka</div>
            <div class="mt-1.5 flex items-baseline gap-2">
              <span class="text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                {{ riskSummary.dominantCategory ?? 'Brak' }}
              </span>
              <span class="text-xs font-mono text-slate-500 dark:text-slate-400">Recharts</span>
            </div>
            <p class="mt-1 text-xs font-mono text-slate-600 dark:text-slate-400 tabular-nums">
              Urządzenie / Podpis / Sieć
            </p>
          </div>

          <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-4 bg-slate-50/60 dark:bg-slate-950/60">
            <div class="text-xs text-slate-500 dark:text-slate-400 font-medium">Średni Wskaźnik Anomalii (Score)</div>
            <div class="mt-1.5 flex items-baseline gap-2">
              <span class="text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">{{ summary.meanScore.toFixed(3) }}</span>
              <span class="text-xs font-mono text-slate-500 dark:text-slate-400">w skali [0–1]</span>
            </div>
            <p class="mt-1 text-xs font-mono text-slate-600 dark:text-slate-400 tabular-nums">
              Próg alarmowy Poziomu 2: score ≥ 0.800
            </p>
          </div>
        </div>

        <!-- Split Grid: Left (Recharts PieChart Mount + Interactive Legend) / Right (Statistical Category Breakdown Table) -->
        <div class="grid grid-cols-1 lg:grid-cols-12 gap-6 items-center pt-2">
          <!-- Left 5 Columns: Recharts PieChart Container -->
          <div class="lg:col-span-5 flex flex-col sm:flex-row lg:flex-col xl:flex-row items-center justify-center gap-5 p-4 bg-slate-50/60 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 rounded-lg">
            <div class="relative shrink-0 flex items-center justify-center min-w-[230px] min-h-[220px]">
              <div
                #rechartsPieHost
                data-testid="recharts-anomaly-pie"
                aria-label="Wykres kołowy Recharts przedstawiający podział wykrytych anomalii według kategorii ryzyka"
                class="flex items-center justify-center"
              ></div>
              <!-- Center KPI overlay inside the Recharts donut/pie hub -->
              <div class="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                <span class="text-base font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100 leading-none">
                  {{ summary.totalCount }}
                </span>
                <span class="text-[10px] font-mono text-slate-500 dark:text-slate-400 mt-0.5">
                  {{ pieGroupingMode() === 'risk' ? 'RYZYKO' : '7 DNI' }}
                </span>
              </div>
            </div>

            <!-- Interactive Legend next to Recharts PieChart -->
            <div class="space-y-2.5 text-xs w-full" data-testid="risk-category-legend">
              <div class="font-semibold text-slate-800 dark:text-slate-200">
                {{ pieGroupingMode() === 'risk' ? 'Kategorie ryzyka (Recharts):' : 'Rozkład typów (Recharts):' }}
              </div>

              @if (pieGroupingMode() === 'risk') {
                @for (slice of riskSummary.slices; track slice.category) {
                  <button
                    type="button"
                    [attr.data-testid]="'risk-legend-btn-' + slice.category"
                    (click)="toggleRiskCategoryFilter(slice.category)"
                    [class]="
                      riskCategoryFilter() === slice.category
                        ? 'w-full flex items-center justify-between gap-2 p-2 rounded-md bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 shadow-2xs text-left cursor-pointer'
                        : 'w-full flex items-center justify-between gap-2 p-2 rounded-md hover:bg-white/80 dark:hover:bg-slate-900/70 border border-transparent text-left cursor-pointer'
                    "
                  >
                    <span class="flex items-center gap-2 font-medium text-slate-800 dark:text-slate-200">
                      <span
                        class="w-3 h-3 rounded-xs shrink-0"
                        [style.backgroundColor]="slice.colorHex"
                      ></span>
                      <span>{{ slice.glyph }} {{ slice.shortLabel }}</span>
                    </span>
                    <span class="font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      {{ slice.count }} ({{ slice.percentage.toFixed(1) }}%)
                    </span>
                  </button>
                }
                @if (riskCategoryFilter() !== 'ALL') {
                  <button
                    type="button"
                    data-testid="risk-clear-filter-btn"
                    (click)="setRiskCategoryFilter('ALL')"
                    class="inline-flex items-center gap-1 text-xs font-semibold text-sky-700 dark:text-sky-400 hover:text-sky-900 dark:hover:text-sky-300 pt-1 cursor-pointer"
                  >
                    <mat-icon class="!text-sm !w-4 !h-4">filter_alt_off</mat-icon>
                    <span>Pokaż wszystkie kategorie ryzyka</span>
                  </button>
                }
              } @else {
                @for (slice of summary.slices; track slice.type) {
                  <button
                    type="button"
                    (click)="toggleTypeFilter(slice.type)"
                    [class]="
                      typeFilter() === slice.type
                        ? 'w-full flex items-center justify-between gap-2 p-2 rounded-md bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 shadow-2xs text-left cursor-pointer'
                        : 'w-full flex items-center justify-between gap-2 p-2 rounded-md hover:bg-white/80 dark:hover:bg-slate-900/70 border border-transparent text-left cursor-pointer'
                    "
                  >
                    <span class="flex items-center gap-2 font-medium text-slate-800 dark:text-slate-200">
                      <span
                        class="w-3 h-3 rounded-xs shrink-0"
                        [style.backgroundColor]="slice.colorHex"
                      ></span>
                      <span>{{ slice.glyph }} {{ slice.shortLabel }}</span>
                    </span>
                    <span class="font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      {{ slice.count }} ({{ slice.percentage.toFixed(1) }}%)
                    </span>
                  </button>
                }
                @if (typeFilter() !== 'ALL') {
                  <button
                    type="button"
                    (click)="setTypeFilter('ALL')"
                    class="inline-flex items-center gap-1 text-xs font-semibold text-sky-700 dark:text-sky-400 hover:text-sky-900 dark:hover:text-sky-300 pt-1 cursor-pointer"
                  >
                    <mat-icon class="!text-sm !w-4 !h-4">filter_alt_off</mat-icon>
                    <span>Pokaż wszystkie typy</span>
                  </button>
                }
              }
            </div>
          </div>

          <!-- Right 7 Columns: Statistical Breakdown Table by Risk Category or Anomaly Type -->
          <div class="lg:col-span-7 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
            @if (pieGroupingMode() === 'risk') {
              <table class="w-full text-left border-collapse" data-testid="risk-category-table">
                <thead>
                  <tr class="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                    <th class="py-2.5 px-4 font-semibold">Kategoria Ryzyka</th>
                    <th class="py-2.5 px-3 font-semibold text-right">Zdarzenia</th>
                    <th class="py-2.5 px-3 font-semibold text-right">Udział [%]</th>
                    <th class="py-2.5 px-3 font-semibold text-right">Śr. Score</th>
                    <th class="py-2.5 px-4 font-semibold text-right">Nierozwiązane</th>
                  </tr>
                </thead>
                <tbody class="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                  @for (slice of riskSummary.slices; track slice.category) {
                    <tr
                      [attr.data-testid]="'risk-table-row-' + slice.category"
                      (click)="toggleRiskCategoryFilter(slice.category)"
                      [class]="
                        riskCategoryFilter() === slice.category
                          ? 'bg-sky-50/70 dark:bg-sky-950/40 cursor-pointer transition-colors'
                          : 'hover:bg-slate-50 dark:hover:bg-slate-800/60 cursor-pointer transition-colors'
                      "
                    >
                      <td class="py-3 px-4">
                        <div class="flex items-center gap-2 font-semibold text-slate-900 dark:text-slate-100">
                          <span
                            class="w-2.5 h-2.5 rounded-xs shrink-0"
                            [style.backgroundColor]="slice.colorHex"
                          ></span>
                          <span>{{ slice.glyph }} {{ slice.label }}</span>
                        </div>
                        <div class="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 pl-4">
                          {{ slice.description }}
                        </div>
                      </td>
                      <td class="py-3 px-3 text-right font-mono tabular-nums font-bold text-slate-900 dark:text-slate-100">
                        {{ slice.count }}
                      </td>
                      <td class="py-3 px-3 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                        {{ slice.percentage.toFixed(1) }} %
                      </td>
                      <td class="py-3 px-3 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                        {{ slice.avgScore.toFixed(3) }}
                      </td>
                      <td class="py-3 px-4 text-right font-mono tabular-nums whitespace-nowrap">
                        @if (slice.unresolvedCount > 0) {
                          <span class="font-bold text-rose-700 dark:text-rose-400">{{ slice.unresolvedCount }} aktywne</span>
                        } @else {
                          <span class="text-emerald-700 dark:text-emerald-400">0 (zamknięte)</span>
                        }
                      </td>
                    </tr>
                  }
                </tbody>
              </table>
            } @else {
              <table class="w-full text-left border-collapse">
                <thead>
                  <tr class="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                    <th class="py-2.5 px-4 font-semibold">Kategoria Anomalii (7 dni)</th>
                    <th class="py-2.5 px-3 font-semibold">Poziom</th>
                    <th class="py-2.5 px-3 font-semibold text-right">Zdarzenia</th>
                    <th class="py-2.5 px-3 font-semibold text-right">Udział [%]</th>
                    <th class="py-2.5 px-3 font-semibold text-right">Śr. Score</th>
                    <th class="py-2.5 px-4 font-semibold text-right">Nierozwiązane</th>
                  </tr>
                </thead>
                <tbody class="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                  @for (slice of summary.slices; track slice.type) {
                    <tr
                      (click)="toggleTypeFilter(slice.type)"
                      [class]="
                        typeFilter() === slice.type
                          ? 'bg-sky-50/70 dark:bg-sky-950/40 cursor-pointer transition-colors'
                          : 'hover:bg-slate-50 dark:hover:bg-slate-800/60 cursor-pointer transition-colors'
                      "
                    >
                      <td class="py-3 px-4">
                        <div class="flex items-center gap-2 font-semibold text-slate-900 dark:text-slate-100">
                          <span
                            class="w-2.5 h-2.5 rounded-xs shrink-0"
                            [style.backgroundColor]="slice.colorHex"
                          ></span>
                          <span>{{ slice.glyph }} {{ slice.label }}</span>
                        </div>
                      </td>
                      <td class="py-3 px-3 font-mono text-slate-600 dark:text-slate-400 whitespace-nowrap">
                        Poziom {{ slice.level }}
                      </td>
                      <td class="py-3 px-3 text-right font-mono tabular-nums font-bold text-slate-900 dark:text-slate-100">
                        {{ slice.count }}
                      </td>
                      <td class="py-3 px-3 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                        {{ slice.percentage.toFixed(1) }} %
                      </td>
                      <td class="py-3 px-3 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                        {{ slice.avgScore.toFixed(3) }}
                      </td>
                      <td class="py-3 px-4 text-right font-mono tabular-nums">
                        @if (slice.unresolvedCount > 0) {
                          <span class="font-bold text-rose-700 dark:text-rose-400">{{ slice.unresolvedCount }} aktywne</span>
                        } @else {
                          <span class="text-emerald-700 dark:text-emerald-400">0 (wszystkie zamknięte)</span>
                        }
                      </td>
                    </tr>
                  }
                </tbody>
              </table>
            }
          </div>
        </div>
      </section>

      <!-- NEW: 30-Day Daily Anomaly Sums LineChart (Recharts) & Sensor Network Instability Periods -->
      @let timeline = monthlyTimeline();
      <section class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-6 transition-colors duration-200">
        <div class="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
          <div>
            <h2 class="text-base font-semibold text-slate-900 dark:text-slate-100">
              Dynamika Anomalii w Czasie — Wykres Liniowy Recharts (Ostatni Miesiąc · Dzienne Sumy)
            </h2>
            <p class="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Dzienne sumy wykrywanych anomalii z ostatnich 30 dni ({{ timeline.windowLabel }}) wyrenderowane za pomocą Recharts <code class="font-mono text-[11px]">LineChart</code>. Czerwona linia przerywana oznacza próg podwyższonej niestabilności sieci sensorów (≥ {{ timeline.instabilityThreshold }} zdarzenia / dobę).
            </p>
          </div>

          <div class="flex items-center gap-2 shrink-0">
            <button
              type="button"
              (click)="toggleLineBreakdown()"
              class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 text-slate-800 dark:text-slate-200 cursor-pointer whitespace-nowrap"
            >
              <mat-icon class="!text-sm !w-4 !h-4">show_chart</mat-icon>
              <span>
                {{ showLineBreakdown() ? 'Widok: Suma + Typy (4 linie)' : 'Widok: Tylko Suma Dzienna' }}
              </span>
            </button>
          </div>
        </div>

        <!-- 3 KPI Cards for 30-Day Instability Analysis -->
        <div class="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-4 bg-slate-50/60 dark:bg-slate-950/60">
            <div class="text-xs text-slate-500 dark:text-slate-400 font-medium">Suma anomalii w ostatnim miesiącu (30 dni)</div>
            <div class="mt-1.5 flex items-baseline gap-2">
              <span class="text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                {{ timeline.totalMonthAnomalies }}
              </span>
              <span class="text-xs font-mono text-slate-500 dark:text-slate-400">incydentów łącznie</span>
            </div>
            <p class="mt-1 text-xs font-mono text-slate-600 dark:text-slate-400 tabular-nums">
              Średnia dobowa: {{ timeline.averageDaily.toFixed(2) }} zdarzenia / dzień
            </p>
          </div>

          <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-4 bg-slate-50/60 dark:bg-slate-950/60">
            <div class="text-xs text-slate-500 dark:text-slate-400 font-medium">Szczyt niestabilności sieci sensorów</div>
            <div class="mt-1.5 flex items-baseline gap-2">
              <span class="text-2xl font-bold font-mono tabular-nums text-rose-700 dark:text-rose-400">
                {{ timeline.peakDay.shortDate }} ({{ timeline.peakDay.total }} zb.)
              </span>
              <span class="text-xs font-mono text-slate-500 dark:text-slate-400">maksimum dobowe</span>
            </div>
            <p class="mt-1 text-xs text-slate-600 dark:text-slate-400 truncate" [title]="timeline.peakDay.note">
              {{ timeline.peakDay.note }}
            </p>
          </div>

          <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-4 bg-slate-50/60 dark:bg-slate-950/60">
            <div class="text-xs text-slate-500 dark:text-slate-400 font-medium">Dni podwyższonej niestabilności (≥ {{ timeline.instabilityThreshold }}/dobę)</div>
            <div class="mt-1.5 flex items-baseline gap-2">
              <span class="text-2xl font-bold font-mono tabular-nums text-amber-700 dark:text-amber-400">
                {{ timeline.instabilityDaysCount }} dni
              </span>
              <span class="text-xs font-mono text-slate-500 dark:text-slate-400">z 30 analizowanych dób</span>
            </div>
            <p class="mt-1 text-xs font-mono text-slate-600 dark:text-slate-400">
              3 wyraźne okna niestabilności (19–21.10, 29–30.10, 12.11)
            </p>
          </div>
        </div>

        <!-- Recharts LineChart Host + Legend -->
        <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-4 bg-slate-50/40 dark:bg-slate-950/50 space-y-3">
          <div class="flex flex-wrap items-center justify-between gap-2 text-xs">
            <div class="flex flex-wrap items-center gap-4 font-mono">
              <span class="inline-flex items-center gap-1.5 font-semibold text-slate-900 dark:text-slate-100">
                <span class="w-3 h-0.5 bg-slate-900 dark:bg-slate-100 inline-block"></span>
                <span>Suma dzienna (Total)</span>
              </span>
              @if (showLineBreakdown()) {
                <span class="inline-flex items-center gap-1.5 text-rose-700 dark:text-rose-400">
                  <span class="w-3 h-0.5 bg-rose-600 inline-block"></span>
                  <span>Spoofing (P2)</span>
                </span>
                <span class="inline-flex items-center gap-1.5 text-amber-700 dark:text-amber-400">
                  <span class="w-3 h-0.5 bg-amber-600 inline-block"></span>
                  <span>Awaria czujnika (P2)</span>
                </span>
                <span class="inline-flex items-center gap-1.5 text-sky-700 dark:text-sky-400">
                  <span class="w-3 h-0.5 bg-sky-600 inline-block"></span>
                  <span>Przestrzenna (P1)</span>
                </span>
              }
            </div>
            <span class="text-[11px] font-mono text-rose-700 dark:text-rose-400">
              --- Próg niestabilności sieci: ≥ {{ timeline.instabilityThreshold }} anomalie / dzień
            </span>
          </div>

          <div class="overflow-x-auto">
            <div
              #rechartsLineHost
              data-testid="recharts-anomaly-line"
              aria-label="Wykres liniowy Recharts pokazujący dzienne sumy wykrytych anomalii w ostatnim miesiącu"
              class="min-w-[760px] min-h-[260px] flex items-center justify-center"
            ></div>
          </div>
        </div>

        <!-- Identified Periods of Increased Sensor Network Instability -->
        <div class="space-y-3">
          <h3 class="text-xs font-mono uppercase tracking-wider text-slate-500 dark:text-slate-400 font-semibold">
            Zidentyfikowane Okresy Zwiększonej Niestabilności Sieci Sensorów (Ostatnie 30 Dni)
          </h3>
          <div class="grid grid-cols-1 lg:grid-cols-3 gap-4">
            @for (win of timeline.instabilityWindows; track win.id) {
              <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-4 bg-white dark:bg-slate-950/60 space-y-2">
                <div class="flex items-center justify-between gap-2">
                  <span class="text-xs font-mono font-bold text-slate-900 dark:text-slate-100">{{ win.periodLabel }}</span>
                  <span class="text-xs font-mono font-semibold text-rose-700 dark:text-rose-400 tabular-nums">
                    Szczyt: {{ win.peakDailyCount }}/dobę (łącznie {{ win.totalEvents }})
                  </span>
                </div>
                <div class="text-xs font-semibold text-slate-800 dark:text-slate-200">
                  {{ win.dominantLabel }}
                </div>
                <p class="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                  {{ win.rootCause }}
                </p>
                <div class="pt-1.5 border-t border-slate-100 dark:border-slate-800 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                  Dotknięte stacje: <strong class="text-slate-700 dark:text-slate-200">{{ win.affectedStations }}</strong>
                </div>
              </div>
            }
          </div>
        </div>
      </section>

      <!-- Station Correlation Scatter Plot (Recharts) for Visual Spoofing Detection -->
      @let scatter = scatterAnalysis();
      <section class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-6 transition-colors duration-200">
        <div class="flex flex-col xl:flex-row xl:items-center xl:justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
          <div>
            <h2 class="text-base font-semibold text-slate-900 dark:text-slate-100">
              Korelacja Odczytów Między Stacjami — Wykres Rozrzutu Recharts (Detekcja Spoofingu)
            </h2>
            <p class="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Zestawienie par odczytów PM2.5 względem stacji odniesienia (oś X) oraz stacji docelowych (oś Y). Punkty znacznie oddalone od linii regresji z odrzuconym podpisem Ed25519 jednoznacznie ujawniają próby spoofingu lub uszkodzenia sensora.
            </p>
          </div>

          <div
            class="flex flex-wrap items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg shrink-0"
            role="group"
            aria-label="Wybór pary stacji do wykresu rozrzutu"
          >
            @for (opt of scatterPairOptions; track opt.id) {
              <button
                type="button"
                (click)="setScatterPair(opt.id)"
                [class]="
                  scatterPairId() === opt.id
                    ? 'inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-md bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs cursor-pointer whitespace-nowrap'
                    : 'inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer whitespace-nowrap'
                "
              >
                <mat-icon class="!text-sm !w-4 !h-4">scatter_plot</mat-icon>
                <span>{{ opt.label }}</span>
              </button>
            }
          </div>
        </div>

        <!-- 3 KPI Cards for Scatter Correlation -->
        <div class="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-4 bg-slate-50/60 dark:bg-slate-950/60">
            <div class="text-xs text-slate-500 dark:text-slate-400 font-medium">Korelacja par (Pearson r · z outlierami)</div>
            <div class="mt-1.5 flex items-baseline gap-2">
              <span class="text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                {{ scatter.pearsonR.toFixed(3) }}
              </span>
              <span class="text-xs font-mono text-slate-500 dark:text-slate-400">współczynnik r</span>
            </div>
            <p class="mt-1 text-xs font-mono text-slate-600 dark:text-slate-400 tabular-nums">
              Model bazowy: y = {{ scatter.slope.toFixed(2) }}x + {{ scatter.intercept.toFixed(1) }} µg/m³
            </p>
          </div>

          <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-4 bg-slate-50/60 dark:bg-slate-950/60">
            <div class="text-xs text-slate-500 dark:text-slate-400 font-medium">Wykryte outliery Spoofing (Poziom 2)</div>
            <div class="mt-1.5 flex items-baseline gap-2">
              <span class="text-2xl font-bold font-mono tabular-nums text-rose-700 dark:text-rose-400">
                {{ scatter.spoofingPoints.length }}
              </span>
              <span class="text-xs font-mono text-slate-500 dark:text-slate-400">punkty poza korelacją</span>
            </div>
            <p class="mt-1 text-xs font-mono text-slate-600 dark:text-slate-400">
              Pakiety odrzucone przez weryfikację Ed25519 / replay
            </p>
          </div>

          <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-4 bg-slate-50/60 dark:bg-slate-950/60">
            <div class="text-xs text-slate-500 dark:text-slate-400 font-medium">Maks. odchylenie od modelu (ΔPM2.5)</div>
            <div class="mt-1.5 flex items-baseline gap-2">
              <span class="text-2xl font-bold font-mono tabular-nums text-amber-700 dark:text-amber-400">
                {{ scatter.maxResidualPm25.toFixed(1) }} µg/m³
              </span>
              <span class="text-xs font-mono text-slate-500 dark:text-slate-400">residuum</span>
            </div>
            <p class="mt-1 text-xs font-mono text-slate-600 dark:text-slate-400 tabular-nums">
              Przeanalizowano {{ scatter.points.length }} par obserwacji
            </p>
          </div>
        </div>

        <!-- Recharts ScatterChart Host + Legend -->
        <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-4 bg-slate-50/40 dark:bg-slate-950/50 space-y-3">
          <div class="flex flex-wrap items-center justify-between gap-3 text-xs">
            <div class="flex flex-wrap items-center gap-4 font-mono">
              <span class="inline-flex items-center gap-1.5 text-emerald-700 dark:text-emerald-400 font-medium">
                <span class="w-2.5 h-2.5 rounded-full bg-emerald-500 inline-block"></span>
                <span>Normalne ({{ scatter.normalPoints.length }})</span>
              </span>
              <span class="inline-flex items-center gap-1.5 text-sky-700 dark:text-sky-400 font-medium">
                <span class="w-2.5 h-2.5 rounded-full bg-sky-600 inline-block"></span>
                <span>Przestrzenne P1 ({{ scatter.physicalPoints.length }})</span>
              </span>
              <span class="inline-flex items-center gap-1.5 text-amber-700 dark:text-amber-400 font-medium">
                <span class="w-2.5 h-2.5 rounded-full bg-amber-600 inline-block"></span>
                <span>Awaria czujnika P2 ({{ scatter.sensorFaultPoints.length }})</span>
              </span>
              <span class="inline-flex items-center gap-1.5 text-rose-700 dark:text-rose-400 font-semibold">
                <span class="w-2.5 h-2.5 rounded-full bg-rose-600 inline-block"></span>
                <span>Spoofing / MITM P2 ({{ scatter.spoofingPoints.length }})</span>
              </span>
            </div>
            <span class="text-[11px] font-mono text-slate-600 dark:text-slate-400">
              --- Linia korelacji oczekiwanej (stacje zweryfikowane)
            </span>
          </div>

          <div class="overflow-x-auto">
            <div
              #rechartsScatterHost
              data-testid="recharts-anomaly-scatter"
              aria-label="Wykres rozrzutu Recharts pokazujący korelację odczytów PM2.5 między stacjami i outliery spoofingu"
              class="min-w-[760px] min-h-[310px] flex items-center justify-center"
            ></div>
          </div>

          <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 pt-2 border-t border-slate-200/80 dark:border-slate-800 text-[11px] font-mono text-slate-500 dark:text-slate-400">
            <span>Oś X: {{ scatter.xLabel }}</span>
            <span>Oś Y: {{ scatter.yLabel }}</span>
          </div>
        </div>

        <!-- Detected Outliers Callout Strip -->
        @let outlierPoints = scatterOutliers();
        @if (outlierPoints.length > 0) {
          <div class="space-y-2.5">
            <h3 class="text-xs font-mono uppercase tracking-wider text-slate-500 dark:text-slate-400 font-semibold">
              Outliery Korelacji Przestrzennej dla Wybranej Pary ({{ outlierPoints.length }})
            </h3>
            <div class="grid grid-cols-1 lg:grid-cols-2 gap-3">
              @for (pt of outlierPoints; track pt.id) {
                <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-3.5 bg-white dark:bg-slate-950/60 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
                  <div class="space-y-1">
                    <div class="flex flex-wrap items-center gap-2 text-xs font-mono">
                      <span
                        class="w-2.5 h-2.5 rounded-full shrink-0"
                        [style.backgroundColor]="pt.colorHex"
                      ></span>
                      <span class="font-bold text-slate-900 dark:text-slate-100">{{ pt.stationCode }}</span>
                      <span class="text-slate-400 dark:text-slate-500">vs.</span>
                      <span class="text-slate-600 dark:text-slate-400">{{ pt.referenceCode }}</span>
                      @if (!pt.signatureOk) {
                        <span class="text-rose-700 dark:text-rose-400 font-semibold">· Ed25519 ODRZUCONY</span>
                      }
                    </div>
                    <p class="text-xs font-mono text-slate-600 dark:text-slate-400 tabular-nums">
                      X={{ pt.xPm25.toFixed(1) }} µg/m³ → Y=<strong class="text-slate-900 dark:text-slate-100">{{ pt.yPm25.toFixed(1) }} µg/m³</strong>
                      (model: {{ pt.expectedYPm25.toFixed(1) }}, Δ={{ pt.residualPm25.toFixed(1) }} µg/m³)
                    </p>
                  </div>
                  <button
                    type="button"
                    (click)="filterByScatterStation(pt.stationCode)"
                    class="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-semibold border border-slate-200 dark:border-slate-700 rounded-md bg-slate-50 dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 text-slate-800 dark:text-slate-200 cursor-pointer whitespace-nowrap shrink-0"
                  >
                    <mat-icon class="!text-sm !w-4 !h-4">search</mat-icon>
                    <span>Filtruj w rejestrze</span>
                  </button>
                </div>
              }
            </div>
          </div>
        }
      </section>

      <!-- Level 1: Spatial Correlation Matrix Table (spatial_correlations) -->
      <section class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden transition-colors duration-200">
        <div class="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <div>
            <h2 class="text-base font-semibold text-slate-900 dark:text-slate-100">
              Poziom 1 — Macierz Korelacji Przestrzennych (Tabela <code class="font-mono text-xs">spatial_correlations</code>)
            </h2>
            <p class="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Porównanie szeregów czasowych stacji zurbanizowanych z tłem nadmorskim w Ustce oraz stacjami referencyjnymi GIOŚ/Airly.
            </p>
          </div>
          <span class="text-xs font-mono text-slate-500 dark:text-slate-400">Okno: 24h · Metryka: Pearson r</span>
        </div>

        <div class="overflow-x-auto">
          <table class="w-full text-left border-collapse">
            <thead>
              <tr class="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                <th class="py-2.5 px-4 font-semibold">Stacja Bazowa (A)</th>
                <th class="py-2.5 px-4 font-semibold">Stacja Porównywana (B)</th>
                <th class="py-2.5 px-3 font-semibold">Parametr</th>
                <th class="py-2.5 px-3 font-semibold text-right">Dystans [km]</th>
                <th class="py-2.5 px-3 font-semibold text-right">Próg min. r</th>
                <th class="py-2.5 px-3 font-semibold text-right">Współczynnik r</th>
                <th class="py-2.5 px-4 font-semibold">Ocena Poziomu 1</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              @for (corr of store.spatialCorrelations(); track corr.corrId) {
                <tr class="hover:bg-slate-50 dark:hover:bg-slate-800/60">
                  <td class="py-3 px-4">
                    <span class="font-mono font-semibold text-slate-900 dark:text-slate-100">{{ corr.stationCodeA }}</span>
                    <span class="text-slate-500 dark:text-slate-400"> · {{ corr.stationNameA }}</span>
                  </td>
                  <td class="py-3 px-4">
                    <span class="font-mono font-semibold text-slate-900 dark:text-slate-100">{{ corr.stationCodeB }}</span>
                    <span class="text-slate-500 dark:text-slate-400"> · {{ corr.stationNameB }}</span>
                  </td>
                  <td class="py-3 px-3 font-mono text-slate-700 dark:text-slate-300">{{ corr.pollutant }}</td>
                  <td class="py-3 px-3 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                    {{ corr.distanceKm.toFixed(1) }}
                  </td>
                  <td class="py-3 px-3 text-right font-mono tabular-nums text-slate-500 dark:text-slate-400">
                    {{ corr.expectedCorrelationMin.toFixed(2) }}
                  </td>
                  <td class="py-3 px-3 text-right font-mono tabular-nums font-bold text-slate-900 dark:text-slate-100">
                    {{ corr.correlationScore.toFixed(3) }}
                  </td>
                  <td class="py-3 px-4 font-mono">
                    @if (corr.status === 'nominal') {
                      <span class="text-emerald-700 dark:text-emerald-400 font-medium">● Wysoka zbieżność</span>
                    } @else if (corr.status === 'divergence') {
                      <span class="text-amber-700 dark:text-amber-400 font-medium">▲ Gradient aglomeracyjny</span>
                    } @else {
                      <span class="text-rose-700 dark:text-rose-400 font-semibold">✖ Brak korelacji (Dryft)</span>
                    }
                  </td>
                </tr>
              }
            </tbody>
          </table>
        </div>
      </section>

      <!-- Level 1 & Level 2 Detected Anomalies Register (anomalies table) -->
      <section class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4 transition-colors duration-200">
        <div class="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
          <div>
            <div class="flex flex-wrap items-center gap-2">
              <h2 class="text-base font-semibold text-slate-900 dark:text-slate-100">
                Rejestr Wykrytych Anomalii i Incydentów (Tabela <code class="font-mono text-xs">anomalies</code>)
              </h2>
              @if (riskCategoryFilter() !== 'ALL') {
                <span
                  data-testid="active-risk-category-filter"
                  class="text-xs font-mono text-sky-700 dark:text-sky-400 font-semibold"
                >
                  · Kategoria ryzyka: {{ riskCategoryFilter() }}
                </span>
              }
              @if (typeFilter() !== 'ALL') {
                <span class="text-xs font-mono text-sky-700 dark:text-sky-400">
                  · Filtr typu: {{ typeFilter() }}
                </span>
              }
            </div>
            <p class="text-xs font-mono text-slate-500 dark:text-slate-400 mt-0.5 tabular-nums" data-testid="anomalies-register-count">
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
                class="w-full pl-3 pr-8 py-2 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none focus:border-sky-600 dark:focus:border-sky-500"
              />
              @if (searchQuery()) {
                <button
                  type="button"
                  (click)="clearSearch()"
                  aria-label="Wyczyść wyszukiwanie anomalii"
                  class="absolute right-2 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
                >
                  <mat-icon class="!text-sm !w-4 !h-4">close</mat-icon>
                </button>
              }
            </div>
          </div>
        </div>

        @if (filteredAnomalies().length === 0) {
          <div class="p-8 text-center border border-slate-200 dark:border-slate-800 rounded-lg bg-slate-50/40 dark:bg-slate-950/40">
            <p class="text-sm text-slate-600 dark:text-slate-400">
              Brak anomalii pasujących do zapytania „{{ searchQuery() }}” oraz wybranych filtrów.
            </p>
            <button
              type="button"
              (click)="resetAllFilters()"
              class="mt-3 inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-sky-700 dark:text-sky-300 bg-sky-50 dark:bg-sky-950/60 hover:bg-sky-100 dark:hover:bg-sky-900/60 rounded-lg cursor-pointer"
            >
              <mat-icon class="!text-sm !w-4 !h-4">restart_alt</mat-icon>
              <span>Wyczyść wszystkie filtry</span>
            </button>
          </div>
        } @else {
          <div class="space-y-3">
            @for (anom of filteredAnomalies(); track anom.anomalyId) {
            <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-4 bg-slate-50/50 dark:bg-slate-950/50 space-y-2.5">
              <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                <div class="flex flex-wrap items-center gap-2 text-xs font-mono">
                  @if (anom.type === 'spoofing') {
                    <span class="text-rose-700 dark:text-rose-400 font-bold">✖ POZIOM 2 · SPOOFING / INTEGRALNOŚĆ</span>
                  } @else if (anom.type === 'sensor_fault') {
                    <span class="text-amber-700 dark:text-amber-400 font-bold">▲ POZIOM 2 · USZKODZENIE / DRYFT SENSORA</span>
                  } @else {
                    <span class="text-sky-700 dark:text-sky-400 font-bold">◆ POZIOM 1 · ANOMALIA PRZESTRZENNA</span>
                  }
                  <span class="text-slate-400 dark:text-slate-500">·</span>
                  <span class="text-slate-700 dark:text-slate-300 font-semibold">Ryzyko: {{ getRiskCategoryLabel(anom) }}</span>
                  <span class="text-slate-400 dark:text-slate-500">·</span>
                  <span class="font-semibold text-slate-900 dark:text-slate-100">{{ anom.stationCode }} ({{ anom.region }})</span>
                  <span class="text-slate-400 dark:text-slate-500">·</span>
                  <span class="text-slate-500 dark:text-slate-400">{{ anom.time }}</span>
                </div>

                <div class="flex items-center gap-3">
                  <span class="text-xs font-mono tabular-nums text-slate-600 dark:text-slate-400">
                    Score: <strong class="text-slate-900 dark:text-slate-100">{{ anom.score.toFixed(3) }}</strong>
                  </span>
                  <button
                    type="button"
                    (click)="store.toggleAnomalyResolved(anom.anomalyId)"
                    class="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium border border-slate-200 dark:border-slate-700 rounded-md bg-white dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 cursor-pointer"
                  >
                    <mat-icon class="!text-sm !w-4 !h-4">
                      {{ anom.isResolved ? 'replay' : 'check_circle' }}
                    </mat-icon>
                    <span>{{ anom.isResolved ? 'Przywróć jako aktywny' : 'Oznacz jako rozwiązane' }}</span>
                  </button>
                </div>
              </div>

              <p class="text-xs text-slate-800 dark:text-slate-200 leading-relaxed">
                {{ anom.description }}
              </p>

              <div class="pt-2 border-t border-slate-200/80 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-600 dark:text-slate-400">
                <span>
                  Zmierzone PM2.5: <strong class="text-slate-900 dark:text-slate-100">{{ anom.details.measuredPm25.toFixed(1) }} µg/m³</strong>
                  (oczekiwane: {{ anom.details.expectedRange[0].toFixed(1) }}–{{ anom.details.expectedRange[1].toFixed(1) }} µg/m³)
                </span>
                <span>
                  Podpis Ed25519:
                  @if (anom.details.signatureOk) {
                    <strong class="text-emerald-700 dark:text-emerald-400">POPRAWNY</strong>
                  } @else {
                    <strong class="text-rose-700 dark:text-rose-400">ODRZUCONY</strong>
                  }
                </span>
                <span>Reakcja: {{ anom.details.mitigationAction }}</span>
              </div>
              </div>
            }
          </div>
        }
      </section>

      <!-- Generator / Master Prompt for Energy Sector (Go + Rust + UI/UX) -->
      <section
        data-testid="energy-master-prompt-card"
        class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4 transition-colors duration-200"
      >
        <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 pb-4 border-b border-slate-200 dark:border-slate-800">
          <div>
            <p class="text-xs font-mono text-sky-700 dark:text-sky-400 font-semibold">
              Transfer Architektury Zero Trust → Sektor Energetyczny (Smart Grid / GPZ / OZE / SCADA)
            </p>
            <h2 class="text-base font-bold text-slate-900 dark:text-slate-100 mt-0.5">
              Master Prompt dla Sektora Energetycznego — Nowy System i UI/UX w Go (Golang) oraz Rust
            </h2>
            <p class="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Kompletny prompt inżynierski do wygenerowania analogicznego systemu Zero Trust (Ed25519 + mTLS + WORM + Dwupoziomowa Detekcja Anomalii FDI / PMU / IEC 61850 + Kokpit Dyspozytorski UI/UX) w językach Rust i Go.
            </p>
          </div>
          <div class="flex items-center gap-2 shrink-0">
            <button
              type="button"
              (click)="copyEnergyMasterPrompt()"
              class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white bg-slate-900 dark:bg-sky-600 hover:bg-slate-800 dark:hover:bg-sky-500 rounded-lg cursor-pointer whitespace-nowrap"
            >
              <mat-icon class="!text-sm !w-4 !h-4">
                {{ promptCopied() ? 'check' : 'content_copy' }}
              </mat-icon>
              <span>{{ promptCopied() ? 'Skopiowano Master Prompt' : 'Kopiuj Master Prompt (Go + Rust)' }}</span>
            </button>
          </div>
        </div>

        <pre class="p-4 bg-slate-900 dark:bg-slate-950 border border-slate-800 text-slate-100 rounded-lg text-xs font-mono overflow-x-auto leading-relaxed max-h-[380px]">{{ energyMasterPrompt }}</pre>
      </section>
    </div>
  `,
})
export class AnomaliesView implements AfterViewInit, OnDestroy {
  readonly store = inject(TelemetryStore);
  private readonly platformId = inject(PLATFORM_ID);

  @ViewChild('rechartsPieHost', { static: false })
  rechartsPieHost?: ElementRef<HTMLDivElement>;

  @ViewChild('rechartsLineHost', { static: false })
  rechartsLineHost?: ElementRef<HTMLDivElement>;

  @ViewChild('rechartsScatterHost', { static: false })
  rechartsScatterHost?: ElementRef<HTMLDivElement>;

  private reactPieRoot: Root | null = null;
  private reactLineRoot: Root | null = null;
  private reactScatterRoot: Root | null = null;

  readonly pieGroupingMode = signal<'risk' | 'type'>('risk');
  readonly riskCategoryFilter = signal<'ALL' | AnomalyRiskCategory>('ALL');
  readonly levelFilter = signal<'ALL' | 1 | 2>('ALL');
  readonly typeFilter = signal<'ALL' | AnomalyType>('ALL');
  readonly searchQuery = signal<string>('');
  readonly showLineBreakdown = signal<boolean>(true);
  readonly scatterPairId = signal<ScatterStationPairId>('ALL_VS_USTKA');
  readonly promptCopied = signal<boolean>(false);

  readonly scatterPairOptions: readonly { id: ScatterStationPairId; label: string }[] = [
    { id: 'ALL_VS_USTKA', label: 'Wszystkie vs. Tło Ustki' },
    { id: 'USTKA_VS_GDANSK', label: 'Ustka ↔ Gdańsk' },
    { id: 'USTKA_VS_SLUPSK', label: 'Ustka ↔ Słupsk' },
    { id: 'GDANSK_EDGE_VS_GIOS', label: 'Gdańsk Edge ↔ GIOŚ' },
  ];

  readonly energyMasterPrompt = ENERGY_SECTOR_GO_RUST_MASTER_PROMPT;

  readonly weeklySummary = computed(() => {
    return computeAnomalyWeeklySummary(this.store.anomalies());
  });

  readonly riskCategorySummary = computed(() => {
    return computeAnomalyRiskCategorySummary(this.store.anomalies());
  });

  readonly monthlyTimeline = computed(() => {
    return computeMonthlyAnomalyTimeline(this.store.anomalies());
  });

  readonly scatterAnalysis = computed(() => {
    return computeStationCorrelationScatter(
      this.store.stations(),
      this.store.anomalies(),
      this.scatterPairId()
    );
  });

  readonly scatterOutliers = computed(() => {
    const analysis = this.scatterAnalysis();
    return [...analysis.spoofingPoints, ...analysis.sensorFaultPoints, ...analysis.physicalPoints].sort(
      (a, b) => b.residualPm25 - a.residualPm25
    );
  });

  readonly filteredAnomalies = computed(() => {
    return filterAnomalies(this.store.anomalies(), {
      level: this.levelFilter(),
      type: this.typeFilter(),
      riskCategory: this.riskCategoryFilter(),
      searchQuery: this.searchQuery(),
    });
  });

  constructor() {
    effect(() => {
      const mode = this.pieGroupingMode();
      const riskSlices = this.riskCategorySummary().slices;
      const typeSlices = this.weeklySummary().slices;
      const activeRisk = this.riskCategoryFilter();
      const activeType = this.typeFilter();
      const isDark = this.store.isDarkMode();
      this.renderRechartsPie(mode, riskSlices, typeSlices, activeRisk, activeType, isDark);
    });

    effect(() => {
      const timeline = this.monthlyTimeline();
      const showBreakdown = this.showLineBreakdown();
      const isDark = this.store.isDarkMode();
      this.renderRechartsLine(timeline.days, timeline.instabilityThreshold, showBreakdown, isDark);
    });

    effect(() => {
      const scatter = this.scatterAnalysis();
      const isDark = this.store.isDarkMode();
      this.renderRechartsScatter(scatter, isDark);
    });
  }

  ngAfterViewInit(): void {
    if (isPlatformBrowser(this.platformId)) {
      const isDark = this.store.isDarkMode();
      if (this.rechartsPieHost?.nativeElement) {
        this.reactPieRoot = createRoot(this.rechartsPieHost.nativeElement);
        this.renderRechartsPie(
          this.pieGroupingMode(),
          this.riskCategorySummary().slices,
          this.weeklySummary().slices,
          this.riskCategoryFilter(),
          this.typeFilter(),
          isDark
        );
      }
      if (this.rechartsLineHost?.nativeElement) {
        this.reactLineRoot = createRoot(this.rechartsLineHost.nativeElement);
        const timeline = this.monthlyTimeline();
        this.renderRechartsLine(
          timeline.days,
          timeline.instabilityThreshold,
          this.showLineBreakdown(),
          isDark
        );
      }
      if (this.rechartsScatterHost?.nativeElement) {
        this.reactScatterRoot = createRoot(this.rechartsScatterHost.nativeElement);
        this.renderRechartsScatter(this.scatterAnalysis(), isDark);
      }
    }
  }

  ngOnDestroy(): void {
    if (this.reactPieRoot) {
      this.reactPieRoot.unmount();
      this.reactPieRoot = null;
    }
    if (this.reactLineRoot) {
      this.reactLineRoot.unmount();
      this.reactLineRoot = null;
    }
    if (this.reactScatterRoot) {
      this.reactScatterRoot.unmount();
      this.reactScatterRoot = null;
    }
  }

  private renderRechartsPie(
    mode: 'risk' | 'type',
    riskSlices: AnomalyRiskCategorySlice[],
    typeSlices: AnomalyTypeStatSlice[],
    activeRisk: 'ALL' | AnomalyRiskCategory,
    activeType: 'ALL' | AnomalyType,
    isDark: boolean
  ): void {
    if (!this.reactPieRoot) return;

    const chartData =
      mode === 'risk'
        ? riskSlices.map((s) => ({
            name: s.shortLabel,
            fullName: s.label,
            value: s.count,
            percentage: s.percentage,
            colorHex: s.colorHex,
            riskCategory: s.category,
            type: undefined as AnomalyType | undefined,
          }))
        : typeSlices.map((s) => ({
            name: s.shortLabel,
            fullName: s.label,
            value: s.count,
            percentage: s.percentage,
            colorHex: s.colorHex,
            riskCategory: undefined as AnomalyRiskCategory | undefined,
            type: s.type,
          }));

    const cellElements = chartData.map((entry, idx) => {
      const isSelected =
        mode === 'risk'
          ? activeRisk === 'ALL' || activeRisk === entry.riskCategory
          : activeType === 'ALL' || activeType === entry.type;
      return React.createElement(Cell, {
        key: `cell-${idx}`,
        fill: entry.colorHex,
        stroke: isDark ? '#0f172a' : '#ffffff',
        strokeWidth: 2.5,
        fillOpacity: isSelected ? 1 : 0.4,
        style: { cursor: 'pointer', outline: 'none' },
      });
    });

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
        label: (props: {
          cx?: number;
          cy?: number;
          midAngle?: number;
          innerRadius?: number;
          outerRadius?: number;
          percent?: number;
        }) => {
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
        onClick: (data: { riskCategory?: AnomalyRiskCategory; type?: AnomalyType }) => {
          if (mode === 'risk' && data?.riskCategory) {
            this.toggleRiskCategoryFilter(data.riskCategory);
          } else if (mode === 'type' && data?.type) {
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

    this.reactPieRoot.render(chartElement);
  }

  private renderRechartsLine(
    days: AnomalyDailyPoint[],
    instabilityThreshold: number,
    showBreakdown: boolean,
    isDark: boolean
  ): void {
    if (!this.reactLineRoot) return;

    const gridColor = isDark ? '#1e293b' : '#e2e8f0';
    const axisColor = isDark ? '#334155' : '#cbd5e1';
    const tickColor = isDark ? '#94a3b8' : '#64748b';
    const totalStroke = isDark ? '#f8fafc' : '#0f172a';
    const dotOutline = isDark ? '#0f172a' : '#ffffff';

    const gridElement = React.createElement(CartesianGrid, {
      strokeDasharray: '3 3',
      stroke: gridColor,
      vertical: false,
    });

    const xAxisElement = React.createElement(
      XAxis as unknown as React.ComponentType<Record<string, unknown>>,
      {
        dataKey: 'shortDate',
        tick: { fontSize: 10, fontFamily: 'JetBrains Mono, monospace', fill: tickColor },
        axisLine: { stroke: axisColor },
        tickLine: { stroke: axisColor },
        interval: 1,
      }
    );

    const yAxisElement = React.createElement(
      YAxis as unknown as React.ComponentType<Record<string, unknown>>,
      {
        allowDecimals: false,
        domain: [0, 'auto'],
        tick: { fontSize: 11, fontFamily: 'JetBrains Mono, monospace', fill: tickColor },
        axisLine: { stroke: axisColor },
        tickLine: { stroke: axisColor },
        width: 32,
      }
    );

    const thresholdLineElement = React.createElement(
      ReferenceLine as unknown as React.ComponentType<Record<string, unknown>>,
      {
        y: instabilityThreshold,
        stroke: isDark ? '#fb7185' : '#e11d48',
        strokeDasharray: '4 4',
        strokeWidth: 1.5,
      }
    );

    const tooltipElement = React.createElement(Tooltip, {
      formatter: (value: unknown, name: unknown) => [`${String(value)} zdarzeń`, String(name)],
      labelFormatter: (label: unknown) => `Data: ${String(label)}.2026`,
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

    const totalLine = React.createElement(
      Line as unknown as React.ComponentType<Record<string, unknown>>,
      {
        key: 'line-total',
        type: 'monotone',
        dataKey: 'total',
        name: 'Suma dzienna',
        stroke: totalStroke,
        strokeWidth: 2.5,
        dot: { r: 3, fill: totalStroke, strokeWidth: 1, stroke: dotOutline },
        activeDot: { r: 5, fill: '#e11d48' },
        isAnimationActive: false,
      }
    );

    const children: React.ReactNode[] = [
      gridElement,
      xAxisElement,
      yAxisElement,
      thresholdLineElement,
      tooltipElement,
      totalLine,
    ];

    if (showBreakdown) {
      children.push(
        React.createElement(
          Line as unknown as React.ComponentType<Record<string, unknown>>,
          {
            key: 'line-spoofing',
            type: 'monotone',
            dataKey: 'spoofing',
            name: 'Spoofing (P2)',
            stroke: isDark ? '#fb7185' : '#e11d48',
            strokeWidth: 1.75,
            dot: false,
            isAnimationActive: false,
          }
        ),
        React.createElement(
          Line as unknown as React.ComponentType<Record<string, unknown>>,
          {
            key: 'line-fault',
            type: 'monotone',
            dataKey: 'sensorFault',
            name: 'Awaria czujnika (P2)',
            stroke: isDark ? '#fbbf24' : '#d97706',
            strokeWidth: 1.75,
            dot: false,
            isAnimationActive: false,
          }
        ),
        React.createElement(
          Line as unknown as React.ComponentType<Record<string, unknown>>,
          {
            key: 'line-physical',
            type: 'monotone',
            dataKey: 'physical',
            name: 'Przestrzenna (P1)',
            stroke: isDark ? '#38bdf8' : '#0284c7',
            strokeWidth: 1.5,
            dot: false,
            isAnimationActive: false,
          }
        )
      );
    }

    const lineChartElement = React.createElement(
      LineChart,
      {
        width: 820,
        height: 250,
        data: days,
        margin: { top: 12, right: 20, left: 4, bottom: 8 },
      },
      ...children
    );

    this.reactLineRoot.render(lineChartElement);
  }

  private renderRechartsScatter(analysis: StationScatterAnalysis, isDark: boolean): void {
    if (!this.reactScatterRoot) return;

    const gridColor = isDark ? '#1e293b' : '#e2e8f0';
    const axisColor = isDark ? '#334155' : '#cbd5e1';
    const tickColor = isDark ? '#94a3b8' : '#64748b';
    const dotStroke = isDark ? '#0f172a' : '#ffffff';

    const gridElement = React.createElement(CartesianGrid, {
      strokeDasharray: '3 3',
      stroke: gridColor,
    });

    const xAxisElement = React.createElement(
      XAxis as unknown as React.ComponentType<Record<string, unknown>>,
      {
        type: 'number',
        dataKey: 'xPm25',
        name: 'Referencja X',
        domain: [analysis.regressionSegment[0].x, analysis.xDomainMax],
        tickCount: 6,
        tick: { fontSize: 11, fontFamily: 'JetBrains Mono, monospace', fill: tickColor },
        axisLine: { stroke: axisColor },
        tickLine: { stroke: axisColor },
      }
    );

    const yAxisElement = React.createElement(
      YAxis as unknown as React.ComponentType<Record<string, unknown>>,
      {
        type: 'number',
        dataKey: 'yPm25',
        name: 'Stacja Y',
        domain: [0, analysis.yDomainMax],
        tickCount: 6,
        allowDecimals: false,
        tick: { fontSize: 11, fontFamily: 'JetBrains Mono, monospace', fill: tickColor },
        axisLine: { stroke: axisColor },
        tickLine: { stroke: axisColor },
        width: 44,
      }
    );

    const zAxisElement = React.createElement(
      ZAxis as unknown as React.ComponentType<Record<string, unknown>>,
      {
        type: 'number',
        dataKey: 'zSize',
        range: [55, 220],
      }
    );

    const regressionLineElement = React.createElement(
      ReferenceLine as unknown as React.ComponentType<Record<string, unknown>>,
      {
        segment: analysis.regressionSegment,
        stroke: isDark ? '#cbd5e1' : '#0f172a',
        strokeDasharray: '5 4',
        strokeWidth: 1.5,
      }
    );

    const tooltipElement = React.createElement(Tooltip, {
      cursor: { strokeDasharray: '3 3', stroke: '#94a3b8' },
      content: (tooltipProps: {
        active?: boolean;
        payload?: readonly { payload?: StationScatterPoint }[];
      }) => {
        if (!tooltipProps.active || !tooltipProps.payload || tooltipProps.payload.length === 0) {
          return null;
        }
        const pt = tooltipProps.payload[0]?.payload;
        if (!pt) return null;
        return React.createElement(
          'div',
          {
            style: {
              backgroundColor: '#0f172a',
              border: '1px solid #334155',
              borderRadius: '8px',
              padding: '8px 10px',
              color: '#f8fafc',
              fontSize: '11px',
              fontFamily: 'JetBrains Mono, monospace',
              maxWidth: '280px',
            },
          },
          React.createElement(
            'div',
            { style: { fontWeight: 700, marginBottom: '4px', color: '#ffffff' } },
            `${pt.stationCode} · ${pt.categoryLabel}`
          ),
          React.createElement(
            'div',
            { style: { color: '#cbd5e1' } },
            `Ref (${pt.referenceCode}): ${pt.xPm25.toFixed(1)} µg/m³`
          ),
          React.createElement(
            'div',
            { style: { color: '#ffffff' } },
            `Odczyt (${pt.stationCode}): ${pt.yPm25.toFixed(1)} µg/m³`
          ),
          React.createElement(
            'div',
            { style: { color: '#fbbf24' } },
            `Model: ${pt.expectedYPm25.toFixed(1)} · Δ = ${pt.residualPm25.toFixed(1)} µg/m³`
          ),
          React.createElement(
            'div',
            { style: { color: pt.signatureOk ? '#34d399' : '#fb7185', marginTop: '3px' } },
            `Podpis Ed25519: ${pt.signatureOk ? 'POPRAWNY' : 'ODRZUCONY (SPOOFING)'}`
          )
        );
      },
    });

    const handleScatterClick = (entry: { payload?: StationScatterPoint } & Partial<StationScatterPoint>) => {
      const code = entry?.payload?.stationCode ?? entry?.stationCode;
      if (code) {
        this.filterByScatterStation(code);
      }
    };

    const normalScatter = React.createElement(
      Scatter as unknown as React.ComponentType<Record<string, unknown>>,
      {
        key: 'scatter-normal',
        name: 'Normalne (zgodne)',
        data: analysis.normalPoints,
        fill: '#10b981',
        fillOpacity: 0.82,
        stroke: dotStroke,
        strokeWidth: 1,
        isAnimationActive: false,
        onClick: handleScatterClick,
      }
    );

    const physicalScatter = React.createElement(
      Scatter as unknown as React.ComponentType<Record<string, unknown>>,
      {
        key: 'scatter-physical',
        name: 'Przestrzenne (P1)',
        data: analysis.physicalPoints,
        fill: isDark ? '#38bdf8' : '#0284c7',
        fillOpacity: 0.92,
        stroke: dotStroke,
        strokeWidth: 1.5,
        isAnimationActive: false,
        onClick: handleScatterClick,
      }
    );

    const faultScatter = React.createElement(
      Scatter as unknown as React.ComponentType<Record<string, unknown>>,
      {
        key: 'scatter-fault',
        name: 'Awaria czujnika (P2)',
        data: analysis.sensorFaultPoints,
        fill: isDark ? '#fbbf24' : '#d97706',
        fillOpacity: 0.95,
        stroke: dotStroke,
        strokeWidth: 1.5,
        isAnimationActive: false,
        onClick: handleScatterClick,
      }
    );

    const spoofingScatter = React.createElement(
      Scatter as unknown as React.ComponentType<Record<string, unknown>>,
      {
        key: 'scatter-spoofing',
        name: 'Spoofing / MITM (P2)',
        data: analysis.spoofingPoints,
        fill: isDark ? '#fb7185' : '#e11d48',
        fillOpacity: 1,
        stroke: isDark ? '#fecdd3' : '#881337',
        strokeWidth: 2,
        isAnimationActive: false,
        onClick: handleScatterClick,
      }
    );

    const scatterChartElement = React.createElement(
      ScatterChart,
      {
        width: 820,
        height: 300,
        margin: { top: 18, right: 28, bottom: 18, left: 8 },
      },
      gridElement,
      xAxisElement,
      yAxisElement,
      zAxisElement,
      regressionLineElement,
      tooltipElement,
      normalScatter,
      physicalScatter,
      faultScatter,
      spoofingScatter
    );

    this.reactScatterRoot.render(scatterChartElement);
  }

  setScatterPair(pairId: ScatterStationPairId): void {
    this.scatterPairId.set(pairId);
  }

  filterByScatterStation(stationCode: string): void {
    this.levelFilter.set('ALL');
    this.typeFilter.set('ALL');
    this.riskCategoryFilter.set('ALL');
    this.searchQuery.set(stationCode);
  }

  setPieGroupingMode(mode: 'risk' | 'type'): void {
    this.pieGroupingMode.set(mode);
    if (mode === 'risk') {
      this.typeFilter.set('ALL');
    } else {
      this.riskCategoryFilter.set('ALL');
    }
  }

  getRiskCategoryLabel(anom: Pick<AnomalyRecord, 'type' | 'details'>): AnomalyRiskCategory {
    return classifyAnomalyRiskCategory(anom);
  }

  toggleLineBreakdown(): void {
    this.showLineBreakdown.update((v) => !v);
  }

  copyEnergyMasterPrompt(): void {
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      navigator.clipboard.writeText(this.energyMasterPrompt).catch(() => undefined);
    }
    this.promptCopied.set(true);
    this.store.showToast(
      'success',
      'Skopiowano Master Prompt (Go + Rust)',
      'Specyfikacja UX i architektury Zero Trust dla energetyki jest gotowa w schowku.'
    );
  }

  setLevelFilter(level: 'ALL' | 1 | 2): void {
    this.levelFilter.set(level);
    this.typeFilter.set('ALL');
    this.riskCategoryFilter.set('ALL');
  }

  setTypeFilter(type: 'ALL' | AnomalyType): void {
    this.typeFilter.set(type);
  }

  toggleTypeFilter(type: AnomalyType): void {
    if (this.typeFilter() === type) {
      this.typeFilter.set('ALL');
    } else {
      this.levelFilter.set('ALL');
      this.riskCategoryFilter.set('ALL');
      this.typeFilter.set(type);
    }
  }

  setRiskCategoryFilter(category: 'ALL' | AnomalyRiskCategory): void {
    this.riskCategoryFilter.set(category);
  }

  toggleRiskCategoryFilter(category: AnomalyRiskCategory): void {
    if (this.riskCategoryFilter() === category) {
      this.riskCategoryFilter.set('ALL');
    } else {
      this.levelFilter.set('ALL');
      this.typeFilter.set('ALL');
      this.riskCategoryFilter.set(category);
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
    this.riskCategoryFilter.set('ALL');
    this.searchQuery.set('');
  }
}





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
  input,
  output,
  signal,
} from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import * as React from 'react';
import { createRoot, Root } from 'react-dom/client';
import {
  Area,
  CartesianGrid,
  ComposedChart,
  Line,
  ReferenceLine,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  AqiSafetyThresholds,
  LastHourAqiPoint,
  LastHourPomorskieAqiSummary,
  PomeranianRegion,
  StationNode,
  buildLastHourPomorskieAqiSeries,
} from '../core/zero-trust-engine';

@Component({
  selector: 'app-recharts-last-hour-aqi-panel',
  imports: [MatIconModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @let s = summary();
    <section
      data-testid="recharts-last-hour-aqi-section"
      aria-label="Odczyty AQI z ostatniej godziny dla województwa pomorskiego (Recharts)"
      class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5 transition-colors duration-200"
    >
      <!-- Header & Controls -->
      <div class="flex flex-col xl:flex-row xl:items-center xl:justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
        <div>
          <p class="text-xs font-mono text-slate-500 dark:text-slate-400">
            Recharts · Województwo Pomorskie (Ustka · Słupsk · Trójmiasto) · Krok 5 min
          </p>
          <h2 class="text-base font-bold text-slate-900 dark:text-slate-100 mt-0.5">
            Odczyty AQI z Ostatniej Godziny — Region Pomorskie (Recharts)
          </h2>
          <p class="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Okno: <span class="font-mono tabular-nums">{{ s.windowLabel }}</span>
            · Uwzględniono {{ s.trustedStationCount }} zweryfikowanych stacji
            @if (s.excludedUntrustedCount > 0) {
              <span> · Odseparowano {{ s.excludedUntrustedCount }} stację z naruszeniem Zero Trust</span>
            }
          </p>
        </div>

        <div class="flex flex-wrap items-center gap-2 shrink-0">
          <div
            class="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg"
            role="group"
            aria-label="Tryb serii Recharts dla ostatniej godziny"
          >
            <button
              type="button"
              data-testid="recharts-1h-mode-subregions"
              (click)="chartMode.set('subregions')"
              [class]="
                chartMode() === 'subregions'
                  ? 'px-3 py-1.5 text-xs font-semibold rounded-md bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs transition-colors whitespace-nowrap shrink-0 cursor-pointer'
                  : 'px-3 py-1.5 text-xs font-medium rounded-md text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap shrink-0 cursor-pointer'
              "
            >
              Subregiony + Średnia
            </button>
            <button
              type="button"
              data-testid="recharts-1h-mode-corridor"
              (click)="chartMode.set('corridor')"
              [class]="
                chartMode() === 'corridor'
                  ? 'px-3 py-1.5 text-xs font-semibold rounded-md bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs transition-colors whitespace-nowrap shrink-0 cursor-pointer'
                  : 'px-3 py-1.5 text-xs font-medium rounded-md text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap shrink-0 cursor-pointer'
              "
            >
              Średnia + Zakres Min/Max
            </button>
          </div>

          <button
            type="button"
            data-testid="recharts-1h-toggle-thresholds"
            [attr.aria-pressed]="showThresholds()"
            (click)="toggleThresholds()"
            [class]="
              showThresholds()
                ? 'inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/60 text-amber-900 dark:text-amber-300 hover:bg-amber-100 dark:hover:bg-amber-900/60 transition-colors whitespace-nowrap shrink-0 cursor-pointer'
                : 'inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer'
            "
          >
            <mat-icon class="!text-sm !w-4 !h-4 leading-none">tune</mat-icon>
            <span>{{ showThresholds() ? 'Progi AQI: Wł.' : 'Progi AQI: Wył.' }}</span>
          </button>
        </div>
      </div>

      <!-- 4-Card 1h KPI Strip -->
      <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-3.5 bg-slate-50/60 dark:bg-slate-950/60">
          <div class="text-xs text-slate-500 dark:text-slate-400 font-medium">Bieżący AQI (Pomorskie)</div>
          <div class="mt-1.5 flex items-baseline gap-2">
            <span
              data-testid="recharts-1h-current-aqi"
              [class]="
                s.currentPomorskieAqi > s.criticalThreshold
                  ? 'text-2xl font-bold font-mono tabular-nums text-rose-700 dark:text-rose-400'
                  : s.currentPomorskieAqi > s.warningThreshold
                    ? 'text-2xl font-bold font-mono tabular-nums text-amber-700 dark:text-amber-400'
                    : 'text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100'
              "
            >
              {{ s.currentPomorskieAqi }}
            </span>
            <span class="text-xs font-mono text-slate-500 dark:text-slate-400">indeks AQI</span>
          </div>
          <p class="mt-1 text-[11px] font-mono text-slate-600 dark:text-slate-400 tabular-nums">
            {{ selectedRegion() === 'ALL' ? 'Całe województwo' : 'Filtr: ' + selectedRegion() }}
          </p>
        </div>

        <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-3.5 bg-slate-50/60 dark:bg-slate-950/60">
          <div class="text-xs text-slate-500 dark:text-slate-400 font-medium">Średnia 60 min</div>
          <div class="mt-1.5 flex items-baseline gap-2">
            <span class="text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
              {{ s.avg1hAqi }}
            </span>
            <span class="text-xs font-mono text-slate-500 dark:text-slate-400">AQI (13 próbek)</span>
          </div>
          <p class="mt-1 text-[11px] font-mono text-slate-600 dark:text-slate-400 tabular-nums">
            Min {{ s.min1hAqi }} · Max {{ s.max1hAqi }}
          </p>
        </div>

        <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-3.5 bg-slate-50/60 dark:bg-slate-950/60">
          <div class="text-xs text-slate-500 dark:text-slate-400 font-medium">Rozpiętość w pasie (60 min)</div>
          <div class="mt-1.5 flex items-baseline gap-2">
            <span class="text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
              {{ s.fluctuationSpreadAqi }}
            </span>
            <span class="text-xs font-mono text-slate-500 dark:text-slate-400">pkt AQI (Max–Min)</span>
          </div>
          <p class="mt-1 text-[11px] font-mono text-slate-600 dark:text-slate-400 tabular-nums">
            Amplituda między stacjami regionu
          </p>
        </div>

        <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-3.5 bg-slate-50/60 dark:bg-slate-950/60">
          <div class="text-xs text-slate-500 dark:text-slate-400 font-medium">Zmiana w ostatniej godzinie</div>
          <div class="mt-1.5 flex items-baseline gap-2">
            <span
              [class]="
                s.delta1hAqi > 0
                  ? 'text-2xl font-bold font-mono tabular-nums text-amber-700 dark:text-amber-400'
                  : 'text-2xl font-bold font-mono tabular-nums text-emerald-700 dark:text-emerald-400'
              "
            >
              {{ s.delta1hAqi > 0 ? '+' + s.delta1hAqi : s.delta1hAqi }}
            </span>
            <span class="text-xs font-mono text-slate-500 dark:text-slate-400">pkt vs -60 min</span>
          </div>
          <p class="mt-1 text-[11px] font-mono text-slate-600 dark:text-slate-400 tabular-nums">
            Próg ostrz. {{ s.warningThreshold }} · kryt. {{ s.criticalThreshold }}
          </p>
        </div>
      </div>

      <!-- Recharts ComposedChart Container -->
      <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-4 bg-slate-50/40 dark:bg-slate-950/50 space-y-3">
        <div class="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
          <div class="flex flex-wrap items-center gap-4">
            <span class="inline-flex items-center gap-1.5 font-semibold text-slate-900 dark:text-slate-100">
              <span class="w-3 h-1 bg-sky-600 dark:bg-sky-400 inline-block"></span>
              <span>Pomorskie (średnia)</span>
            </span>
            @if (chartMode() === 'subregions') {
              <span class="inline-flex items-center gap-1.5 text-emerald-700 dark:text-emerald-400">
                <span class="w-3 h-0.5 bg-emerald-600 inline-block"></span>
                <span>Ustka (Tło)</span>
              </span>
              <span class="inline-flex items-center gap-1.5 text-sky-700 dark:text-sky-400">
                <span class="w-3 h-0.5 bg-sky-600 inline-block"></span>
                <span>Słupsk</span>
              </span>
              <span class="inline-flex items-center gap-1.5 text-amber-700 dark:text-amber-400">
                <span class="w-3 h-0.5 bg-amber-600 inline-block"></span>
                <span>Trójmiasto</span>
              </span>
            } @else {
              <span class="inline-flex items-center gap-1.5 text-rose-700 dark:text-rose-400">
                <span class="w-3 h-0.5 bg-rose-600 inline-block"></span>
                <span>Maksimum w pasie</span>
              </span>
              <span class="inline-flex items-center gap-1.5 text-emerald-700 dark:text-emerald-400">
                <span class="w-3 h-0.5 bg-emerald-600 inline-block"></span>
                <span>Minimum w pasie</span>
              </span>
            }
          </div>
          @if (showThresholds()) {
            <span class="text-[11px] text-amber-700 dark:text-amber-400 tabular-nums">
              --- Ostrz. {{ s.warningThreshold }} · --- Kryt. {{ s.criticalThreshold }}
            </span>
          }
        </div>

        <div #chartWrapper class="w-full">
          <div
            #rechartsHost
            data-testid="recharts-last-hour-aqi-chart"
            aria-label="Wykres Recharts odczytów AQI z ostatniej godziny dla województwa pomorskiego"
            class="w-full min-h-[260px] flex items-center justify-center"
          ></div>
        </div>
      </div>

      <!-- Clickable Subregion Breakdown Strip -->
      <div class="grid grid-cols-1 md:grid-cols-3 gap-3">
        @for (rm of s.regionMetrics; track rm.region) {
          <button
            type="button"
            [attr.data-testid]="'recharts-1h-region-card-' + rm.region"
            (click)="onRegionCardClick(rm.region)"
            [class]="
              selectedRegion() === rm.region
                ? 'text-left border border-sky-500 dark:border-sky-400 bg-sky-50/70 dark:bg-sky-950/40 rounded-lg p-3.5 transition-colors cursor-pointer'
                : 'text-left border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/50 hover:bg-slate-100/80 dark:hover:bg-slate-800/60 rounded-lg p-3.5 transition-colors cursor-pointer'
            "
          >
            <div class="flex items-center justify-between gap-2">
              <span class="inline-flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
                <span class="w-2.5 h-2.5 rounded-xs shrink-0" [style.backgroundColor]="rm.colorHex"></span>
                <span>{{ rm.region }}</span>
              </span>
              <span class="text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                {{ rm.stationCount }} stacje
              </span>
            </div>
            <div class="mt-2 flex items-baseline justify-between gap-2 font-mono tabular-nums">
              <span class="text-lg font-bold text-slate-900 dark:text-slate-100">
                AQI {{ rm.currentAqi }}
              </span>
              <span class="text-[11px] text-slate-600 dark:text-slate-400">
                Śr. {{ rm.avg1hAqi }} ({{ rm.min1hAqi }}–{{ rm.max1hAqi }}) ·
                <strong
                  [class]="
                    rm.delta1hAqi > 0
                      ? 'text-amber-700 dark:text-amber-400'
                      : 'text-emerald-700 dark:text-emerald-400'
                  "
                >
                  {{ rm.delta1hAqi > 0 ? '+' + rm.delta1hAqi : rm.delta1hAqi }}
                </strong>
              </span>
            </div>
          </button>
        }
      </div>
    </section>
  `,
})
export class RechartsLastHourAqiPanel implements AfterViewInit, OnDestroy {
  readonly stations = input.required<readonly StationNode[]>();
  readonly selectedRegion = input<'ALL' | PomeranianRegion>('ALL');
  readonly thresholds = input.required<AqiSafetyThresholds>();
  readonly isDark = input<boolean>(false);
  readonly regionSelected = output<'ALL' | PomeranianRegion>();

  @ViewChild('chartWrapper') private chartWrapperRef?: ElementRef<HTMLDivElement>;
  @ViewChild('rechartsHost') private rechartsHostRef?: ElementRef<HTMLDivElement>;

  private readonly platformId = inject(PLATFORM_ID);
  private readonly viewReady = signal<boolean>(false);
  private readonly containerWidth = signal<number>(820);

  readonly chartMode = signal<'subregions' | 'corridor'>('subregions');
  readonly showThresholds = signal<boolean>(true);

  readonly summary = computed<LastHourPomorskieAqiSummary>(() => {
    const th = this.thresholds();
    return buildLastHourPomorskieAqiSeries(this.stations(), {
      regionFilter: this.selectedRegion(),
      warningThreshold: th.warningThreshold,
      criticalThreshold: th.criticalThreshold,
    });
  });

  private reactRoot: Root | null = null;
  private resizeObserver: ResizeObserver | null = null;

  constructor() {
    effect(() => {
      const currentSummary = this.summary();
      const mode = this.chartMode();
      const thresholdsVisible = this.showThresholds();
      const dark = this.isDark();
      const width = this.containerWidth();
      const ready = this.viewReady();

      if (!ready || !isPlatformBrowser(this.platformId)) {
        return;
      }

      this.renderRechartsChart(currentSummary, mode, thresholdsVisible, dark, width);
    });
  }

  ngAfterViewInit(): void {
    if (!isPlatformBrowser(this.platformId)) {
      return;
    }

    const wrapper = this.chartWrapperRef?.nativeElement;
    if (wrapper) {
      const rect = wrapper.getBoundingClientRect();
      if (rect.width > 120) {
        this.containerWidth.set(Math.round(rect.width));
      }
      if (typeof ResizeObserver !== 'undefined') {
        this.resizeObserver = new ResizeObserver((entries) => {
          for (const entry of entries) {
            const w = Math.round(entry.contentRect.width);
            if (w > 120 && Math.abs(w - this.containerWidth()) > 4) {
              this.containerWidth.set(w);
            }
          }
        });
        this.resizeObserver.observe(wrapper);
      }
    }

    if (this.rechartsHostRef?.nativeElement) {
      this.reactRoot = createRoot(this.rechartsHostRef.nativeElement);
    }

    this.viewReady.set(true);
  }

  ngOnDestroy(): void {
    this.resizeObserver?.disconnect();
    this.resizeObserver = null;
    if (this.reactRoot) {
      this.reactRoot.unmount();
      this.reactRoot = null;
    }
  }

  toggleThresholds(): void {
    this.showThresholds.update((v) => !v);
  }

  onRegionCardClick(region: PomeranianRegion): void {
    this.regionSelected.emit(this.selectedRegion() === region ? 'ALL' : region);
  }

  private renderRechartsChart(
    summary: LastHourPomorskieAqiSummary,
    mode: 'subregions' | 'corridor',
    showThresholds: boolean,
    isDark: boolean,
    rawWidth: number
  ): void {
    if (!this.reactRoot) return;

    const chartWidth = Math.max(280, rawWidth);
    const chartHeight = 260;

    const gridColor = isDark ? '#1e293b' : '#e2e8f0';
    const axisColor = isDark ? '#334155' : '#cbd5e1';
    const tickColor = isDark ? '#94a3b8' : '#64748b';
    const areaStroke = isDark ? '#38bdf8' : '#0284c7';
    const areaFill = isDark ? 'rgba(56, 189, 248, 0.2)' : 'rgba(2, 132, 199, 0.14)';

    const maxSeriesVal = Math.max(
      ...summary.points.map((p) =>
        Math.max(
          p.pomorskieAvgAqi,
          p.ustkaAqi,
          p.slupskAqi,
          p.trojmiastoAqi,
          p.corridorMaxAqi
        )
      ),
      showThresholds ? summary.warningThreshold + 8 : 30
    );
    const yDomainMax = Math.ceil((maxSeriesVal * 1.15) / 10) * 10;

    const children: React.ReactNode[] = [
      React.createElement(CartesianGrid, {
        key: 'grid',
        strokeDasharray: '3 3',
        stroke: gridColor,
        vertical: false,
      }),
      React.createElement(
        XAxis as unknown as React.ComponentType<Record<string, unknown>>,
        {
          key: 'xaxis',
          dataKey: 'timeLabel',
          tick: { fontSize: 10, fontFamily: 'JetBrains Mono, monospace', fill: tickColor },
          axisLine: { stroke: axisColor },
          tickLine: { stroke: axisColor },
          interval: chartWidth < 460 ? 2 : 1,
        }
      ),
      React.createElement(
        YAxis as unknown as React.ComponentType<Record<string, unknown>>,
        {
          key: 'yaxis',
          allowDecimals: false,
          domain: [0, yDomainMax],
          tick: { fontSize: 10, fontFamily: 'JetBrains Mono, monospace', fill: tickColor },
          axisLine: { stroke: axisColor },
          tickLine: { stroke: axisColor },
          width: 34,
        }
      ),
      React.createElement(Tooltip, {
        key: 'tooltip',
        content: (tooltipProps: {
          active?: boolean;
          payload?: readonly { payload?: LastHourAqiPoint }[];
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
                minWidth: '200px',
              },
            },
            React.createElement(
              'div',
              {
                style: {
                  fontWeight: 700,
                  marginBottom: '4px',
                  paddingBottom: '4px',
                  borderBottom: '1px solid #334155',
                  color: '#ffffff',
                },
              },
              `${pt.timeLabel} UTC · Pomorskie`
            ),
            React.createElement(
              'div',
              { style: { color: '#38bdf8', fontWeight: 700 } },
              `Pomorskie (śr.): AQI ${pt.pomorskieAvgAqi}`
            ),
            React.createElement(
              'div',
              { style: { color: '#34d399' } },
              `Ustka (Tło): AQI ${pt.ustkaAqi}`
            ),
            React.createElement(
              'div',
              { style: { color: '#7dd3fc' } },
              `Słupsk: AQI ${pt.slupskAqi}`
            ),
            React.createElement(
              'div',
              { style: { color: '#fbbf24' } },
              `Trójmiasto: AQI ${pt.trojmiastoAqi}`
            ),
            React.createElement(
              'div',
              { style: { color: '#cbd5e1', marginTop: '3px' } },
              `Zakres stacji: ${pt.corridorMinAqi}–${pt.corridorMaxAqi} AQI`
            )
          );
        },
      }),
      React.createElement(
        Area as unknown as React.ComponentType<Record<string, unknown>>,
        {
          key: 'area-pomorskie-avg',
          type: 'monotone',
          dataKey: 'pomorskieAvgAqi',
          name: 'Pomorskie (średnia)',
          stroke: areaStroke,
          strokeWidth: 2.5,
          fill: areaFill,
          dot: { r: 2.5, fill: areaStroke, strokeWidth: 0 },
          activeDot: { r: 4.5, fill: areaStroke },
          isAnimationActive: false,
        }
      ),
    ];

    if (mode === 'subregions') {
      children.push(
        React.createElement(
          Line as unknown as React.ComponentType<Record<string, unknown>>,
          {
            key: 'line-ustka',
            type: 'monotone',
            dataKey: 'ustkaAqi',
            name: 'Ustka (Tło)',
            stroke: isDark ? '#34d399' : '#059669',
            strokeWidth: 1.75,
            dot: false,
            isAnimationActive: false,
          }
        ),
        React.createElement(
          Line as unknown as React.ComponentType<Record<string, unknown>>,
          {
            key: 'line-slupsk',
            type: 'monotone',
            dataKey: 'slupskAqi',
            name: 'Słupsk',
            stroke: isDark ? '#7dd3fc' : '#0369a1',
            strokeWidth: 1.75,
            strokeDasharray: '4 3',
            dot: false,
            isAnimationActive: false,
          }
        ),
        React.createElement(
          Line as unknown as React.ComponentType<Record<string, unknown>>,
          {
            key: 'line-trojmiasto',
            type: 'monotone',
            dataKey: 'trojmiastoAqi',
            name: 'Trójmiasto',
            stroke: isDark ? '#fbbf24' : '#d97706',
            strokeWidth: 2,
            dot: false,
            isAnimationActive: false,
          }
        )
      );
    } else {
      children.push(
        React.createElement(
          Line as unknown as React.ComponentType<Record<string, unknown>>,
          {
            key: 'line-corridor-max',
            type: 'monotone',
            dataKey: 'corridorMaxAqi',
            name: 'Maksimum w pasie',
            stroke: isDark ? '#fb7185' : '#e11d48',
            strokeWidth: 1.85,
            dot: false,
            isAnimationActive: false,
          }
        ),
        React.createElement(
          Line as unknown as React.ComponentType<Record<string, unknown>>,
          {
            key: 'line-corridor-min',
            type: 'monotone',
            dataKey: 'corridorMinAqi',
            name: 'Minimum w pasie',
            stroke: isDark ? '#34d399' : '#059669',
            strokeWidth: 1.65,
            strokeDasharray: '4 3',
            dot: false,
            isAnimationActive: false,
          }
        )
      );
    }

    if (showThresholds) {
      if (summary.warningThreshold <= yDomainMax) {
        children.push(
          React.createElement(
            ReferenceLine as unknown as React.ComponentType<Record<string, unknown>>,
            {
              key: 'ref-warning',
              y: summary.warningThreshold,
              stroke: isDark ? '#fbbf24' : '#d97706',
              strokeDasharray: '5 4',
              strokeWidth: 1.4,
            }
          )
        );
      }
      if (summary.criticalThreshold <= yDomainMax) {
        children.push(
          React.createElement(
            ReferenceLine as unknown as React.ComponentType<Record<string, unknown>>,
            {
              key: 'ref-critical',
              y: summary.criticalThreshold,
              stroke: isDark ? '#fb7185' : '#e11d48',
              strokeDasharray: '3 3',
              strokeWidth: 1.4,
            }
          )
        );
      }
    }

    const chart = React.createElement(
      ComposedChart as unknown as React.ComponentType<Record<string, unknown>>,
      {
        width: chartWidth,
        height: chartHeight,
        data: summary.points,
        margin: { top: 10, right: 16, left: 0, bottom: 4 },
      },
      ...children
    );

    this.reactRoot.render(chart);
  }
}

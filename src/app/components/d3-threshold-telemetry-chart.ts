import { isPlatformBrowser } from '@angular/common';
import {
  ChangeDetectionStrategy,
  Component,
  ElementRef,
  PLATFORM_ID,
  effect,
  inject,
  input,
  output,
  signal,
  viewChild,
} from '@angular/core';
import * as d3 from 'd3';
import {
  TelemetryThresholdComparisonRow,
  TelemetryThresholdComparisonSummary,
} from '../core/zero-trust-engine';

interface ThresholdTooltipState {
  row: TelemetryThresholdComparisonRow;
  topPx: number;
  leftPct: number;
}

@Component({
  selector: 'app-d3-threshold-telemetry-chart',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="relative w-full" data-testid="d3-threshold-chart-container">
      @if (summary().rows.length === 0) {
        <div class="h-[240px] border border-dashed border-slate-300 dark:border-slate-700 rounded-lg bg-slate-50/70 dark:bg-slate-950/60 flex items-center justify-center text-xs text-slate-500 dark:text-slate-400">
          Brak dostępnych stacji telemetrycznych do porównania z progami AQI.
        </div>
      } @else {
        <div class="flex flex-wrap items-center gap-x-4 gap-y-1.5 mb-2 text-[11px] font-mono text-slate-600 dark:text-slate-400">
          <span class="inline-flex items-center gap-1.5">
            <span class="w-2.5 h-2.5 rounded-sm bg-emerald-500"></span>
            <span>W normie</span>
          </span>
          <span class="inline-flex items-center gap-1.5">
            <span class="w-2.5 h-2.5 rounded-sm bg-amber-500"></span>
            <span>Przekroczony próg ostrzegawczy</span>
          </span>
          <span class="inline-flex items-center gap-1.5">
            <span class="w-2.5 h-2.5 rounded-sm bg-rose-500"></span>
            <span>Przekroczony próg krytyczny</span>
          </span>
          <span class="inline-flex items-center gap-1.5">
            <span class="w-2.5 h-2.5 rounded-sm bg-slate-500/70 border border-slate-400 dark:border-slate-500"></span>
            <span>Odrzucone Zero Trust (kreskowanie)</span>
          </span>
        </div>

        <div
          #chartWrapper
          class="relative w-full select-none"
          [style.height.px]="chartHeightPx()"
        >
          <svg
            #svgHost
            data-testid="d3-threshold-telemetry-svg"
            class="w-full h-full overflow-visible"
            role="img"
            aria-label="Wykres D3 porównujący bieżącą telemetrię AQI oraz podgląd symulacji względem skonfigurowanych progów alarmowych"
          ></svg>

          @if (hoverState(); as hover) {
            <div
              data-testid="d3-threshold-tooltip"
              class="pointer-events-none absolute z-20 w-72 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg shadow-md p-3 text-xs font-mono"
              [style.top.px]="hover.topPx"
              [style.left.%]="hover.leftPct"
              [style.transform]="hover.leftPct > 58 ? 'translateX(calc(-100% - 12px))' : 'translateX(12px)'"
            >
              <div class="flex items-center justify-between gap-2 pb-1.5 mb-1.5 border-b border-slate-200 dark:border-slate-700">
                <span class="font-bold text-slate-900 dark:text-slate-100 truncate">{{ hover.row.label }}</span>
                <span class="text-[11px] font-semibold shrink-0" [style.color]="hover.row.colorHex">
                  {{ hover.row.tierLabel }}
                </span>
              </div>
              <div class="space-y-1 text-[11px]">
                <div class="flex items-center justify-between text-slate-600 dark:text-slate-400">
                  <span>Region / Źródło</span>
                  <span class="text-slate-900 dark:text-slate-100">{{ hover.row.region }} · {{ hover.row.sourceLabel }}</span>
                </div>
                <div class="flex items-center justify-between text-slate-600 dark:text-slate-400 tabular-nums">
                  <span>Indeks AQI</span>
                  <span class="font-bold text-slate-900 dark:text-slate-100">{{ hover.row.aqi }} ({{ hover.row.aqiCategory }})</span>
                </div>
                <div class="flex items-center justify-between text-slate-600 dark:text-slate-400 tabular-nums">
                  <span>Pył PM2.5 / PM10</span>
                  <span class="text-slate-900 dark:text-slate-100">{{ hover.row.pm25.toFixed(1) }} / {{ hover.row.pm10.toFixed(1) }} µg/m³</span>
                </div>
                <div class="pt-1 mt-1 border-t border-slate-100 dark:border-slate-800 flex items-center justify-between tabular-nums">
                  <span class="text-amber-700 dark:text-amber-400">Δ próg ostrz. ({{ summary().thresholds.warningThreshold }})</span>
                  <span class="font-semibold text-slate-900 dark:text-slate-100">
                    {{ hover.row.deltaToWarning > 0 ? '+' + hover.row.deltaToWarning : hover.row.deltaToWarning }} AQI
                  </span>
                </div>
                <div class="flex items-center justify-between tabular-nums">
                  <span class="text-rose-700 dark:text-rose-400">Δ próg kryt. ({{ summary().thresholds.criticalThreshold }})</span>
                  <span class="font-semibold text-slate-900 dark:text-slate-100">
                    {{ hover.row.deltaToCritical > 0 ? '+' + hover.row.deltaToCritical : hover.row.deltaToCritical }} AQI
                  </span>
                </div>
              </div>
            </div>
          }
        </div>
      }
    </div>
  `,
})
export class D3ThresholdTelemetryChart {
  readonly summary = input.required<TelemetryThresholdComparisonSummary>();
  readonly selectedStationCode = input<string | null>(null);
  readonly isDark = input<boolean>(false);
  readonly stationSelected = output<string>();

  private readonly chartWrapperRef = viewChild<ElementRef<HTMLDivElement>>('chartWrapper');
  private readonly svgHostRef = viewChild<ElementRef<SVGSVGElement>>('svgHost');

  private readonly platformId = inject(PLATFORM_ID);
  private readonly containerWidth = signal<number>(860);
  readonly hoverState = signal<ThresholdTooltipState | null>(null);

  constructor() {
    effect((onCleanup) => {
      if (!isPlatformBrowser(this.platformId)) {
        return;
      }
      const wrapperEl = this.chartWrapperRef()?.nativeElement;
      if (!wrapperEl) {
        return;
      }

      const rect = wrapperEl.getBoundingClientRect();
      if (rect.width > 120) {
        this.containerWidth.set(Math.round(rect.width));
      }

      if (typeof ResizeObserver === 'undefined') {
        return;
      }

      const observer = new ResizeObserver((entries) => {
        for (const entry of entries) {
          const w = Math.round(entry.contentRect.width);
          if (w > 120 && Math.abs(w - this.containerWidth()) > 4) {
            this.containerWidth.set(w);
          }
        }
      });
      observer.observe(wrapperEl);

      onCleanup(() => {
        observer.disconnect();
      });
    });

    effect(() => {
      if (!isPlatformBrowser(this.platformId)) {
        return;
      }
      const svgEl = this.svgHostRef()?.nativeElement;
      const currentSummary = this.summary();
      const selectedCode = this.selectedStationCode();
      const darkMode = this.isDark();
      const width = this.containerWidth();

      if (!svgEl) {
        return;
      }

      this.renderChart(svgEl, currentSummary, selectedCode, darkMode, width);
    });
  }

  chartHeightPx(): number {
    const count = Math.max(1, this.summary().rows.length);
    return 34 + 34 + count * 32;
  }

  private renderChart(
    svgEl: SVGSVGElement,
    summary: TelemetryThresholdComparisonSummary,
    selectedStationCode: string | null,
    darkMode: boolean,
    rawWidth: number
  ): void {
    if (summary.rows.length === 0) {
      this.hoverState.set(null);
      return;
    }

    const palette = darkMode
      ? {
          grid: '#1e293b',
          axis: '#334155',
          tickText: '#94a3b8',
          labelText: '#e2e8f0',
          subLabelText: '#94a3b8',
          trackBg: '#0f172a',
          trackStroke: '#1e293b',
          simRowBg: 'rgba(14, 165, 233, 0.12)',
          selStroke: '#38bdf8',
          halo: '#0f172a',
          warnLine: '#fbbf24',
          warnText: '#fde68a',
          critLine: '#fb7185',
          critText: '#fda4af',
          hatchStripe: 'rgba(241, 245, 249, 0.35)',
          zoneNorm: 'rgba(16, 185, 129, 0.06)',
          zoneWarn: 'rgba(245, 158, 11, 0.07)',
          zoneCrit: 'rgba(244, 63, 94, 0.07)',
        }
      : {
          grid: '#e2e8f0',
          axis: '#cbd5e1',
          tickText: '#64748b',
          labelText: '#0f172a',
          subLabelText: '#64748b',
          trackBg: '#f8fafc',
          trackStroke: '#e2e8f0',
          simRowBg: 'rgba(2, 132, 199, 0.08)',
          selStroke: '#0284c7',
          halo: '#ffffff',
          warnLine: '#d97706',
          warnText: '#b45309',
          critLine: '#e11d48',
          critText: '#be123c',
          hatchStripe: 'rgba(15, 23, 42, 0.25)',
          zoneNorm: 'rgba(16, 185, 129, 0.05)',
          zoneWarn: 'rgba(245, 158, 11, 0.06)',
          zoneCrit: 'rgba(244, 63, 94, 0.055)',
        };

    const width = Math.max(540, rawWidth);
    const totalHeight = this.chartHeightPx();
    const margin = { top: 34, right: 152, bottom: 34, left: 176 };
    const innerWidth = width - margin.left - margin.right;
    const innerHeight = totalHeight - margin.top - margin.bottom;

    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();
    svg.attr('viewBox', `0 0 ${width} ${totalHeight}`);

    // Diagonal Hatch Pattern for untrusted Zero Trust rows
    const defs = svg.append('defs');
    const hatchPattern = defs
      .append('pattern')
      .attr('id', 'd3-untrusted-hatch')
      .attr('width', 8)
      .attr('height', 8)
      .attr('patternUnits', 'userSpaceOnUse')
      .attr('patternTransform', 'rotate(45)');
    hatchPattern
      .append('line')
      .attr('x1', 0)
      .attr('y1', 0)
      .attr('x2', 0)
      .attr('y2', 8)
      .attr('stroke', palette.hatchStripe)
      .attr('stroke-width', 3);

    const xScale = d3.scaleLinear().domain([0, summary.scaleMax]).range([0, innerWidth]);
    const yScale = d3
      .scaleBand<string>()
      .domain(summary.rows.map((r) => r.rowId))
      .range([0, innerHeight])
      .paddingInner(0.24)
      .paddingOuter(0.1);

    const rootG = svg
      .append('g')
      .attr('transform', `translate(${margin.left},${margin.top})`);

    const warnX = xScale(Math.min(summary.thresholds.warningThreshold, summary.scaleMax));
    const critX = xScale(Math.min(summary.thresholds.criticalThreshold, summary.scaleMax));

    // Safety Zone Bands across X axis
    const zonesG = rootG.append('g').attr('class', 'd3-threshold-zones');
    zonesG
      .append('rect')
      .attr('x', 0)
      .attr('y', 0)
      .attr('width', Math.max(0, warnX))
      .attr('height', innerHeight)
      .attr('fill', palette.zoneNorm);

    zonesG
      .append('rect')
      .attr('x', warnX)
      .attr('y', 0)
      .attr('width', Math.max(0, critX - warnX))
      .attr('height', innerHeight)
      .attr('fill', palette.zoneWarn);

    zonesG
      .append('rect')
      .attr('x', critX)
      .attr('y', 0)
      .attr('width', Math.max(0, innerWidth - critX))
      .attr('height', innerHeight)
      .attr('fill', palette.zoneCrit);

    // Subtle vertical X gridlines
    const xTicks = xScale.ticks(6);
    rootG
      .append('g')
      .attr('class', 'd3-threshold-grid')
      .selectAll('line')
      .data(xTicks)
      .join('line')
      .attr('x1', (d) => xScale(d))
      .attr('x2', (d) => xScale(d))
      .attr('y1', 0)
      .attr('y2', innerHeight)
      .attr('stroke', palette.grid)
      .attr('stroke-dasharray', '2 3');

    // Bottom AQI Axis
    const xAxis = d3.axisBottom(xScale).ticks(6).tickSizeOuter(0);
    const xAxisG = rootG
      .append('g')
      .attr('transform', `translate(0,${innerHeight})`)
      .call(xAxis);
    xAxisG.selectAll('path, line').attr('stroke', palette.axis);
    xAxisG
      .selectAll('text')
      .attr('fill', palette.tickText)
      .attr('font-family', '"JetBrains Mono", monospace')
      .attr('font-size', '10px');

    rootG
      .append('text')
      .attr('x', innerWidth)
      .attr('y', innerHeight + 28)
      .attr('text-anchor', 'end')
      .attr('fill', palette.subLabelText)
      .attr('font-family', '"JetBrains Mono", monospace')
      .attr('font-size', '10px')
      .text('Skala indeksu AQI (pkt)');

    // Row Groups
    const barHeight = Math.max(14, Math.min(20, yScale.bandwidth()));
    const rowsG = rootG.append('g').attr('class', 'd3-threshold-rows');

    for (const row of summary.rows) {
      const bandY = yScale(row.rowId) ?? 0;
      const barY = bandY + (yScale.bandwidth() - barHeight) / 2;
      const barW = Math.max(6, xScale(Math.min(row.aqi, summary.scaleMax)));
      const isSelected = !row.isSimulatedPreview && row.stationCode === selectedStationCode;

      const rowG = rowsG
        .append('g')
        .attr('data-row-id', row.rowId)
        .style('cursor', 'pointer')
        .on('mouseenter', () => {
          const leftPct = ((margin.left + barW) / width) * 100;
          const topPx = Math.max(8, Math.min(totalHeight - 170, margin.top + bandY - 12));
          this.hoverState.set({
            row,
            topPx,
            leftPct: Math.max(12, Math.min(88, leftPct)),
          });
        })
        .on('mouseleave', () => {
          this.hoverState.set(null);
        })
        .on('click', () => {
          this.stationSelected.emit(row.stationCode);
        });

      // Highlight strip for Simulated Preview row
      if (row.isSimulatedPreview) {
        rowG
          .append('rect')
          .attr('x', -margin.left + 4)
          .attr('y', bandY - 2)
          .attr('width', width - 8)
          .attr('height', yScale.bandwidth() + 4)
          .attr('rx', 6)
          .attr('fill', palette.simRowBg)
          .attr('stroke', palette.selStroke)
          .attr('stroke-width', 1)
          .attr('stroke-opacity', 0.45);
      }

      // Track bar
      rowG
        .append('rect')
        .attr('x', 0)
        .attr('y', barY)
        .attr('width', innerWidth)
        .attr('height', barHeight)
        .attr('rx', 4)
        .attr('fill', palette.trackBg)
        .attr('stroke', palette.trackStroke)
        .attr('stroke-width', 0.8);

      // Value bar
      rowG
        .append('rect')
        .attr('data-testid', `d3-threshold-bar-${row.rowId}`)
        .attr('x', 0)
        .attr('y', barY)
        .attr('width', barW)
        .attr('height', barHeight)
        .attr('rx', 4)
        .attr('fill', row.colorHex)
        .attr('fill-opacity', row.signatureTrusted ? 0.92 : 0.45)
        .attr('stroke', isSelected ? palette.selStroke : 'none')
        .attr('stroke-width', isSelected ? 1.75 : 0);

      // Hatched isolation overlay for untrusted Zero Trust rows
      if (!row.signatureTrusted) {
        rowG
          .append('rect')
          .attr('x', 0)
          .attr('y', barY)
          .attr('width', barW)
          .attr('height', barHeight)
          .attr('rx', 4)
          .attr('fill', 'url(#d3-untrusted-hatch)')
          .style('pointer-events', 'none');
      }

      // Left station label
      rowG
        .append('text')
        .attr('x', -10)
        .attr('y', bandY + yScale.bandwidth() / 2 + 4)
        .attr('text-anchor', 'end')
        .attr('fill', row.isSimulatedPreview ? palette.selStroke : palette.labelText)
        .attr('font-family', '"JetBrains Mono", monospace')
        .attr('font-size', '11px')
        .attr('font-weight', row.isSimulatedPreview || isSelected ? '700' : '600')
        .text(row.label);

      // Right value & status text
      rowG
        .append('text')
        .attr('x', innerWidth + 10)
        .attr('y', bandY + yScale.bandwidth() / 2 + 4)
        .attr('text-anchor', 'start')
        .attr('fill', row.tier === 'norm' ? palette.subLabelText : row.colorHex)
        .attr('font-family', '"JetBrains Mono", monospace')
        .attr('font-size', '10.5px')
        .attr('font-weight', row.tier === 'norm' ? '500' : '700')
        .text(`AQI ${row.aqi} · ${row.tierLabel}`);
    }

    // Divider line separating Simulated Preview row from live stations
    if (summary.rows.length > 1 && summary.rows[0].isSimulatedPreview) {
      const firstBandEnd = (yScale(summary.rows[0].rowId) ?? 0) + yScale.bandwidth() + 4;
      rootG
        .append('line')
        .attr('x1', -margin.left + 8)
        .attr('x2', width - margin.left - 8)
        .attr('y1', firstBandEnd)
        .attr('y2', firstBandEnd)
        .attr('stroke', palette.grid)
        .attr('stroke-width', 1);
    }

    // Warning Vertical Threshold Reference Line
    rootG
      .append('line')
      .attr('data-testid', 'd3-sim-warning-threshold-line')
      .attr('x1', warnX)
      .attr('x2', warnX)
      .attr('y1', -6)
      .attr('y2', innerHeight)
      .attr('stroke', palette.warnLine)
      .attr('stroke-width', 2)
      .attr('stroke-dasharray', '5 3');

    const closeLabels = Math.abs(critX - warnX) < 92;
    rootG
      .append('text')
      .attr('data-testid', 'd3-sim-warning-threshold-label')
      .attr('x', closeLabels ? warnX - 4 : warnX)
      .attr('y', -12)
      .attr('text-anchor', closeLabels ? 'end' : 'middle')
      .attr('fill', palette.warnText)
      .attr('font-family', '"JetBrains Mono", monospace')
      .attr('font-size', '10px')
      .attr('font-weight', '700')
      .style('paint-order', 'stroke')
      .style('stroke', palette.halo)
      .style('stroke-width', '3px')
      .text(`Ostrz. ${summary.thresholds.warningThreshold}`);

    // Critical Vertical Threshold Reference Line
    rootG
      .append('line')
      .attr('data-testid', 'd3-sim-critical-threshold-line')
      .attr('x1', critX)
      .attr('x2', critX)
      .attr('y1', -6)
      .attr('y2', innerHeight)
      .attr('stroke', palette.critLine)
      .attr('stroke-width', 2)
      .attr('stroke-dasharray', '3 3');

    rootG
      .append('text')
      .attr('data-testid', 'd3-sim-critical-threshold-label')
      .attr('x', closeLabels ? critX + 4 : critX)
      .attr('y', -12)
      .attr('text-anchor', closeLabels ? 'start' : 'middle')
      .attr('fill', palette.critText)
      .attr('font-family', '"JetBrains Mono", monospace')
      .attr('font-size', '10px')
      .attr('font-weight', '700')
      .style('paint-order', 'stroke')
      .style('stroke', palette.halo)
      .style('stroke-width', '3px')
      .text(`Kryt. ${summary.thresholds.criticalThreshold}`);
  }
}

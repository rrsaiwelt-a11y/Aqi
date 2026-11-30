import { isPlatformBrowser } from '@angular/common';
import {
  AfterViewInit,
  ChangeDetectionStrategy,
  Component,
  ElementRef,
  OnDestroy,
  PLATFORM_ID,
  ViewChild,
  effect,
  inject,
  input,
  output,
  signal,
} from '@angular/core';
import * as d3 from 'd3';
import {
  HistoricalTrendBundle,
  HistoricalTrendPoint,
} from '../core/zero-trust-engine';

interface TrendHoverRow {
  stationCode: string;
  region: string;
  colorHex: string;
  value: number;
  deltaFromBaseline: number | null;
  exceedsThreshold: boolean;
}

interface TrendHoverState {
  timestampLabel: string;
  timestampIso: string;
  leftPct: number;
  corridorMean: number | null;
  rows: readonly TrendHoverRow[];
}

@Component({
  selector: 'app-d3-historical-trend-chart',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="relative w-full" data-testid="d3-historical-chart-container">
      @if (bundle().series.length === 0) {
        <div
          data-testid="d3-historical-empty-state"
          class="h-[320px] border border-dashed border-slate-300 dark:border-slate-700 rounded-lg bg-slate-50/70 dark:bg-slate-950/60 flex flex-col items-center justify-center text-center px-6"
        >
          <p class="text-sm font-semibold text-slate-800 dark:text-slate-200">
            Brak wybranych stacji pomiarowych do wykreślenia trendu
          </p>
          <p class="text-xs text-slate-500 dark:text-slate-400 mt-1 max-w-md">
            Wybierz co najmniej jedną stację z paska wyboru powyżej, aby wyrenderować szereg czasowy TimescaleDB przy użyciu D3.js.
          </p>
        </div>
      } @else {
        <div
          #chartWrapper
          class="relative w-full h-[380px] select-none"
        >
          <svg
            #svgHost
            data-testid="d3-historical-trend-svg"
            class="w-full h-full overflow-visible"
            role="img"
            [attr.aria-label]="'Wykres liniowy D3 historycznych trendów: ' + bundle().metricLabel"
          ></svg>

          @if (hoverState(); as hover) {
            <div
              data-testid="d3-historical-tooltip"
              class="pointer-events-none absolute top-2 z-20 w-72 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg shadow-md p-3 text-xs font-mono"
              [style.left.%]="hover.leftPct"
              [style.transform]="hover.leftPct > 58 ? 'translateX(calc(-100% - 14px))' : 'translateX(14px)'"
            >
              <div class="pb-1.5 mb-1.5 border-b border-slate-200 dark:border-slate-700 flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                <span class="font-semibold text-slate-800 dark:text-slate-100">{{ hover.timestampLabel }}</span>
                <span>UTC · Δ vs Ustka</span>
              </div>
              <div class="space-y-1">
                @for (row of hover.rows; track row.stationCode) {
                  <div class="flex items-center justify-between gap-2">
                    <span class="inline-flex items-center gap-1.5 text-slate-700 dark:text-slate-300 truncate">
                      <span
                        class="inline-block w-2 h-2 rounded-full shrink-0"
                        [style.background-color]="row.colorHex"
                      ></span>
                      <span class="truncate">{{ row.stationCode }}</span>
                    </span>
                    <span class="flex items-center gap-1.5 shrink-0 tabular-nums">
                      <span
                        [class]="
                          row.exceedsThreshold
                            ? 'font-bold text-rose-700 dark:text-rose-400'
                            : 'font-bold text-slate-900 dark:text-white'
                        "
                      >
                        {{ formatMetricValue(row.value) }} {{ bundle().unit }}
                      </span>
                      @if (row.deltaFromBaseline !== null) {
                        <span class="text-[10px] text-slate-500 dark:text-slate-400">
                          ({{ row.deltaFromBaseline >= 0 ? '+' : '' }}{{ formatMetricValue(row.deltaFromBaseline) }})
                        </span>
                      }
                    </span>
                  </div>
                }
                @if (showCorridorMean() && hover.corridorMean !== null) {
                  <div class="pt-1 mt-1 border-t border-slate-100 dark:border-slate-800 flex items-center justify-between gap-2 text-[11px] text-sky-700 dark:text-sky-300">
                    <span>Średnia korytarza</span>
                    <span class="font-bold tabular-nums">{{ formatMetricValue(hover.corridorMean) }} {{ bundle().unit }}</span>
                  </div>
                }
              </div>
            </div>
          }
        </div>
      }
    </div>
  `,
})
export class D3HistoricalTrendChart implements AfterViewInit, OnDestroy {
  readonly bundle = input.required<HistoricalTrendBundle>();
  readonly highlightedStationCode = input<string | null>(null);
  readonly showThreshold = input<boolean>(true);
  readonly showCorridorMean = input<boolean>(true);
  readonly showQualityZones = input<boolean>(true);
  readonly zoomRange = input<[number, number] | null>(null);
  readonly isDark = input<boolean>(false);
  readonly stationSelected = output<string>();
  readonly zoomRangeChange = output<[number, number] | null>();

  @ViewChild('chartWrapper') private chartWrapperRef?: ElementRef<HTMLDivElement>;
  @ViewChild('svgHost') private svgHostRef?: ElementRef<SVGSVGElement>;

  private readonly platformId = inject(PLATFORM_ID);
  private readonly viewReady = signal<boolean>(false);
  private readonly containerWidth = signal<number>(920);
  readonly hoverState = signal<TrendHoverState | null>(null);

  private resizeObserver: ResizeObserver | null = null;

  constructor() {
    effect(() => {
      const currentBundle = this.bundle();
      const highlighted = this.highlightedStationCode();
      const thresholdVisible = this.showThreshold();
      const meanVisible = this.showCorridorMean();
      const zonesVisible = this.showQualityZones();
      const activeZoom = this.zoomRange();
      const darkMode = this.isDark();
      const width = this.containerWidth();
      const ready = this.viewReady();

      if (!ready || !isPlatformBrowser(this.platformId)) {
        return;
      }

      // Defer one microtask when Angular switches between empty state and SVG host
      queueMicrotask(() => {
        this.renderD3Chart(
          currentBundle,
          highlighted,
          thresholdVisible,
          meanVisible,
          zonesVisible,
          activeZoom,
          darkMode,
          width
        );
      });
    });
  }

  ngAfterViewInit(): void {
    this.viewReady.set(true);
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
  }

  ngOnDestroy(): void {
    this.resizeObserver?.disconnect();
    this.resizeObserver = null;
  }

  private resolveSeriesColor(stationCode: string, defaultHex: string, darkMode: boolean): string {
    if (darkMode && stationCode === 'aq-ustka-001') {
      return '#94a3b8';
    }
    return defaultHex;
  }

  private renderD3Chart(
    bundle: HistoricalTrendBundle,
    highlightedCode: string | null,
    showThreshold: boolean,
    showCorridorMean: boolean,
    showQualityZones: boolean,
    zoomRange: [number, number] | null,
    darkMode: boolean,
    rawWidth: number
  ): void {
    const svgEl = this.svgHostRef?.nativeElement;
    if (!svgEl || bundle.series.length === 0 || bundle.timestamps.length === 0) {
      this.hoverState.set(null);
      return;
    }

    const palette = darkMode
      ? {
          grid: '#1e293b',
          axis: '#334155',
          tickText: '#94a3b8',
          unitText: '#cbd5e1',
          halo: '#0f172a',
          thresholdLine: '#fbbf24',
          thresholdText: '#fde68a',
          criticalLine: '#fb7185',
          criticalText: '#fda4af',
          corridorMean: '#38bdf8',
          dotStroke: '#0f172a',
          guide: '#64748b',
          brushBg: '#0f172a',
          brushSelection: '#38bdf8',
          zoneGood: 'rgba(16, 185, 129, 0.06)',
          zoneModerate: 'rgba(245, 158, 11, 0.06)',
          zoneElevated: 'rgba(244, 63, 94, 0.06)',
        }
      : {
          grid: '#e2e8f0',
          axis: '#cbd5e1',
          tickText: '#64748b',
          unitText: '#475569',
          halo: '#ffffff',
          thresholdLine: '#d97706',
          thresholdText: '#b45309',
          criticalLine: '#e11d48',
          criticalText: '#be123c',
          corridorMean: '#0284c7',
          dotStroke: '#ffffff',
          guide: '#94a3b8',
          brushBg: '#f8fafc',
          brushSelection: '#0284c7',
          zoneGood: 'rgba(16, 185, 129, 0.05)',
          zoneModerate: 'rgba(245, 158, 11, 0.055)',
          zoneElevated: 'rgba(244, 63, 94, 0.05)',
        };

    const width = Math.max(300, rawWidth);
    const totalHeight = 380;
    const margin = { top: 20, right: width < 480 ? 14 : 24, bottom: 104, left: width < 480 ? 38 : 48 };
    const overviewTop = 318;
    const overviewHeight = 40;
    const innerWidth = width - margin.left - margin.right;
    const innerHeight = totalHeight - margin.top - margin.bottom;

    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();
    svg.attr('viewBox', `0 0 ${width} ${totalHeight}`);

    const parsedDates = bundle.timestamps.map((iso) => new Date(iso));
    const fullDateExtent = d3.extent(parsedDates) as [Date, Date];
    const activeDateExtent: [Date, Date] = zoomRange
      ? [new Date(zoomRange[0]), new Date(zoomRange[1])]
      : fullDateExtent;

    const activeIndices: number[] = [];
    for (let i = 0; i < parsedDates.length; i++) {
      const ms = parsedDates[i].getTime();
      if (!zoomRange || (ms >= zoomRange[0] && ms <= zoomRange[1])) {
        activeIndices.push(i);
      }
    }
    const visibleValues = bundle.series.flatMap((s) =>
      (activeIndices.length > 0 ? activeIndices.map((i) => s.points[i]?.value ?? s.latestValue) : s.points.map((p) => p.value))
    );
    const rawMax = d3.max(visibleValues) ?? 50;
    const criticalVal = bundle.criticalThresholdValue;
    const yMaxThreshold = showThreshold
      ? Math.max(
          bundle.thresholdValue * 1.12,
          criticalVal !== null && rawMax > criticalVal * 0.7 ? criticalVal * 1.08 : 0
        )
      : 0;
    const yMaxBase = Math.max(rawMax, yMaxThreshold);
    const yMax = Math.ceil((yMaxBase * 1.14) / 5) * 5;

    const xScale = d3.scaleTime().domain(activeDateExtent).range([0, innerWidth]);
    const xOverviewScale = d3.scaleTime().domain(fullDateExtent).range([0, innerWidth]);
    const yScale = d3.scaleLinear().domain([0, yMax]).nice().range([innerHeight, 0]);
    const yOverviewScale = d3
      .scaleLinear()
      .domain([0, Math.ceil(((d3.max(bundle.series.flatMap((s) => s.points.map((p) => p.value))) ?? 50) * 1.12) / 5) * 5])
      .range([overviewHeight, 0]);

    const defs = svg.append('defs');
    defs
      .append('clipPath')
      .attr('id', 'd3-plot-clip')
      .append('rect')
      .attr('x', -2)
      .attr('y', -6)
      .attr('width', innerWidth + 4)
      .attr('height', innerHeight + 12);

    const areaSeries =
      bundle.series.find((s) => s.stationCode === highlightedCode) ?? bundle.series[0];
    const areaColor = areaSeries
      ? this.resolveSeriesColor(areaSeries.stationCode, areaSeries.colorHex, darkMode)
      : '#0284c7';

    const grad = defs
      .append('linearGradient')
      .attr('id', 'd3-aqi-area-grad')
      .attr('x1', '0%')
      .attr('y1', '0%')
      .attr('x2', '0%')
      .attr('y2', '100%');
    grad
      .append('stop')
      .attr('offset', '0%')
      .attr('stop-color', areaColor)
      .attr('stop-opacity', darkMode ? 0.22 : 0.14);
    grad
      .append('stop')
      .attr('offset', '100%')
      .attr('stop-color', areaColor)
      .attr('stop-opacity', 0.01);

    const rootG = svg
      .append('g')
      .attr('transform', `translate(${margin.left},${margin.top})`);

    // Optional AQI / WHO Quality Zones behind grid
    if (showQualityZones) {
      const yDomainMax = yScale.domain()[1];
      const zoneBoundaries =
        bundle.metric === 'aqi'
          ? [
              { from: 0, to: 25, color: palette.zoneGood },
              { from: 25, to: 50, color: palette.zoneModerate },
              { from: 50, to: yDomainMax, color: palette.zoneElevated },
            ]
          : bundle.metric === 'pm25'
            ? [
                { from: 0, to: 15, color: palette.zoneGood },
                { from: 15, to: 35, color: palette.zoneModerate },
                { from: 35, to: yDomainMax, color: palette.zoneElevated },
              ]
            : [
                { from: 0, to: 25, color: palette.zoneGood },
                { from: 25, to: 45, color: palette.zoneModerate },
                { from: 45, to: yDomainMax, color: palette.zoneElevated },
              ];

      const zonesG = rootG.append('g').attr('class', 'd3-quality-zones');
      for (const z of zoneBoundaries) {
        const low = Math.min(z.from, yDomainMax);
        const high = Math.min(z.to, yDomainMax);
        if (high <= low) continue;
        zonesG
          .append('rect')
          .attr('x', 0)
          .attr('width', innerWidth)
          .attr('y', yScale(high))
          .attr('height', Math.max(0, yScale(low) - yScale(high)))
          .attr('fill', z.color);
      }
    }

    // Horizontal subtle gridlines
    const yTicks = yScale.ticks(5);
    rootG
      .append('g')
      .attr('class', 'd3-grid')
      .selectAll('line')
      .data(yTicks)
      .join('line')
      .attr('x1', 0)
      .attr('x2', innerWidth)
      .attr('y1', (d) => yScale(d))
      .attr('y2', (d) => yScale(d))
      .attr('stroke', palette.grid)
      .attr('stroke-dasharray', '3 3');

    const plotBodyG = rootG.append('g').attr('clip-path', 'url(#d3-plot-clip)');

    // Subtle area shading under the focal/highlighted station curve
    if (areaSeries) {
      const areaGen = d3
        .area<HistoricalTrendPoint>()
        .x((d) => xScale(new Date(d.timestampIso)))
        .y0(innerHeight)
        .y1((d) => yScale(d.value))
        .curve(d3.curveMonotoneX);

      plotBodyG
        .append('path')
        .datum(areaSeries.points)
        .attr('fill', 'url(#d3-aqi-area-grad)')
        .attr('d', areaGen);
    }

    // Warning & Critical Threshold advisory lines
    if (showThreshold && bundle.thresholdValue <= yScale.domain()[1]) {
      const threshY = yScale(bundle.thresholdValue);
      rootG
        .append('line')
        .attr('data-testid', 'd3-threshold-line')
        .attr('x1', 0)
        .attr('x2', innerWidth)
        .attr('y1', threshY)
        .attr('y2', threshY)
        .attr('stroke', palette.thresholdLine)
        .attr('stroke-width', 1.35)
        .attr('stroke-dasharray', '5 4');

      rootG
        .append('text')
        .attr('x', 8)
        .attr('y', Math.max(12, threshY - 6))
        .attr('text-anchor', 'start')
        .attr('fill', palette.thresholdText)
        .attr('font-family', '"JetBrains Mono", monospace')
        .attr('font-size', '10px')
        .attr('font-weight', '600')
        .style('paint-order', 'stroke')
        .style('stroke', palette.halo)
        .style('stroke-width', '3px')
        .style('stroke-linejoin', 'round')
        .text(bundle.thresholdLabel);
    }

    if (
      showThreshold &&
      bundle.criticalThresholdValue !== null &&
      bundle.criticalThresholdLabel &&
      bundle.criticalThresholdValue <= yScale.domain()[1]
    ) {
      const critY = yScale(bundle.criticalThresholdValue);
      rootG
        .append('line')
        .attr('data-testid', 'd3-critical-threshold-line')
        .attr('x1', 0)
        .attr('x2', innerWidth)
        .attr('y1', critY)
        .attr('y2', critY)
        .attr('stroke', palette.criticalLine)
        .attr('stroke-width', 1.35)
        .attr('stroke-dasharray', '3 3');

      rootG
        .append('text')
        .attr('x', innerWidth - 8)
        .attr('y', Math.max(12, critY - 6))
        .attr('text-anchor', 'end')
        .attr('fill', palette.criticalText)
        .attr('font-family', '"JetBrains Mono", monospace')
        .attr('font-size', '10px')
        .attr('font-weight', '600')
        .style('paint-order', 'stroke')
        .style('stroke', palette.halo)
        .style('stroke-width', '3px')
        .style('stroke-linejoin', 'round')
        .text(bundle.criticalThresholdLabel);
    }

    // X-Axis (UTC time formatting for deterministic coastal-to-urban corridor alignment)
    const utcFmt =
      bundle.horizon === '24h'
        ? d3.utcFormat('%H:%M')
        : bundle.horizon === '7d'
          ? d3.utcFormat('%d.%m %H:%M')
          : d3.utcFormat('%d.%m');

    const xTickCount = width < 480 ? 4 : bundle.horizon === '24h' ? 8 : 7;
    const xAxis = d3
      .axisBottom<Date>(xScale)
      .ticks(xTickCount)
      .tickFormat((d) => utcFmt(d as Date))
      .tickSizeOuter(0);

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

    // Y-Axis
    const yAxis = d3.axisLeft(yScale).ticks(5).tickSizeOuter(0);
    const yAxisG = rootG.append('g').call(yAxis);

    yAxisG.selectAll('path').attr('stroke', palette.axis);
    yAxisG.selectAll('line').attr('stroke', palette.axis);
    yAxisG
      .selectAll('text')
      .attr('fill', palette.tickText)
      .attr('font-family', '"JetBrains Mono", monospace')
      .attr('font-size', '10px');

    // Y-Axis Unit Label
    rootG
      .append('text')
      .attr('x', 4)
      .attr('y', -6)
      .attr('fill', palette.unitText)
      .attr('font-family', '"JetBrains Mono", monospace')
      .attr('font-size', '10px')
      .attr('font-weight', '600')
      .text(bundle.unit);

    // D3 Line Generator (smooth monotone interpolation)
    const lineGen = d3
      .line<HistoricalTrendPoint>()
      .x((d) => xScale(new Date(d.timestampIso)))
      .y((d) => yScale(d.value))
      .curve(d3.curveMonotoneX);

    const hasHighlighted =
      highlightedCode !== null &&
      bundle.series.some((s) => s.stationCode === highlightedCode);

    const linesGroup = plotBodyG.append('g').attr('class', 'd3-series-paths');

    // Optional Corridor Mean Overlay Curve
    if (showCorridorMean && bundle.corridorMeanSeries.length > 0 && bundle.series.length > 1) {
      linesGroup
        .append('path')
        .datum(bundle.corridorMeanSeries)
        .attr('data-testid', 'd3-corridor-mean-line')
        .attr('fill', 'none')
        .attr('stroke', palette.corridorMean)
        .attr('stroke-width', 1.8)
        .attr('stroke-dasharray', '6 4')
        .attr('stroke-opacity', 0.85)
        .attr('d', lineGen);
    }

    for (const s of bundle.series) {
      const seriesColor = this.resolveSeriesColor(s.stationCode, s.colorHex, darkMode);
      const isHighlighted = s.stationCode === highlightedCode;
      const strokeOpacity = hasHighlighted ? (isHighlighted ? 1 : 0.45) : 0.92;
      const strokeWidth = isHighlighted ? 3 : s.isBaseline ? 2.1 : 2.25;

      const path = linesGroup
        .append('path')
        .datum(s.points)
        .attr('data-station-line', s.stationCode)
        .attr('fill', 'none')
        .attr('stroke', seriesColor)
        .attr('stroke-width', strokeWidth)
        .attr('stroke-opacity', strokeOpacity)
        .attr('stroke-linecap', 'round')
        .attr('stroke-linejoin', 'round')
        .style('cursor', 'pointer')
        .attr('d', lineGen)
        .on('click', () => this.stationSelected.emit(s.stationCode));

      if (s.isBaseline && bundle.series.length > 1) {
        path.attr('stroke-dasharray', '5 3');
      }

      // Highlight threshold exceedance data points on the curve
      if (showThreshold) {
        const exceedPoints = s.points.filter((pt) => pt.value > bundle.thresholdValue);
        linesGroup
          .selectAll(null)
          .data(exceedPoints)
          .join('circle')
          .attr('cx', (d) => xScale(new Date(d.timestampIso)))
          .attr('cy', (d) => yScale(d.value))
          .attr('r', isHighlighted ? 3.5 : 2.75)
          .attr('fill', palette.halo)
          .attr('stroke', seriesColor)
          .attr('stroke-width', 1.75)
          .style('pointer-events', 'none');
      }

      // Latest endpoint dot + click affordance
      const lastPt = s.points[s.points.length - 1];
      if (lastPt) {
        linesGroup
          .append('circle')
          .attr('cx', xScale(new Date(lastPt.timestampIso)))
          .attr('cy', yScale(lastPt.value))
          .attr('r', isHighlighted ? 4.5 : 3.5)
          .attr('fill', seriesColor)
          .attr('stroke', palette.dotStroke)
          .attr('stroke-width', 1.5)
          .style('cursor', 'pointer')
          .on('click', () => this.stationSelected.emit(s.stationCode));
      }
    }

    // Interactive Crosshair & Hover Dots
    const hoverGuide = rootG
      .append('line')
      .attr('y1', 0)
      .attr('y2', innerHeight)
      .attr('stroke', palette.guide)
      .attr('stroke-width', 1)
      .attr('stroke-dasharray', '3 3')
      .style('opacity', 0);

    const hoverDotsGroup = rootG
      .append('g')
      .attr('clip-path', 'url(#d3-plot-clip)')
      .style('opacity', 0);
    const bisectDate = d3.bisector<Date, Date>((d) => d).center;
    const baselineSeries = bundle.series.find((s) => s.isBaseline) ?? null;

    rootG
      .append('rect')
      .attr('width', innerWidth)
      .attr('height', innerHeight)
      .attr('fill', 'transparent')
      .style('cursor', 'crosshair')
      .on('mousemove', (event: MouseEvent) => {
        const [mouseX] = d3.pointer(event);
        const hoveredDate = xScale.invert(mouseX);
        const idx = Math.max(
          0,
          Math.min(parsedDates.length - 1, bisectDate(parsedDates, hoveredDate))
        );

        const targetDate = parsedDates[idx];
        const snapX = Math.max(0, Math.min(innerWidth, xScale(targetDate)));
        hoverGuide.attr('x1', snapX).attr('x2', snapX).style('opacity', 1);

        const baselineVal = baselineSeries?.points[idx]?.value ?? null;
        const activePoints = bundle.series
          .map((s) => {
            const pt = s.points[idx];
            const val = pt ? pt.value : s.latestValue;
            const deltaFromBaseline =
              baselineVal !== null && !s.isBaseline
                ? Number((val - baselineVal).toFixed(bundle.metric === 'aqi' ? 0 : 1))
                : null;
            return {
              stationCode: s.stationCode,
              region: s.region,
              colorHex: this.resolveSeriesColor(s.stationCode, s.colorHex, darkMode),
              value: val,
              deltaFromBaseline,
              exceedsThreshold: showThreshold && val > bundle.thresholdValue,
              label: pt ? pt.label : '',
              timestampIso: pt ? pt.timestampIso : bundle.timestamps[idx],
            };
          })
          .sort((a, b) => b.value - a.value);

        hoverDotsGroup
          .style('opacity', 1)
          .selectAll('circle')
          .data(activePoints)
          .join('circle')
          .attr('cx', snapX)
          .attr('cy', (d) => yScale(d.value))
          .attr('r', 4.5)
          .attr('fill', (d) => d.colorHex)
          .attr('stroke', palette.dotStroke)
          .attr('stroke-width', 1.75);

        const leftPct = ((margin.left + snapX) / width) * 100;
        const meanPt = bundle.corridorMeanSeries[idx]?.value ?? null;
        this.hoverState.set({
          timestampLabel: activePoints[0]?.label ?? '',
          timestampIso: activePoints[0]?.timestampIso ?? '',
          leftPct: Math.max(5, Math.min(95, leftPct)),
          corridorMean: meanPt,
          rows: activePoints.map((p) => ({
            stationCode: p.stationCode,
            region: p.region,
            colorHex: p.colorHex,
            value: p.value,
            deltaFromBaseline: p.deltaFromBaseline,
            exceedsThreshold: p.exceedsThreshold,
          })),
        });
      })
      .on('mouseleave', () => {
        hoverGuide.style('opacity', 0);
        hoverDotsGroup.style('opacity', 0);
        this.hoverState.set(null);
      });

    // D3 Interactive BrushX Mini-Overview Strip (zooming sub-ranges cleanly)
    const overviewG = svg
      .append('g')
      .attr('data-testid', 'd3-brush-overview')
      .attr('transform', `translate(${margin.left},${overviewTop})`);

    overviewG
      .append('rect')
      .attr('width', innerWidth)
      .attr('height', overviewHeight)
      .attr('rx', 6)
      .attr('fill', palette.brushBg)
      .attr('stroke', palette.grid);

    const overviewLineGen = d3
      .line<HistoricalTrendPoint>()
      .x((d) => xOverviewScale(new Date(d.timestampIso)))
      .y((d) => yOverviewScale(d.value))
      .curve(d3.curveMonotoneX);

    for (const s of bundle.series) {
      overviewG
        .append('path')
        .datum(s.points)
        .attr('fill', 'none')
        .attr('stroke', this.resolveSeriesColor(s.stationCode, s.colorHex, darkMode))
        .attr('stroke-width', 1.25)
        .attr('stroke-opacity', 0.6)
        .attr('d', overviewLineGen);
    }

    overviewG
      .append('text')
      .attr('x', 2)
      .attr('y', -6)
      .attr('fill', palette.tickText)
      .attr('font-family', '"JetBrains Mono", monospace')
      .attr('font-size', '9.5px')
      .text('Oś nawigacji D3 Brush — przeciągnij, aby przybliżyć fragment okna:');

    const brush = d3
      .brushX()
      .extent([
        [0, 0],
        [innerWidth, overviewHeight],
      ])
      .on('end', (event: d3.D3BrushEvent<unknown>) => {
        if (!event.sourceEvent) return;
        const sel = event.selection as [number, number] | null;
        if (!sel || Math.abs(sel[1] - sel[0]) < 12) {
          this.zoomRangeChange.emit(null);
          return;
        }
        const startMs = xOverviewScale.invert(sel[0]).getTime();
        const endMs = xOverviewScale.invert(sel[1]).getTime();
        this.zoomRangeChange.emit([startMs, endMs]);
      });

    const brushG = overviewG.append('g').attr('class', 'd3-brush-layer').call(brush);
    brushG
      .selectAll('.selection')
      .attr('fill', palette.brushSelection)
      .attr('fill-opacity', 0.18)
      .attr('stroke', palette.brushSelection)
      .attr('stroke-opacity', 0.7);

    if (zoomRange) {
      const x0 = Math.max(0, xOverviewScale(new Date(zoomRange[0])));
      const x1 = Math.min(innerWidth, xOverviewScale(new Date(zoomRange[1])));
      if (x1 - x0 >= 8) {
        brushG.call(brush.move, [x0, x1]);
      }
    }
  }

  formatMetricValue(val: number): string {
    return this.bundle().metric === 'aqi' ? String(Math.round(val)) : val.toFixed(1);
  }
}

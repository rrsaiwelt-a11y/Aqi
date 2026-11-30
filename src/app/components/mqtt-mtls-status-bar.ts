import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { TelemetryStore } from '../core/telemetry-store';
import { MqttMtlsEndpointStreamStatus } from '../core/zero-trust-engine';

@Component({
  selector: 'app-mqtt-mtls-status-bar',
  imports: [MatIconModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @let health = store.mqttMtlsHealth();
    @let broker = health.broker;
    <section
      id="mqtt-mtls-streams"
      data-testid="dashboard-mtls-mqtt-indicator"
      aria-label="Status na żywo połączenia brokera MQTT mTLS i strumieni telemetrycznych"
      class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-4 transition-colors duration-200"
    >
      <!-- Header Row: Live Broker Beacon + Broker Connectivity Status + Action Buttons -->
      <div class="flex flex-col xl:flex-row xl:items-start xl:justify-between gap-3">
        <div class="flex items-start gap-3 min-w-0">
          <!-- Real-time Beacon (strictly reserved for live streaming broker connection telemetry) -->
          <div class="relative flex items-center justify-center w-8 h-8 rounded-lg bg-slate-100 dark:bg-slate-800 shrink-0 mt-0.5">
            @if (!store.mqttStreamLivePaused() && broker.state !== 'disconnected') {
              <span
                [class]="
                  broker.state === 'degraded' || broker.state === 'reconnecting'
                    ? 'absolute inline-flex h-4 w-4 rounded-full bg-amber-500/40 animate-ping'
                    : 'absolute inline-flex h-4 w-4 rounded-full bg-emerald-500/40 animate-ping'
                "
              ></span>
            }
            <span
              [class]="
                broker.state === 'disconnected'
                  ? 'relative inline-flex h-2.5 w-2.5 rounded-full bg-rose-600 dark:bg-rose-400'
                  : broker.state === 'degraded' || broker.state === 'reconnecting'
                    ? 'relative inline-flex h-2.5 w-2.5 rounded-full bg-amber-500 dark:bg-amber-400'
                    : 'relative inline-flex h-2.5 w-2.5 rounded-full bg-emerald-600 dark:bg-emerald-400'
              "
            ></span>
          </div>

          <div class="min-w-0">
            <div class="flex flex-wrap items-center gap-2">
              <h2 class="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Broker MQTT mTLS (:8883) &amp; Strumienie Telemetryczne
              </h2>
              <span
                data-testid="mqtt-broker-status-badge"
                [class]="
                  broker.state === 'disconnected'
                    ? 'inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-mono font-semibold rounded-md bg-rose-50 dark:bg-rose-950/60 text-rose-800 dark:text-rose-300 border border-rose-200 dark:border-rose-800 whitespace-nowrap'
                    : broker.state === 'degraded' || broker.state === 'reconnecting'
                      ? 'inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-mono font-semibold rounded-md bg-amber-50 dark:bg-amber-950/60 text-amber-800 dark:text-amber-300 border border-amber-200 dark:border-amber-800 whitespace-nowrap'
                      : 'inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-mono font-semibold rounded-md bg-emerald-50 dark:bg-emerald-950/60 text-emerald-800 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-800 whitespace-nowrap'
                "
              >
                <mat-icon class="!text-[13px] !w-3.5 !h-3.5 leading-none">
                  {{
                    broker.state === 'disconnected'
                      ? 'cloud_off'
                      : broker.state === 'reconnecting'
                        ? 'sync'
                        : broker.state === 'degraded'
                          ? 'gpp_maybe'
                          : 'verified_user'
                  }}
                </mat-icon>
                <span>{{ broker.label }}</span>
              </span>
            </div>

            <p class="text-[11px] font-mono text-slate-500 dark:text-slate-400 mt-1 tabular-nums leading-relaxed">
              {{ health.brokerEndpoint }} · {{ broker.qosPolicy }} · Ping
              <span data-testid="mqtt-broker-ping-ms">{{ broker.pingMs }} ms</span> ·
              {{ broker.throughputMsgPerMin }} msg/min ·
              <span data-testid="mqtt-mtls-tick-counter">Impuls #{{ health.tickCount }}</span>
              ({{ formatUtcTime(health.lastPulseAt) }} UTC)
            </p>
          </div>
        </div>

        <div class="flex flex-wrap items-center gap-2 xl:justify-end">
          <button
            type="button"
            data-testid="mqtt-broker-connection-toggle-btn"
            [disabled]="broker.state === 'reconnecting'"
            (click)="store.toggleMqttBrokerConnection()"
            [class]="
              broker.state === 'disconnected' || broker.state === 'reconnecting'
                ? 'inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-semibold text-white bg-emerald-700 hover:bg-emerald-800 dark:bg-emerald-600 dark:hover:bg-emerald-500 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-60'
                : 'inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-semibold text-rose-900 dark:text-rose-200 bg-rose-50 dark:bg-rose-950/60 hover:bg-rose-100 dark:hover:bg-rose-900/60 border border-rose-200 dark:border-rose-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer'
            "
          >
            <mat-icon class="!text-sm !w-4 !h-4 leading-none">
              {{
                broker.state === 'disconnected'
                  ? 'link'
                  : broker.state === 'reconnecting'
                    ? 'sync'
                    : 'link_off'
              }}
            </mat-icon>
            <span>
              {{
                broker.state === 'disconnected'
                  ? 'Połącz broker (:8883)'
                  : broker.state === 'reconnecting'
                    ? 'Łączenie mTLS…'
                    : 'Symuluj rozłączenie'
              }}
            </span>
          </button>

          <button
            type="button"
            data-testid="mqtt-mtls-live-toggle"
            (click)="store.toggleMqttStreamLive()"
            [class]="
              store.mqttStreamLivePaused()
                ? 'inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-semibold text-slate-800 dark:text-slate-200 bg-slate-200 dark:bg-slate-700 hover:bg-slate-300 dark:hover:bg-slate-600 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer'
                : 'inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-semibold text-emerald-800 dark:text-emerald-300 bg-emerald-50 dark:bg-emerald-950/60 hover:bg-emerald-100 dark:hover:bg-emerald-900/60 border border-emerald-200 dark:border-emerald-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer'
            "
          >
            <mat-icon class="!text-sm !w-4 !h-4 leading-none">
              {{ store.mqttStreamLivePaused() ? 'play_arrow' : 'pause' }}
            </mat-icon>
            <span>{{ store.mqttStreamLivePaused() ? 'Wstrzymano (Wznów)' : 'Strumień: Na żywo' }}</span>
          </button>

          <button
            type="button"
            data-testid="mqtt-mtls-probe-btn"
            (click)="store.runLiveMtlsStreamProbe(true)"
            class="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-semibold text-sky-900 dark:text-sky-200 bg-sky-50 dark:bg-sky-950/60 hover:bg-sky-100 dark:hover:bg-sky-900/60 border border-sky-200 dark:border-sky-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <mat-icon class="!text-sm !w-4 !h-4 leading-none">network_check</mat-icon>
            <span>Skanuj handshake mTLS</span>
          </button>

          <button
            type="button"
            data-testid="mqtt-mtls-expand-btn"
            (click)="toggleExpanded()"
            [attr.aria-expanded]="expanded()"
            class="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <mat-icon class="!text-sm !w-4 !h-4 leading-none">
              {{ expanded() ? 'expand_less' : 'expand_more' }}
            </mat-icon>
            <span>{{ expanded() ? 'Zwiń strumienie' : 'Szczegóły (' + health.totalStreams + ')' }}</span>
          </button>

          <button
            type="button"
            data-testid="mqtt-mtls-audit-link"
            (click)="store.openAuditWorkspace('mtls')"
            class="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 bg-white dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <mat-icon class="!text-sm !w-4 !h-4 leading-none">lock</mat-icon>
            <span>Panel mTLS</span>
          </button>
        </div>
      </div>

      <!-- 4-Column Compact Metrics Grid -->
      <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        <div class="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 px-3.5 py-2.5">
          <div class="flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
            <span class="font-medium">Łącze Brokera &amp; Sesje Edge (:8883)</span>
            <mat-icon class="!text-sm !w-4 !h-4 text-slate-400">hub</mat-icon>
          </div>
          <div class="mt-1 flex items-baseline gap-2">
            <span
              data-testid="mqtt-edge-connected-count"
              [class]="
                broker.state === 'disconnected'
                  ? 'text-lg font-bold font-mono tabular-nums text-rose-700 dark:text-rose-400'
                  : 'text-lg font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100'
              "
            >
              {{ health.mqttEdgeConnected }} / {{ health.mqttEdgeTotal }}
            </span>
            <span class="text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
              {{ broker.shortLabel }} · {{ broker.throughputMsgPerMin }} msg/min
            </span>
          </div>
        </div>

        <div class="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 px-3.5 py-2.5">
          <div class="flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
            <span class="font-medium">Ingest API TLS 1.3 (GIOŚ / Airly)</span>
            <mat-icon class="!text-sm !w-4 !h-4 text-slate-400">cloud_sync</mat-icon>
          </div>
          <div class="mt-1 flex items-baseline gap-2">
            <span class="text-lg font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
              {{ health.tlsIngestConnected }} / {{ health.tlsIngestTotal }}
            </span>
            <span class="text-[11px] font-mono text-slate-500 dark:text-slate-400">kanały publiczne</span>
          </div>
        </div>

        <div class="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 px-3.5 py-2.5">
          <div class="flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
            <span class="font-medium">Skuteczność Handshake &amp; RTT</span>
            <mat-icon class="!text-sm !w-4 !h-4 text-slate-400">speed</mat-icon>
          </div>
          <div class="mt-1 flex items-baseline gap-2 font-mono tabular-nums">
            <span
              data-testid="mqtt-handshake-rate"
              [class]="
                health.handshakeSuccessRatePct < 100
                  ? 'text-lg font-bold text-rose-700 dark:text-rose-400'
                  : 'text-lg font-bold text-emerald-700 dark:text-emerald-400'
              "
            >
              {{ health.handshakeSuccessRatePct }}%
            </span>
            <span class="text-[11px] text-slate-500 dark:text-slate-400">
              · śr. {{ health.avgHandshakeLatencyMs }} ms
            </span>
          </div>
        </div>

        <div class="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 px-3.5 py-2.5">
          <div class="flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
            <span class="font-medium">Integralność PKI / OCSP / CRL</span>
            <mat-icon class="!text-sm !w-4 !h-4 text-slate-400">policy</mat-icon>
          </div>
          <div class="mt-1 flex flex-wrap items-center gap-2 text-xs font-mono tabular-nums">
            <span
              [class]="
                health.expiringCount > 0
                  ? 'font-semibold text-amber-700 dark:text-amber-400'
                  : 'text-slate-600 dark:text-slate-300'
              "
            >
              {{ health.expiringCount }} wygasające
            </span>
            <span class="text-slate-300 dark:text-slate-700">·</span>
            <span
              data-testid="mqtt-blocked-count"
              [class]="
                health.blockedCount > 0
                  ? 'font-bold text-rose-700 dark:text-rose-400'
                  : 'text-slate-600 dark:text-slate-300'
              "
            >
              {{ health.blockedCount }} zerwane
            </span>
          </div>
        </div>
      </div>

      <!-- Compact Always-Visible Stream Channel Strip (Click any node to inspect on Map/Table) -->
      <div class="flex flex-wrap items-center gap-2 pt-1">
        <span class="text-[11px] font-medium text-slate-500 dark:text-slate-400 mr-1">
          Kanały przychodzące:
        </span>
        @for (stream of visibleStreams(); track stream.stationCode) {
          <button
            type="button"
            [attr.data-testid]="'mqtt-stream-chip-' + stream.stationCode"
            (click)="store.selectStation(stream.stationCode)"
            [class]="streamChipClasses(stream)"
            [title]="stream.mqttTopic + ' · ' + stream.connectionStateLabel"
          >
            <span [class]="streamDotClasses(stream)"></span>
            <span class="font-semibold">{{ stream.stationCode }}</span>
            <span class="text-[10px] opacity-80">
              {{ streamShortState(stream) }}
            </span>
            <span class="text-[10px] opacity-75 tabular-nums">
              {{ stream.handshakeLatencyMs > 0 ? stream.handshakeLatencyMs + 'ms' : (broker.state === 'disconnected' ? 'OFF' : 'CRL') }}
            </span>
          </button>
        }
      </div>

      <!-- Collapsible Per-Stream Handshake Health Table -->
      @if (expanded()) {
        <div
          data-testid="mqtt-mtls-streams-table"
          class="overflow-x-auto border border-slate-200 dark:border-slate-800 rounded-lg"
        >
          <table class="w-full text-left border-collapse">
            <thead>
              <tr class="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/70 text-[11px] uppercase tracking-wider text-slate-500 dark:text-slate-400 font-semibold">
                <th class="py-2.5 px-3">Węzeł / Kanał</th>
                <th class="py-2.5 px-3">Protokół &amp; Temat MQTT</th>
                <th class="py-2.5 px-3">X.509 CN / Serial</th>
                <th class="py-2.5 px-3">Stan Handshake &amp; OCSP</th>
                <th class="py-2.5 px-3 text-right">RTT / Ruch</th>
                <th class="py-2.5 px-3 text-right">Akcja PKI</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-100 dark:divide-slate-800 text-xs">
              @for (stream of visibleStreams(); track stream.stationCode) {
                <tr class="hover:bg-slate-50/80 dark:hover:bg-slate-800/40 transition-colors">
                  <td class="py-2.5 px-3">
                    <button
                      type="button"
                      (click)="store.selectStation(stream.stationCode)"
                      class="text-left hover:underline cursor-pointer"
                    >
                      <div class="font-mono font-semibold text-slate-900 dark:text-slate-100">
                        {{ stream.stationCode }}
                      </div>
                      <div class="text-[11px] text-slate-500 dark:text-slate-400">
                        {{ stream.region }}
                      </div>
                    </button>
                  </td>
                  <td class="py-2.5 px-3 font-mono">
                    <div class="text-[11px] font-semibold text-slate-700 dark:text-slate-300">
                      {{ stream.transportLabel }}
                    </div>
                    <div class="text-[11px] text-slate-500 dark:text-slate-400 truncate max-w-[260px]">
                      {{ stream.mqttTopic }}
                    </div>
                  </td>
                  <td class="py-2.5 px-3 font-mono text-[11px]">
                    <div class="text-slate-800 dark:text-slate-200">{{ stream.commonName }}</div>
                    <div class="text-slate-500 dark:text-slate-400">SN: {{ stream.serialNumber }}</div>
                  </td>
                  <td class="py-2.5 px-3">
                    <span [class]="streamBadgeClasses(stream)">
                      <mat-icon class="!text-[13px] !w-3.5 !h-3.5 leading-none">
                        {{ streamStateIcon(stream) }}
                      </mat-icon>
                      <span>{{ stream.connectionStateLabel }}</span>
                    </span>
                    <div class="text-[10px] font-mono text-slate-500 dark:text-slate-400 mt-0.5 tabular-nums">
                      @if (stream.ocspStatus === 'revoked') {
                        CRL unieważniony · {{ formatUtcTime(stream.lastHandshakeAt) }}
                      } @else {
                        Ważny {{ stream.daysRemaining }} d · {{ formatUtcTime(stream.lastHandshakeAt) }}
                      }
                    </div>
                  </td>
                  <td class="py-2.5 px-3 text-right font-mono tabular-nums">
                    <div class="font-semibold text-slate-900 dark:text-slate-100">
                      {{ stream.handshakeLatencyMs > 0 ? stream.handshakeLatencyMs + ' ms' : '0 ms' }}
                    </div>
                    <div class="text-[10px] text-slate-500 dark:text-slate-400">
                      {{ stream.packetRateLabel }}
                    </div>
                  </td>
                  <td class="py-2.5 px-3 text-right">
                    <div class="inline-flex items-center justify-end gap-1.5">
                      <button
                        type="button"
                        (click)="store.verifyStationOcspHandshake(stream.stationCode)"
                        class="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium text-sky-800 dark:text-sky-300 bg-sky-50 dark:bg-sky-950/60 hover:bg-sky-100 dark:hover:bg-sky-900/60 border border-sky-200 dark:border-sky-800 rounded-md transition-colors whitespace-nowrap cursor-pointer"
                      >
                        <mat-icon class="!text-[13px] !w-3.5 !h-3.5 leading-none">fact_check</mat-icon>
                        <span>OCSP</span>
                      </button>
                      @if (stream.connectionState === 'expiring_warning') {
                        <button
                          type="button"
                          (click)="store.rotateStationMtlsCertificate(stream.stationCode)"
                          class="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium text-amber-900 dark:text-amber-200 bg-amber-50 dark:bg-amber-950/60 hover:bg-amber-100 dark:hover:bg-amber-900/60 border border-amber-200 dark:border-amber-800 rounded-md transition-colors whitespace-nowrap cursor-pointer"
                        >
                          <mat-icon class="!text-[13px] !w-3.5 !h-3.5 leading-none">autorenew</mat-icon>
                          <span>Odnów</span>
                        </button>
                      } @else if (stream.connectionState === 'handshake_blocked') {
                        <button
                          type="button"
                          (click)="store.toggleRevokeStationMtlsCertificate(stream.stationCode)"
                          class="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium text-emerald-900 dark:text-emerald-200 bg-emerald-50 dark:bg-emerald-950/60 hover:bg-emerald-100 dark:hover:bg-emerald-900/60 border border-emerald-200 dark:border-emerald-800 rounded-md transition-colors whitespace-nowrap cursor-pointer"
                        >
                          <mat-icon class="!text-[13px] !w-3.5 !h-3.5 leading-none">restart_alt</mat-icon>
                          <span>Przywróć</span>
                        </button>
                      }
                    </div>
                  </td>
                </tr>
              }
            </tbody>
          </table>
        </div>
      }
    </section>
  `,
})
export class MqttMtlsStatusBar {
  readonly store = inject(TelemetryStore);
  readonly expanded = signal<boolean>(false);

  readonly visibleStreams = computed(() => {
    const filteredCodes = new Set(this.store.filteredStations().map((s) => s.stationCode));
    const allStreams = this.store.mqttMtlsHealth().streams;
    if (filteredCodes.size === 0 || filteredCodes.size === allStreams.length) {
      return allStreams;
    }
    return allStreams.filter((s) => filteredCodes.has(s.stationCode));
  });

  toggleExpanded(): void {
    this.expanded.update((v) => !v);
  }

  formatUtcTime(iso: string): string {
    return iso.length >= 19 ? iso.slice(11, 19) : iso;
  }

  streamShortState(stream: MqttMtlsEndpointStreamStatus): string {
    switch (stream.connectionState) {
      case 'handshake_blocked':
        return 'ZABLOKOWANO';
      case 'tamper_quarantined':
        return 'KWARANTANNA';
      case 'expiring_warning':
        return `${stream.daysRemaining}d`;
      default:
        return stream.source === 'own' ? 'mTLS' : 'TLS1.3';
    }
  }

  streamStateIcon(stream: MqttMtlsEndpointStreamStatus): string {
    switch (stream.connectionState) {
      case 'handshake_blocked':
        return 'block';
      case 'tamper_quarantined':
        return 'shield_with_heart';
      case 'expiring_warning':
        return 'schedule';
      default:
        return 'check_circle';
    }
  }

  streamDotClasses(stream: MqttMtlsEndpointStreamStatus): string {
    switch (stream.connectionState) {
      case 'handshake_blocked':
        return 'w-1.5 h-1.5 rounded-full bg-rose-600 dark:bg-rose-400 shrink-0';
      case 'tamper_quarantined':
      case 'expiring_warning':
        return 'w-1.5 h-1.5 rounded-full bg-amber-500 dark:bg-amber-400 shrink-0';
      default:
        return 'w-1.5 h-1.5 rounded-full bg-emerald-600 dark:bg-emerald-400 shrink-0';
    }
  }

  streamChipClasses(stream: MqttMtlsEndpointStreamStatus): string {
    const isSelected = this.store.selectedStationCode() === stream.stationCode;
    const ring = isSelected ? ' ring-2 ring-sky-500/70 dark:ring-sky-400/70' : '';

    switch (stream.connectionState) {
      case 'handshake_blocked':
        return `inline-flex items-center gap-1.5 px-2 py-1 text-[11px] font-mono rounded-md border border-rose-200 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/60 text-rose-800 dark:text-rose-300 hover:bg-rose-100 dark:hover:bg-rose-900/60 transition-colors cursor-pointer${ring}`;
      case 'tamper_quarantined':
      case 'expiring_warning':
        return `inline-flex items-center gap-1.5 px-2 py-1 text-[11px] font-mono rounded-md border border-amber-200 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/60 text-amber-800 dark:text-amber-300 hover:bg-amber-100 dark:hover:bg-amber-900/60 transition-colors cursor-pointer${ring}`;
      default:
        return `inline-flex items-center gap-1.5 px-2 py-1 text-[11px] font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800/80 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-700 transition-colors cursor-pointer${ring}`;
    }
  }

  streamBadgeClasses(stream: MqttMtlsEndpointStreamStatus): string {
    switch (stream.connectionState) {
      case 'handshake_blocked':
        return 'inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-mono font-semibold rounded-md bg-rose-50 dark:bg-rose-950/60 text-rose-800 dark:text-rose-300 border border-rose-200 dark:border-rose-800';
      case 'tamper_quarantined':
      case 'expiring_warning':
        return 'inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-mono font-semibold rounded-md bg-amber-50 dark:bg-amber-950/60 text-amber-800 dark:text-amber-300 border border-amber-200 dark:border-amber-800';
      default:
        return 'inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-mono font-semibold rounded-md bg-emerald-50 dark:bg-emerald-950/60 text-emerald-800 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-800';
    }
  }
}

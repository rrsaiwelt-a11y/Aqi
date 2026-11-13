import { ChangeDetectionStrategy, Component, inject } from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { TelemetryStore } from '../core/telemetry-store';

@Component({
  selector: 'app-worm-audit-view',
  imports: [MatIconModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="space-y-8">
      <!-- WORM Integrity Banner -->
      <section class="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
        <div class="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div>
            <p class="text-xs font-mono text-slate-500">
              Warstwa 4 · Niezmienny Log WORM (Write Once, Read Many) · Łańcuch Skrótów SHA-256
            </p>
            <h1 class="text-xl font-bold text-slate-900 mt-1">
              Audyt Kryptograficzny WORM (<code class="font-mono text-base">worm_log_entries</code>) i Ingestu API
            </h1>
          </div>

          <div class="flex flex-wrap items-center gap-3">
            <button
              type="button"
              (click)="store.simulateBlockedWormUpdateAttempt()"
              class="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-slate-800 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors cursor-pointer"
            >
              <mat-icon class="!text-base !w-4 !h-4 leading-none">security</mat-icon>
              <span>Testuj próbę DELETE/UPDATE (Trigger WORM)</span>
            </button>
            <button
              type="button"
              (click)="store.triggerPublicApiSync()"
              class="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-sky-700 hover:bg-sky-800 rounded-lg transition-colors cursor-pointer"
            >
              <mat-icon class="!text-base !w-4 !h-4 leading-none">cloud_download</mat-icon>
              <span>Pobierz paczkę GIOŚ / Airly</span>
            </button>
          </div>
        </div>

        @let status = store.wormIntegrityStatus();
        <div class="p-4 rounded-lg bg-slate-50 border border-slate-200 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 text-xs font-mono">
          <div>
            @if (status.valid) {
              <span class="text-emerald-700 font-bold">
                ● ŁAŃCUCH KRYPTOGRAFICZNY WORM SPÓJNY (Zweryfikowano {{ status.checkedCount }} / {{ status.checkedCount }} bloków)
              </span>
            } @else {
              <span class="text-rose-700 font-bold">
                ✖ NARUSZENIE INTEGRALNOŚCI ŁAŃCUCHA WORM W BLOKU #{{ status.brokenAtLogId }}
              </span>
            }
          </div>
          <span class="text-slate-500">
            Reguła: payload_hash[i] = SHA256(previous_hash[i] || time || component || station || message)
          </span>
        </div>

        @if (store.wormTamperTestMessage(); as msg) {
          <div class="p-3.5 rounded-lg bg-rose-50 border border-rose-200 text-xs font-mono text-rose-900 flex items-center justify-between gap-3">
            <span>{{ msg }}</span>
            <button
              type="button"
              (click)="store.wormTamperTestMessage.set(null)"
              aria-label="Zamknij komunikat testu triggera WORM"
              class="text-rose-700 hover:text-rose-950 font-semibold cursor-pointer"
            >
              Zamknij
            </button>
          </div>
        }
      </section>

      <!-- WORM Log Entries Table -->
      <section class="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div class="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
          <h2 class="text-base font-semibold text-slate-900">
            Rejestr Append-Only (<code class="font-mono text-xs">worm_log_entries</code>)
          </h2>
          <span class="text-xs font-mono text-slate-500">
            Ochrona: Trigger PostgreSQL <code class="font-mono">trg_worm_no_update_delete</code>
          </span>
        </div>

        <div class="overflow-x-auto">
          <table class="w-full text-left border-collapse">
            <thead>
              <tr class="border-b border-slate-200 bg-slate-50 text-[11px] font-mono text-slate-500">
                <th class="py-2.5 px-4 font-semibold">ID</th>
                <th class="py-2.5 px-3 font-semibold">Czas (UTC)</th>
                <th class="py-2.5 px-3 font-semibold">Komponent / Stacja</th>
                <th class="py-2.5 px-4 font-semibold">Treść wpisu audytowego</th>
                <th class="py-2.5 px-4 font-semibold">Poprzedni Hash → Bieżący Hash (SHA-256)</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-200 text-xs font-mono">
              @for (entry of store.wormLogs(); track entry.logId) {
                <tr class="hover:bg-slate-50">
                  <td class="py-3 px-4 font-bold text-slate-900">#{{ entry.logId }}</td>
                  <td class="py-3 px-3 text-slate-600 whitespace-nowrap">{{ entry.time }}</td>
                  <td class="py-3 px-3 whitespace-nowrap">
                    @if (entry.level === 'CRITICAL') {
                      <span class="text-rose-700 font-bold">✖ {{ entry.component }}</span>
                    } @else if (entry.level === 'WARN') {
                      <span class="text-amber-700 font-semibold">▲ {{ entry.component }}</span>
                    } @else {
                      <span class="text-emerald-700 font-medium">● {{ entry.component }}</span>
                    }
                    <div class="text-slate-500">{{ entry.stationCode }}</div>
                  </td>
                  <td class="py-3 px-4 font-sans text-slate-800 max-w-md">
                    {{ entry.message }}
                  </td>
                  <td class="py-3 px-4 text-[11px] text-slate-600 whitespace-nowrap">
                    <div>prev: {{ entry.previousHash.slice(0, 18) }}…</div>
                    <div class="text-slate-900 font-semibold">curr: {{ entry.payloadHash.slice(0, 18) }}…</div>
                  </td>
                </tr>
              }
            </tbody>
          </table>
        </div>
      </section>

      <!-- Public API Ingest Log (GIOŚ & Airly) -->
      <section class="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div class="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
          <h2 class="text-base font-semibold text-slate-900">
            Log Ingestu Zewnętrznych API Publicznych (<code class="font-mono text-xs">api_ingest_log</code>)
          </h2>
          <span class="text-xs font-mono text-slate-500">Źródła: GIOŚ REST API · Airly API v2</span>
        </div>

        <div class="overflow-x-auto">
          <table class="w-full text-left border-collapse">
            <thead>
              <tr class="border-b border-slate-200 bg-slate-50 text-[11px] font-mono text-slate-500">
                <th class="py-2.5 px-4 font-semibold">Źródło</th>
                <th class="py-2.5 px-4 font-semibold">Endpoint</th>
                <th class="py-2.5 px-3 font-semibold">Czas Ingestu</th>
                <th class="py-2.5 px-3 font-semibold text-right">Rekordy</th>
                <th class="py-2.5 px-3 font-semibold text-right">Czas [ms]</th>
                <th class="py-2.5 px-4 font-semibold">Status HTTP</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-200 text-xs font-mono">
              @for (ing of store.apiIngestLogs(); track ing.ingestId) {
                <tr class="hover:bg-slate-50">
                  <td class="py-3 px-4 font-bold text-slate-900 uppercase">{{ ing.source }}</td>
                  <td class="py-3 px-4 text-slate-600 truncate max-w-xs">{{ ing.endpoint }}</td>
                  <td class="py-3 px-3 text-slate-600 whitespace-nowrap">{{ ing.ingestTime }}</td>
                  <td class="py-3 px-3 text-right tabular-nums font-semibold text-slate-900">
                    {{ ing.recordsCount }}
                  </td>
                  <td class="py-3 px-3 text-right tabular-nums text-slate-600">
                    {{ ing.durationMs }} ms
                  </td>
                  <td class="py-3 px-4 text-emerald-700 font-semibold">
                    ● {{ ing.statusCode }} {{ ing.status }}
                  </td>
                </tr>
              }
            </tbody>
          </table>
        </div>
      </section>
    </div>
  `,
})
export class WormAuditView {
  readonly store = inject(TelemetryStore);
}

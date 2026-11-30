import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { AuditWorkspaceSubTab, TelemetryStore } from '../core/telemetry-store';
import {
  ChangeAuditCategory,
  WormLogEntry,
  exportChangeAuditToCsv,
  exportWormLogsToCsv,
  extractWormSourceDevices,
  filterChangeAuditLogs,
  filterWormLogEntries,
} from '../core/zero-trust-engine';

@Component({
  selector: 'app-worm-audit-view',
  imports: [MatIconModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="space-y-8">
      <!-- Top Workspace Header & Sub-View Navigation -->
      <section class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5 transition-colors">
        <div class="flex flex-col xl:flex-row xl:items-center xl:justify-between gap-4">
          <div>
            <p class="text-xs font-mono text-slate-500 dark:text-slate-400">
              Warstwa 3 i 4 · Broker MQTT mTLS 1.3 (:8883) · Rejestr Zmian · Niezmienny Log WORM SHA-256
            </p>
            <h1 class="text-xl font-bold text-slate-900 dark:text-slate-100 mt-1">
              Audyt Zmian, Panel Certyfikatów mTLS / PKI oraz Łańcuch WORM
            </h1>
          </div>

          <div class="flex flex-wrap items-center gap-2.5 shrink-0">
            <button
              type="button"
              (click)="store.simulateBlockedWormUpdateAttempt()"
              class="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-slate-800 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-lg transition-colors cursor-pointer whitespace-nowrap shrink-0"
            >
              <mat-icon class="!text-base !w-4 !h-4 leading-none">security</mat-icon>
              <span>Testuj Trigger WORM</span>
            </button>
            <button
              type="button"
              (click)="store.triggerPublicApiSync()"
              class="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-slate-800 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-lg transition-colors cursor-pointer whitespace-nowrap shrink-0"
            >
              <mat-icon class="!text-base !w-4 !h-4 leading-none">cloud_download</mat-icon>
              <span>Synchronizuj API</span>
            </button>
            <button
              type="button"
              (click)="downloadChangeAuditCsv()"
              class="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-slate-900 dark:bg-sky-600 hover:bg-slate-800 dark:hover:bg-sky-500 rounded-lg transition-colors cursor-pointer whitespace-nowrap shrink-0"
            >
              <mat-icon class="!text-base !w-4 !h-4 leading-none">download</mat-icon>
              <span>Eksportuj audyt CSV</span>
            </button>
          </div>
        </div>

        <!-- Segmented Sub-Tab Selector -->
        <div
          class="flex flex-wrap items-center gap-1.5 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg w-fit"
          role="tablist"
          aria-label="Sekcje audytu i mTLS"
        >
          @for (tab of subTabs; track tab.id) {
            <button
              type="button"
              role="tab"
              [attr.aria-selected]="store.auditSubView() === tab.id"
              (click)="setSubView(tab.id)"
              [class]="
                store.auditSubView() === tab.id
                  ? 'inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold rounded-md bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs transition-colors cursor-pointer whitespace-nowrap shrink-0'
                  : 'inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-md text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 transition-colors cursor-pointer whitespace-nowrap shrink-0'
              "
            >
              <mat-icon class="!text-sm !w-4 !h-4 leading-none">{{ tab.icon }}</mat-icon>
              <span>{{ tab.label }}</span>
            </button>
          }
        </div>

        <!-- Live WORM Integrity Banner -->
        @let status = store.wormIntegrityStatus();
        <div class="p-4 rounded-lg bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3 text-xs font-mono">
          <div>
            @if (status.valid) {
              <span class="text-emerald-700 dark:text-emerald-400 font-bold">
                ● ŁAŃCUCH KRYPTOGRAFICZNY WORM SPÓJNY (Zweryfikowano {{ status.checkedCount }} / {{ status.checkedCount }} bloków)
              </span>
            } @else {
              <span class="text-rose-700 dark:text-rose-400 font-bold">
                ✖ NARUSZENIE INTEGRALNOŚCI ŁAŃCUCHA WORM W BLOKU #{{ status.brokenAtLogId }}
              </span>
            }
          </div>
          <span class="text-slate-500 dark:text-slate-400">
            Certyfikaty mTLS ważne: <strong class="text-slate-800 dark:text-slate-200">{{ store.mtlsSummary().validCount }}</strong>
            · Wygasające: <strong class="text-amber-700 dark:text-amber-400">{{ store.mtlsSummary().expiringCount }}</strong>
            · Wpisy zmian: <strong class="text-slate-800 dark:text-slate-200">{{ store.changeAuditLogs().length }}</strong>
          </span>
        </div>

        @if (store.wormTamperTestMessage(); as msg) {
          <div class="p-3.5 rounded-lg bg-rose-50 dark:bg-rose-950/50 border border-rose-200 dark:border-rose-800/80 text-xs font-mono text-rose-900 dark:text-rose-200 flex items-center justify-between gap-3">
            <span>{{ msg }}</span>
            <button
              type="button"
              (click)="store.wormTamperTestMessage.set(null)"
              aria-label="Zamknij komunikat testu triggera WORM"
              class="inline-flex items-center gap-1 text-rose-700 dark:text-rose-300 hover:text-rose-950 dark:hover:text-rose-100 font-semibold cursor-pointer whitespace-nowrap shrink-0"
            >
              <mat-icon class="!text-sm !w-4 !h-4 leading-none">close</mat-icon>
              <span>Zamknij</span>
            </button>
          </div>
        }
      </section>

      <!-- ================================================================ -->
      <!-- SECTION 1: PANEL mTLS & X.509 PKI (PORT 8883 + ACL + OCSP/CRL)   -->
      <!-- ================================================================ -->
      @if (store.auditSubView() === 'all' || store.auditSubView() === 'mtls') {
        @let pkisum = store.mtlsSummary();
        <section
          data-testid="mtls-panel-section"
          class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-6 transition-colors"
        >
          <div class="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3 pb-4 border-b border-slate-200 dark:border-slate-800">
            <div>
              <h2 class="text-base font-bold text-slate-900 dark:text-slate-100">
                Panel mTLS 1.3, Certyfikatów X.509 oraz Reguł ACL Brokera Mosquitto (:8883)
              </h2>
              <p class="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Dwustronna autentykacja certyfikatami klientów Edge (SAN SPIFFE / CN), kontrola statusu OCSP/CRL, rotacja certyfikatów oraz test izolacji tematów MQTT.
              </p>
            </div>
            <span class="text-xs font-mono text-slate-500 dark:text-slate-400 whitespace-nowrap">
              Szyfrowanie: TLS 1.3 · TLS_AES_256_GCM_SHA384
            </span>
          </div>

          <!-- 4 KPI Cards for mTLS PKI Health -->
          <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-4 bg-slate-50/60 dark:bg-slate-950/60">
              <div class="text-xs text-slate-500 dark:text-slate-400 font-medium">Ważne certyfikaty (OCSP GOOD)</div>
              <div class="mt-1.5 flex items-baseline gap-2">
                <span class="text-2xl font-bold font-mono tabular-nums text-emerald-700 dark:text-emerald-400">
                  {{ pkisum.validCount }}
                </span>
                <span class="text-xs font-mono text-slate-500 dark:text-slate-400">/ {{ pkisum.total }} punktów</span>
              </div>
              <p class="mt-1 text-xs text-slate-600 dark:text-slate-400">Zaufane przez Pomorskie-AQI-Edge-SubCA-v2</p>
            </div>

            <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-4 bg-slate-50/60 dark:bg-slate-950/60">
              <div class="text-xs text-slate-500 dark:text-slate-400 font-medium">Wygasające wkrótce (≤ 45 dni)</div>
              <div class="mt-1.5 flex items-baseline gap-2">
                <span class="text-2xl font-bold font-mono tabular-nums text-amber-700 dark:text-amber-400">
                  {{ pkisum.expiringCount }}
                </span>
                <span class="text-xs font-mono text-slate-500 dark:text-slate-400">wymaga rotacji</span>
              </div>
              <p class="mt-1 text-xs text-slate-600 dark:text-slate-400">Zalecane odnowienie +365 dni przed wygaśnięciem</p>
            </div>

            <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-4 bg-slate-50/60 dark:bg-slate-950/60">
              <div class="text-xs text-slate-500 dark:text-slate-400 font-medium">Odwołane na liście CRL / OCSP</div>
              <div class="mt-1.5 flex items-baseline gap-2">
                <span class="text-2xl font-bold font-mono tabular-nums text-rose-700 dark:text-rose-400">
                  {{ pkisum.revokedCount }}
                </span>
                <span class="text-xs font-mono text-slate-500 dark:text-slate-400">zablokowane</span>
              </div>
              <p class="mt-1 text-xs text-slate-600 dark:text-slate-400">Natychmiastowe odrzucenie TLS Handshake</p>
            </div>

            <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-4 bg-slate-50/60 dark:bg-slate-950/60">
              <div class="text-xs text-slate-500 dark:text-slate-400 font-medium">Ścisłe ACL (CN == station_code)</div>
              <div class="mt-1.5 flex items-baseline gap-2">
                <span class="text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                  {{ pkisum.edgeStrictCount }}
                </span>
                <span class="text-xs font-mono text-slate-500 dark:text-slate-400">węzłów Edge</span>
              </div>
              <p class="mt-1 text-xs text-slate-600 dark:text-slate-400">Izolacja tematów publikacji QoS 1</p>
            </div>
          </div>

          <!-- Interactive MQTT ACL Cross-Publish & CN Probe Tester -->
          <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-4 bg-slate-50/70 dark:bg-slate-950/60 space-y-3">
            <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
              <div class="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Tester Reguł ACL Brokera MQTT (:8883) — Symulacja Zgodności Certyfikatu CN z Tematem Publikacji
              </div>
              <span class="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                Reguła: pattern write sensors/airquality/%u/telemetry
              </span>
            </div>

            <div class="grid grid-cols-1 lg:grid-cols-12 gap-3 items-end">
              <div class="lg:col-span-4 space-y-1">
                <label for="acl-client-cn" class="block text-[11px] font-mono text-slate-600 dark:text-slate-400">
                  Certyfikat klienta X.509 (CN)
                </label>
                <select
                  id="acl-client-cn"
                  [value]="aclProbeCn()"
                  (change)="onAclCnChange($event)"
                  class="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:border-sky-600"
                >
                  @for (ep of store.mtlsRegistry(); track ep.stationCode) {
                    @if (ep.source === 'own') {
                      <option
                        [value]="ep.commonName"
                        [selected]="ep.commonName === aclProbeCn()"
                      >
                        {{ ep.commonName }} ({{ ep.region }})
                      </option>
                    }
                  }
                </select>
              </div>

              <div class="lg:col-span-5 space-y-1">
                <label for="acl-target-topic" class="block text-[11px] font-mono text-slate-600 dark:text-slate-400">
                  Docelowy temat MQTT PUBLISH
                </label>
                <select
                  id="acl-target-topic"
                  [value]="aclProbeTopic()"
                  (change)="onAclTopicChange($event)"
                  class="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:border-sky-600"
                >
                  @for (ep of store.mtlsRegistry(); track ep.stationCode) {
                    @if (ep.source === 'own') {
                      <option
                        [value]="ep.aclTopicPattern"
                        [selected]="ep.aclTopicPattern === aclProbeTopic()"
                      >
                        {{ ep.aclTopicPattern }}
                      </option>
                    }
                  }
                </select>
              </div>

              <div class="lg:col-span-3">
                <button
                  type="button"
                  data-testid="run-acl-probe-btn"
                  (click)="executeAclProbe()"
                  class="w-full inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-sky-700 hover:bg-sky-800 rounded-lg transition-colors cursor-pointer whitespace-nowrap"
                >
                  <mat-icon class="!text-sm !w-4 !h-4 leading-none">policy</mat-icon>
                  <span>Testuj ACL MQTT</span>
                </button>
              </div>
            </div>

            @if (store.lastAclProbeResult(); as probe) {
              <div
                data-testid="acl-probe-result"
                [class]="
                  probe.allowed
                    ? 'p-3 rounded-lg bg-emerald-50 dark:bg-emerald-950/50 border border-emerald-200 dark:border-emerald-800/80 text-xs font-mono text-emerald-900 dark:text-emerald-200 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2'
                    : 'p-3 rounded-lg bg-amber-50 dark:bg-amber-950/50 border border-amber-200 dark:border-amber-800/80 text-xs font-mono text-amber-900 dark:text-amber-200 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2'
                "
              >
                <span>
                  <strong>{{ probe.ruleMatched }}:</strong> {{ probe.reason }}
                </span>
                <span class="text-[11px] opacity-80 whitespace-nowrap">{{ probe.checkedAt }}</span>
              </div>
            }
          </div>

          <!-- X.509 Certificates & Endpoints Table -->
          <div class="border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
            <div class="overflow-x-auto">
              <table class="w-full text-left border-collapse">
                <thead>
                  <tr class="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-800/70 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                    <th class="py-2.5 px-4 font-semibold">Węzeł / CN &amp; SAN</th>
                    <th class="py-2.5 px-3 font-semibold">Serial X.509 &amp; Wystawca CA</th>
                    <th class="py-2.5 px-3 font-semibold text-right">Ważność / Pozostało</th>
                    <th class="py-2.5 px-3 font-semibold">Status OCSP / CRL</th>
                    <th class="py-2.5 px-3 font-semibold">Reguła ACL MQTT</th>
                    <th class="py-2.5 px-4 font-semibold text-right">Akcje PKI</th>
                  </tr>
                </thead>
                <tbody class="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                  @for (ep of store.mtlsRegistry(); track ep.stationCode) {
                    <tr class="hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors">
                      <td class="py-3 px-4">
                        <div class="font-mono font-bold text-slate-900 dark:text-slate-100">{{ ep.commonName }}</div>
                        <div class="text-[11px] font-mono text-slate-500 dark:text-slate-400 truncate max-w-[260px]" [title]="ep.sanUri">
                          {{ ep.sanUri }}
                        </div>
                      </td>
                      <td class="py-3 px-3 font-mono">
                        <div class="font-semibold text-slate-900 dark:text-slate-100">{{ ep.serialNumber }}</div>
                        <div class="text-[11px] text-slate-500 dark:text-slate-400">{{ ep.issuerCa }}</div>
                      </td>
                      <td class="py-3 px-3 text-right font-mono tabular-nums whitespace-nowrap">
                        <div class="text-slate-900 dark:text-slate-100 font-semibold">{{ ep.validUntil.slice(0, 10) }}</div>
                        <div
                          [class]="
                            ep.daysRemaining <= 45
                              ? 'text-[11px] text-amber-700 dark:text-amber-400 font-semibold'
                              : 'text-[11px] text-slate-500 dark:text-slate-400'
                          "
                        >
                          {{ ep.daysRemaining }} dni
                        </div>
                      </td>
                      <td class="py-3 px-3 font-mono whitespace-nowrap">
                        @if (ep.ocspStatus === 'valid') {
                          <span class="text-emerald-700 dark:text-emerald-400 font-semibold">● OCSP GOOD</span>
                        } @else if (ep.ocspStatus === 'expiring_soon') {
                          <span class="text-amber-700 dark:text-amber-400 font-semibold">▲ WYGASA WKRÓTCE</span>
                        } @else {
                          <span class="text-rose-700 dark:text-rose-400 font-bold">✖ REVOKED (CRL)</span>
                        }
                        <div class="text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                          Handshake: {{ ep.lastHandshakeAt }}
                        </div>
                      </td>
                      <td class="py-3 px-3 font-mono text-[11px]">
                        <div class="font-semibold text-slate-800 dark:text-slate-200">{{ ep.aclMode }}</div>
                        <div class="text-slate-500 dark:text-slate-400 truncate max-w-[230px]" [title]="ep.aclTopicPattern">
                          {{ ep.aclTopicPattern }}
                        </div>
                      </td>
                      <td class="py-3 px-4 text-right whitespace-nowrap">
                        <div class="inline-flex items-center justify-end gap-1.5">
                          <button
                            type="button"
                            (click)="store.verifyStationOcspHandshake(ep.stationCode)"
                            class="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-semibold border border-slate-200 dark:border-slate-700 rounded-md bg-white dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 cursor-pointer whitespace-nowrap"
                          >
                            <mat-icon class="!text-xs !w-3.5 !h-3.5 leading-none">verified_user</mat-icon>
                            <span>OCSP</span>
                          </button>
                          <button
                            type="button"
                            (click)="store.rotateStationMtlsCertificate(ep.stationCode)"
                            class="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-semibold border border-sky-200 dark:border-sky-800 rounded-md bg-sky-50 dark:bg-sky-950/60 hover:bg-sky-100 dark:hover:bg-sky-900/60 text-sky-800 dark:text-sky-300 cursor-pointer whitespace-nowrap"
                          >
                            <mat-icon class="!text-xs !w-3.5 !h-3.5 leading-none">autorenew</mat-icon>
                            <span>Rotuj</span>
                          </button>
                          @if (ep.source === 'own') {
                            <button
                              type="button"
                              (click)="store.toggleRevokeStationMtlsCertificate(ep.stationCode)"
                              [class]="
                                ep.ocspStatus === 'revoked'
                                  ? 'inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-semibold border border-emerald-200 dark:border-emerald-800 rounded-md bg-emerald-50 dark:bg-emerald-950/60 hover:bg-emerald-100 dark:hover:bg-emerald-900/60 text-emerald-800 dark:text-emerald-300 cursor-pointer whitespace-nowrap'
                                  : 'inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-semibold border border-rose-200 dark:border-rose-800 rounded-md bg-rose-50 dark:bg-rose-950/60 hover:bg-rose-100 dark:hover:bg-rose-900/60 text-rose-800 dark:text-rose-300 cursor-pointer whitespace-nowrap'
                              "
                            >
                              <mat-icon class="!text-xs !w-3.5 !h-3.5 leading-none">
                                {{ ep.ocspStatus === 'revoked' ? 'lock_open' : 'block' }}
                              </mat-icon>
                              <span>{{ ep.ocspStatus === 'revoked' ? 'Przywróć' : 'Odwołaj' }}</span>
                            </button>
                          }
                        </div>
                      </td>
                    </tr>
                  }
                </tbody>
              </table>
            </div>
          </div>
        </section>
      }

      <!-- ================================================================ -->
      <!-- SECTION 2: DZIENNIK AUDYTU ZMIAN (CHANGE AUDIT TRAIL)             -->
      <!-- ================================================================ -->
      @if (store.auditSubView() === 'all' || store.auditSubView() === 'changes') {
        <section
          data-testid="change-audit-log-section"
          class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5 transition-colors"
        >
          <div class="flex flex-col xl:flex-row xl:items-center xl:justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
            <div>
              <h2 class="text-base font-bold text-slate-900 dark:text-slate-100">
                Dziennik Audytu Zmian (<code class="font-mono text-xs">change_audit_log</code> · NIS2 Art. 21)
              </h2>
              <p class="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Chronologiczny rejestr zmian konfiguracji PKI/mTLS, zamykania incydentów, testów ACL, symulacji pakietów i operacji WORM wraz ze stanem „Przed → Po”.
              </p>
            </div>

            <div class="flex flex-wrap items-center gap-2">
              <div class="relative w-72">
                <label for="change-audit-search" class="sr-only">
                  Szukaj w dzienniku audytu zmian
                </label>
                <input
                  id="change-audit-search"
                  type="text"
                  [value]="changeSearchQuery()"
                  (input)="onChangeSearch($event)"
                  placeholder="Szukaj po stacji, aktorze lub akcji…"
                  class="w-full pl-3 pr-8 py-1.5 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none focus:border-sky-600"
                />
                @if (changeSearchQuery()) {
                  <button
                    type="button"
                    (click)="changeSearchQuery.set('')"
                    aria-label="Wyczyść filtr dziennika zmian"
                    class="absolute right-2 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
                  >
                    <mat-icon class="!text-sm !w-4 !h-4 leading-none">close</mat-icon>
                  </button>
                }
              </div>

              <button
                type="button"
                (click)="downloadChangeAuditCsv()"
                class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-lg cursor-pointer whitespace-nowrap"
              >
                <mat-icon class="!text-sm !w-4 !h-4 leading-none">file_download</mat-icon>
                <span>Pobierz CSV ({{ filteredChangeLogs().length }})</span>
              </button>
            </div>
          </div>

          <!-- Category Filter Buttons -->
          <div class="flex flex-wrap items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg w-fit" role="group" aria-label="Filtr kategorii zmian">
            @for (catOpt of changeCategoryOptions; track catOpt.id) {
              <button
                type="button"
                (click)="changeCategoryFilter.set(catOpt.id)"
                [class]="
                  changeCategoryFilter() === catOpt.id
                    ? 'px-3 py-1.5 text-xs font-semibold rounded-md bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs cursor-pointer whitespace-nowrap shrink-0'
                    : 'px-3 py-1.5 text-xs font-medium rounded-md text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer whitespace-nowrap shrink-0'
                "
              >
                {{ catOpt.label }}
              </button>
            }
          </div>

          @if (filteredChangeLogs().length === 0) {
            <div class="p-8 text-center border border-slate-200 dark:border-slate-800 rounded-lg bg-slate-50/40 dark:bg-slate-950/40 space-y-2">
              <p class="text-xs text-slate-600 dark:text-slate-400">
                Brak wpisów w Dzienniku Audytu Zmian spełniających wybrane kryteria.
              </p>
              <button
                type="button"
                (click)="resetChangeAuditFilters()"
                class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-sky-700 dark:text-sky-300 bg-sky-50 dark:bg-sky-950/60 hover:bg-sky-100 dark:hover:bg-sky-900/60 rounded-lg cursor-pointer"
              >
                <mat-icon class="!text-sm !w-4 !h-4 leading-none">restart_alt</mat-icon>
                <span>Pokaż wszystkie wpisy zmian</span>
              </button>
            </div>
          } @else {
            <div class="border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
              <div class="overflow-x-auto">
                <table class="w-full text-left border-collapse">
                  <thead>
                    <tr class="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-800/70 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                      <th class="py-2.5 px-4 font-semibold">Czas (UTC) &amp; ID</th>
                      <th class="py-2.5 px-3 font-semibold">Aktor / Kategoria</th>
                      <th class="py-2.5 px-3 font-semibold">Akcja &amp; Zasób</th>
                      <th class="py-2.5 px-4 font-semibold">Zmiana stanu (Przed → Po)</th>
                      <th class="py-2.5 px-4 font-semibold">Skrót SHA-256</th>
                    </tr>
                  </thead>
                  <tbody class="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                    @for (chg of filteredChangeLogs(); track chg.auditChangeId) {
                      <tr class="hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors">
                        <td class="py-3 px-4 font-mono whitespace-nowrap">
                          <div class="text-slate-900 dark:text-slate-100 font-semibold tabular-nums">{{ chg.timestamp }}</div>
                          <div class="text-[11px] text-slate-500 dark:text-slate-400">{{ chg.auditChangeId }}</div>
                        </td>
                        <td class="py-3 px-3 whitespace-nowrap">
                          <div class="font-mono font-medium text-slate-800 dark:text-slate-200">{{ chg.actor }}</div>
                          <div class="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                            {{ formatCategoryLabel(chg.category) }}
                          </div>
                        </td>
                        <td class="py-3 px-3 font-mono">
                          @if (chg.severity === 'critical') {
                            <div class="text-rose-700 dark:text-rose-400 font-bold">✖ {{ chg.action }}</div>
                          } @else if (chg.severity === 'warning') {
                            <div class="text-amber-700 dark:text-amber-400 font-semibold">▲ {{ chg.action }}</div>
                          } @else {
                            <div class="text-emerald-700 dark:text-emerald-400 font-semibold">● {{ chg.action }}</div>
                          }
                          <div class="text-slate-600 dark:text-slate-400">{{ chg.targetResource }}</div>
                        </td>
                        <td class="py-3 px-4 font-mono text-[11px]">
                          <div class="text-slate-500 dark:text-slate-400">Przed: {{ chg.beforeState }}</div>
                          <div class="text-slate-900 dark:text-slate-100 font-semibold">Po: {{ chg.afterState }}</div>
                        </td>
                        <td class="py-3 px-4 font-mono text-[11px] text-slate-500 dark:text-slate-400 whitespace-nowrap" [title]="chg.changeHash">
                          {{ chg.changeHash.slice(0, 18) }}…
                        </td>
                      </tr>
                    }
                  </tbody>
                </table>
              </div>
            </div>
          }
        </section>
      }

      <!-- ================================================================ -->
      <!-- SECTION 3: WORM APPEND-ONLY LOG & PUBLIC API INGEST LOG          -->
      <!-- ================================================================ -->
      @if (store.auditSubView() === 'all' || store.auditSubView() === 'worm') {
        <!-- WORM Log Entries Table -->
        <section
          data-testid="worm-log-section"
          class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden transition-colors"
        >
          <div class="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <div>
              <h2 class="text-base font-semibold text-slate-900 dark:text-slate-100">
                Rejestr Append-Only (<code class="font-mono text-xs">worm_log_entries</code>)
              </h2>
              <p class="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Każdy blok łączy skrót poprzedniego wpisu z treścią zdarzenia — blokada Trigger PostgreSQL <code class="font-mono">trg_worm_no_update_delete</code>.
              </p>
            </div>
            <div class="flex flex-wrap items-center gap-2 shrink-0">
              <button
                type="button"
                data-testid="worm-export-csv-btn"
                [disabled]="store.wormLogs().length === 0"
                (click)="downloadWormLogsCsv()"
                class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-emerald-900 dark:text-emerald-200 bg-emerald-50 dark:bg-emerald-950/60 hover:bg-emerald-100 dark:hover:bg-emerald-900/60 border border-emerald-200 dark:border-emerald-800 rounded-lg transition-colors cursor-pointer whitespace-nowrap shrink-0 disabled:opacity-40 disabled:cursor-not-allowed"
              >
                <mat-icon class="!text-sm !w-4 !h-4 leading-none">file_download</mat-icon>
                <span>Eksportuj WORM CSV ({{ store.wormLogs().length }})</span>
              </button>
              <button
                type="button"
                data-testid="worm-export-json-btn"
                [disabled]="store.wormLogs().length === 0"
                (click)="downloadWormChainJson()"
                class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-lg transition-colors cursor-pointer whitespace-nowrap shrink-0 disabled:opacity-40 disabled:cursor-not-allowed"
              >
                <mat-icon class="!text-sm !w-4 !h-4 leading-none">data_object</mat-icon>
                <span>Eksportuj łańcuch WORM (JSON)</span>
              </button>
            </div>
          </div>

          <!-- Search Bar & Filter Controls for WORM Log Entries -->
          <div
            data-testid="worm-filter-toolbar"
            class="px-6 py-4 border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 space-y-3"
          >
            <div class="flex flex-col lg:flex-row lg:items-center gap-3">
              <!-- Search Input -->
              <div class="relative flex-1 min-w-[240px]">
                <label for="worm-log-search" class="sr-only">
                  Szukaj w rejestrze WORM
                </label>
                <mat-icon class="!text-sm !w-4 !h-4 leading-none text-slate-400 dark:text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none">
                  search
                </mat-icon>
                <input
                  id="worm-log-search"
                  data-testid="worm-search-input"
                  type="text"
                  [value]="wormSearchQuery()"
                  (input)="onWormSearch($event)"
                  placeholder="Szukaj po treści zdarzenia, stacji, komponencie, ID lub hash SHA-256…"
                  class="w-full pl-9 pr-8 py-2 text-xs bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none focus:border-sky-600 dark:focus:border-sky-500"
                />
                @if (wormSearchQuery()) {
                  <button
                    type="button"
                    data-testid="worm-search-clear-btn"
                    (click)="wormSearchQuery.set('')"
                    aria-label="Wyczyść wyszukiwanie WORM"
                    class="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
                  >
                    <mat-icon class="!text-sm !w-4 !h-4 leading-none">close</mat-icon>
                  </button>
                }
              </div>

              <!-- Severity Level Segmented Filter -->
              <div
                class="flex flex-wrap items-center gap-1 p-1 bg-slate-200/70 dark:bg-slate-800 rounded-lg w-fit shrink-0"
                role="group"
                aria-label="Filtr poziomu ważności WORM"
              >
                @for (lvlOpt of wormLevelOptions; track lvlOpt.id) {
                  <button
                    type="button"
                    [attr.data-testid]="'worm-level-filter-' + lvlOpt.id"
                    [attr.aria-pressed]="wormLevelFilter() === lvlOpt.id"
                    (click)="wormLevelFilter.set(lvlOpt.id)"
                    [class]="
                      wormLevelFilter() === lvlOpt.id
                        ? 'px-3 py-1.5 text-xs font-semibold rounded-md bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs transition-colors cursor-pointer whitespace-nowrap shrink-0'
                        : 'px-3 py-1.5 text-xs font-medium rounded-md text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 transition-colors cursor-pointer whitespace-nowrap shrink-0'
                    "
                  >
                    {{ lvlOpt.label }}
                  </button>
                }
              </div>

              <!-- Source Device Dropdown -->
              <div class="flex items-center gap-2 shrink-0">
                <label for="worm-device-select" class="text-xs font-medium text-slate-600 dark:text-slate-400 whitespace-nowrap">
                  Urządzenie:
                </label>
                <select
                  id="worm-device-select"
                  data-testid="worm-device-filter"
                  [value]="wormDeviceFilter()"
                  (change)="onWormDeviceChange($event)"
                  class="px-3 py-2 text-xs font-mono bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:border-sky-600 dark:focus:border-sky-500 min-w-[180px]"
                >
                  <option value="ALL" [selected]="wormDeviceFilter() === 'ALL'">
                    Wszystkie urządzenia ({{ wormSourceDevices().length }})
                  </option>
                  @for (dev of wormSourceDevices(); track dev) {
                    <option [value]="dev" [selected]="wormDeviceFilter() === dev">
                      {{ dev }}
                    </option>
                  }
                </select>
              </div>
            </div>

            <!-- Timestamp Range (UTC) + Filtered Counter & Reset -->
            <div class="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3 pt-1">
              <div class="flex flex-wrap items-center gap-3">
                <div class="flex items-center gap-2">
                  <label for="worm-time-from" class="text-xs font-medium text-slate-600 dark:text-slate-400 whitespace-nowrap">
                    Od (UTC):
                  </label>
                  <input
                    id="worm-time-from"
                    data-testid="worm-time-from"
                    type="datetime-local"
                    [value]="wormTimeFrom()"
                    (change)="onWormTimeFromChange($event)"
                    (input)="onWormTimeFromChange($event)"
                    class="px-2.5 py-1.5 text-xs font-mono tabular-nums bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:border-sky-600 dark:focus:border-sky-500"
                  />
                </div>

                <div class="flex items-center gap-2">
                  <label for="worm-time-to" class="text-xs font-medium text-slate-600 dark:text-slate-400 whitespace-nowrap">
                    Do (UTC):
                  </label>
                  <input
                    id="worm-time-to"
                    data-testid="worm-time-to"
                    type="datetime-local"
                    [value]="wormTimeTo()"
                    (change)="onWormTimeToChange($event)"
                    (input)="onWormTimeToChange($event)"
                    class="px-2.5 py-1.5 text-xs font-mono tabular-nums bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:border-sky-600 dark:focus:border-sky-500"
                  />
                </div>
              </div>

              <div class="flex flex-wrap items-center gap-3">
                <span
                  data-testid="worm-filtered-count"
                  class="text-xs font-mono tabular-nums text-slate-600 dark:text-slate-400"
                >
                  Widoczne: <strong class="text-slate-900 dark:text-slate-100">{{ filteredWormLogs().length }}</strong> / {{ store.wormLogs().length }} bloków
                </span>

                @if (hasActiveWormFilters()) {
                  <button
                    type="button"
                    data-testid="worm-reset-filters-btn"
                    (click)="resetWormFilters()"
                    class="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-semibold text-sky-800 dark:text-sky-300 bg-sky-50 dark:bg-sky-950/60 hover:bg-sky-100 dark:hover:bg-sky-900/60 border border-sky-200 dark:border-sky-800 rounded-lg transition-colors cursor-pointer whitespace-nowrap shrink-0"
                  >
                    <mat-icon class="!text-sm !w-4 !h-4 leading-none">restart_alt</mat-icon>
                    <span>Wyczyść filtry</span>
                  </button>
                }
              </div>
            </div>
          </div>

          @if (filteredWormLogs().length === 0) {
            <div
              data-testid="worm-empty-state"
              class="p-10 text-center bg-slate-50/40 dark:bg-slate-950/30 space-y-3"
            >
              <p class="text-xs text-slate-600 dark:text-slate-400">
                Brak wpisów w rejestrze WORM spełniających wybrane kryteria wyszukiwania lub zakresu czasu.
              </p>
              <button
                type="button"
                data-testid="worm-empty-reset-btn"
                (click)="resetWormFilters()"
                class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-sky-700 dark:text-sky-300 bg-sky-50 dark:bg-sky-950/60 hover:bg-sky-100 dark:hover:bg-sky-900/60 border border-sky-200 dark:border-sky-800 rounded-lg transition-colors cursor-pointer whitespace-nowrap"
              >
                <mat-icon class="!text-sm !w-4 !h-4 leading-none">restart_alt</mat-icon>
                <span>Pokaż wszystkie wpisy WORM</span>
              </button>
            </div>
          } @else {
            <div class="overflow-x-auto">
              <table data-testid="worm-log-table" class="w-full text-left border-collapse">
                <thead>
                  <tr class="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-800/70 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                    <th class="py-2.5 px-4 font-semibold">ID</th>
                    <th class="py-2.5 px-3 font-semibold">Czas (UTC)</th>
                    <th class="py-2.5 px-3 font-semibold">Komponent / Stacja</th>
                    <th class="py-2.5 px-4 font-semibold">Treść wpisu audytowego</th>
                    <th class="py-2.5 px-4 font-semibold">Poprzedni Hash → Bieżący Hash (SHA-256)</th>
                  </tr>
                </thead>
                <tbody class="divide-y divide-slate-200 dark:divide-slate-800 text-xs font-mono">
                  @for (entry of filteredWormLogs(); track entry.logId) {
                    <tr
                      data-testid="worm-log-row"
                      [attr.data-worm-level]="entry.level"
                      [attr.data-worm-device]="entry.stationCode"
                      class="hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors"
                    >
                      <td class="py-3 px-4 font-bold text-slate-900 dark:text-slate-100 tabular-nums">#{{ entry.logId }}</td>
                      <td class="py-3 px-3 text-slate-600 dark:text-slate-400 whitespace-nowrap tabular-nums">{{ entry.time }}</td>
                      <td class="py-3 px-3 whitespace-nowrap">
                        @if (entry.level === 'CRITICAL') {
                          <span class="text-rose-700 dark:text-rose-400 font-bold">✖ {{ entry.component }}</span>
                        } @else if (entry.level === 'WARN') {
                          <span class="text-amber-700 dark:text-amber-400 font-semibold">▲ {{ entry.component }}</span>
                        } @else {
                          <span class="text-emerald-700 dark:text-emerald-400 font-medium">● {{ entry.component }}</span>
                        }
                        <div class="text-slate-500 dark:text-slate-400">{{ entry.stationCode }}</div>
                      </td>
                      <td class="py-3 px-4 font-sans text-slate-800 dark:text-slate-200 max-w-md">
                        {{ entry.message }}
                      </td>
                      <td class="py-3 px-4 text-[11px] text-slate-600 dark:text-slate-400 whitespace-nowrap">
                        <div>prev: {{ entry.previousHash.slice(0, 18) }}…</div>
                        <div class="text-slate-900 dark:text-slate-100 font-semibold">curr: {{ entry.payloadHash.slice(0, 18) }}…</div>
                      </td>
                    </tr>
                  }
                </tbody>
              </table>
            </div>
          }
        </section>

        <!-- Public API Ingest Log (GIOŚ & Airly) -->
        <section class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden transition-colors">
          <div class="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
            <h2 class="text-base font-semibold text-slate-900 dark:text-slate-100">
              Log Ingestu Zewnętrznych API Publicznych (<code class="font-mono text-xs">api_ingest_log</code>)
            </h2>
            <span class="text-xs font-mono text-slate-500 dark:text-slate-400">Źródła: GIOŚ REST API · Airly API v2</span>
          </div>

          <div class="overflow-x-auto">
            <table class="w-full text-left border-collapse">
              <thead>
                <tr class="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-800/70 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                  <th class="py-2.5 px-4 font-semibold">Źródło</th>
                  <th class="py-2.5 px-4 font-semibold">Endpoint</th>
                  <th class="py-2.5 px-3 font-semibold">Czas Ingestu</th>
                  <th class="py-2.5 px-3 font-semibold text-right">Rekordy</th>
                  <th class="py-2.5 px-3 font-semibold text-right">Czas [ms]</th>
                  <th class="py-2.5 px-4 font-semibold">Status HTTP</th>
                </tr>
              </thead>
              <tbody class="divide-y divide-slate-200 dark:divide-slate-800 text-xs font-mono">
                @for (ing of store.apiIngestLogs(); track ing.ingestId) {
                  <tr class="hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors">
                    <td class="py-3 px-4 font-bold text-slate-900 dark:text-slate-100 uppercase">{{ ing.source }}</td>
                    <td class="py-3 px-4 text-slate-600 dark:text-slate-400 truncate max-w-xs">{{ ing.endpoint }}</td>
                    <td class="py-3 px-3 text-slate-600 dark:text-slate-400 whitespace-nowrap tabular-nums">{{ ing.ingestTime }}</td>
                    <td class="py-3 px-3 text-right tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                      {{ ing.recordsCount }}
                    </td>
                    <td class="py-3 px-3 text-right tabular-nums text-slate-600 dark:text-slate-400">
                      {{ ing.durationMs }} ms
                    </td>
                    <td class="py-3 px-4 text-emerald-700 dark:text-emerald-400 font-semibold">
                      ● {{ ing.statusCode }} {{ ing.status }}
                    </td>
                  </tr>
                }
              </tbody>
            </table>
          </div>
        </section>
      }
    </div>
  `,
})
export class WormAuditView {
  readonly store = inject(TelemetryStore);

  readonly changeCategoryFilter = signal<'ALL' | ChangeAuditCategory>('ALL');
  readonly changeSearchQuery = signal<string>('');
  readonly wormSearchQuery = signal<string>('');
  readonly wormLevelFilter = signal<'ALL' | WormLogEntry['level']>('ALL');
  readonly wormDeviceFilter = signal<string>('ALL');
  readonly wormTimeFrom = signal<string>('');
  readonly wormTimeTo = signal<string>('');
  readonly aclProbeCn = signal<string>('aq-slupsk-001');
  readonly aclProbeTopic = signal<string>('sensors/airquality/trojmiasto/aq-gdansk-001/telemetry');

  readonly subTabs: readonly {
    id: AuditWorkspaceSubTab;
    label: string;
    icon: string;
  }[] = [
    { id: 'all', label: 'Widok kompletny', icon: 'dashboard' },
    { id: 'mtls', label: 'Panel mTLS & PKI', icon: 'vpn_key' },
    { id: 'changes', label: 'Dziennik audytu zmian', icon: 'history' },
    { id: 'worm', label: 'Łańcuch WORM & API', icon: 'receipt_long' },
  ];

  readonly changeCategoryOptions: readonly {
    id: 'ALL' | ChangeAuditCategory;
    label: string;
  }[] = [
    { id: 'ALL', label: 'Wszystkie' },
    { id: 'mtls_pki', label: 'mTLS & PKI' },
    { id: 'anomaly_ops', label: 'Anomalie' },
    { id: 'worm_security', label: 'Bezpieczeństwo WORM' },
    { id: 'api_sync', label: 'API Ingest' },
    { id: 'telemetry_sim', label: 'Symulator MQTT' },
  ];

  readonly wormLevelOptions: readonly {
    id: 'ALL' | WormLogEntry['level'];
    label: string;
  }[] = [
    { id: 'ALL', label: 'Wszystkie' },
    { id: 'INFO', label: 'INFO' },
    { id: 'WARN', label: 'WARN' },
    { id: 'CRITICAL', label: 'CRITICAL' },
  ];

  readonly filteredChangeLogs = computed(() => {
    return filterChangeAuditLogs(this.store.changeAuditLogs(), {
      category: this.changeCategoryFilter(),
      searchQuery: this.changeSearchQuery(),
    });
  });

  readonly wormSourceDevices = computed(() => {
    return extractWormSourceDevices(this.store.wormLogs());
  });

  readonly filteredWormLogs = computed(() => {
    return filterWormLogEntries(this.store.wormLogs(), {
      searchQuery: this.wormSearchQuery(),
      level: this.wormLevelFilter(),
      stationCode: this.wormDeviceFilter(),
      fromTimestamp: this.wormTimeFrom(),
      toTimestamp: this.wormTimeTo(),
    });
  });

  readonly hasActiveWormFilters = computed(() => {
    return Boolean(
      this.wormSearchQuery().trim() ||
        this.wormLevelFilter() !== 'ALL' ||
        this.wormDeviceFilter() !== 'ALL' ||
        this.wormTimeFrom().trim() ||
        this.wormTimeTo().trim()
    );
  });

  setSubView(sub: AuditWorkspaceSubTab): void {
    this.store.auditSubView.set(sub);
  }

  onChangeSearch(event: Event): void {
    const input = event.target as HTMLInputElement;
    this.changeSearchQuery.set(input.value);
  }

  resetChangeAuditFilters(): void {
    this.changeCategoryFilter.set('ALL');
    this.changeSearchQuery.set('');
  }

  onWormSearch(event: Event): void {
    const input = event.target as HTMLInputElement;
    this.wormSearchQuery.set(input.value);
  }

  onWormDeviceChange(event: Event): void {
    const select = event.target as HTMLSelectElement;
    this.wormDeviceFilter.set(select.value);
  }

  onWormTimeFromChange(event: Event): void {
    const input = event.target as HTMLInputElement;
    this.wormTimeFrom.set(input.value);
  }

  onWormTimeToChange(event: Event): void {
    const input = event.target as HTMLInputElement;
    this.wormTimeTo.set(input.value);
  }

  resetWormFilters(): void {
    this.wormSearchQuery.set('');
    this.wormLevelFilter.set('ALL');
    this.wormDeviceFilter.set('ALL');
    this.wormTimeFrom.set('');
    this.wormTimeTo.set('');
  }

  onAclCnChange(event: Event): void {
    const select = event.target as HTMLSelectElement;
    this.aclProbeCn.set(select.value);
  }

  onAclTopicChange(event: Event): void {
    const select = event.target as HTMLSelectElement;
    this.aclProbeTopic.set(select.value);
  }

  executeAclProbe(): void {
    this.store.runCrossStationAclProbe(this.aclProbeCn(), this.aclProbeTopic());
  }

  formatCategoryLabel(category: ChangeAuditCategory): string {
    switch (category) {
      case 'mtls_pki':
        return 'mTLS / X.509 PKI';
      case 'anomaly_ops':
        return 'Operacje Anomalii';
      case 'worm_security':
        return 'Ochrona WORM';
      case 'api_sync':
        return 'Synchronizacja API';
      case 'telemetry_sim':
        return 'Symulator MQTT';
    }
  }

  downloadChangeAuditCsv(): void {
    const csv = exportChangeAuditToCsv(this.filteredChangeLogs());
    this.triggerBrowserDownload(csv, 'pomorskie-aqi-change-audit.csv', 'text/csv;charset=utf-8;');
    this.store.showToast(
      'success',
      'Wyeksportowano Dziennik Audytu Zmian',
      `Zapisano ${this.filteredChangeLogs().length} wpisów do pliku CSV.`
    );
  }

  downloadWormLogsCsv(): void {
    const logs = this.store.wormLogs();
    const csv = `\uFEFF${exportWormLogsToCsv(logs)}`;
    this.triggerBrowserDownload(csv, 'pomorskie-aqi-worm-log.csv', 'text/csv;charset=utf-8;');
    const integrity = this.store.wormIntegrityStatus();
    this.store.showToast(
      integrity.valid ? 'success' : 'warning',
      'Wyeksportowano rejestr WORM do CSV',
      `Zapisano ${logs.length} bloków SHA-256 (${integrity.valid ? 'łańcuch spójny' : `naruszenie w bloku #${integrity.brokenAtLogId}`}).`
    );
  }

  downloadWormChainJson(): void {
    const json = JSON.stringify(this.store.wormLogs(), null, 2);
    this.triggerBrowserDownload(json, 'pomorskie-aqi-worm-chain.json', 'application/json;charset=utf-8;');
    this.store.showToast(
      'success',
      'Wyeksportowano łańcuch WORM',
      `Zapisano ${this.store.wormLogs().length} bloków SHA-256 w formacie JSON.`
    );
  }

  private triggerBrowserDownload(content: string, filename: string, mimeType: string): void {
    if (typeof document === 'undefined' || typeof URL === 'undefined') return;
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  }
}

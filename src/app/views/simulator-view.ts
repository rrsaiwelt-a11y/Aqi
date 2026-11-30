import {
  ChangeDetectionStrategy,
  Component,
  computed,
  effect,
  inject,
  signal,
} from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { D3ThresholdTelemetryChart } from '../components/d3-threshold-telemetry-chart';
import { SimulationPresetId, TelemetryStore } from '../core/telemetry-store';
import {
  buildTelemetryThresholdComparison,
  normalizeAqiSafetyThresholds,
} from '../core/zero-trust-engine';

@Component({
  selector: 'app-simulator-view',
  imports: [MatIconModule, D3ThresholdTelemetryChart],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="space-y-6">
      <!-- Header & Scenario Presets -->
      <section class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 transition-colors duration-200">
        <div class="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 pb-5 border-b border-slate-200 dark:border-slate-800">
          <div>
            <p class="text-xs font-mono text-slate-500 dark:text-slate-400">
              Protokół Komunikacyjny Zero Trust · Podpis Ed25519 + mTLS MQTT (Port 8883, QoS 1)
            </p>
            <h1 class="text-xl font-bold text-slate-900 dark:text-slate-100 mt-1">
              Symulator Pakietu Telemetrii i Scenariuszy Ataków (Spoofing / Replay / Dryft)
            </h1>
          </div>
          <button
            type="button"
            (click)="store.executeSimulationPacket()"
            class="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold text-white bg-sky-700 hover:bg-sky-800 dark:bg-sky-600 dark:hover:bg-sky-500 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <mat-icon class="!text-base !w-4 !h-4 leading-none">send</mat-icon>
            <span>Wyślij i zweryfikuj pakiet MQTT</span>
          </button>
        </div>

        <!-- DSR Scenario Presets (S1-S7 + Dryft L2) -->
        <div class="pt-5 space-y-3">
          <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
            <div class="text-xs font-semibold text-slate-600 dark:text-slate-400">
              Wybierz scenariusz badawczy DSR (S1–S7) lub skonfiguruj własny wektor poniżej:
            </div>
            @let dsr = store.dsrMetrics();
            <div
              data-testid="sim-dsr-metrics-strip"
              class="flex flex-wrap items-center gap-3 text-[11px] font-mono tabular-nums"
            >
              <span class="text-emerald-700 dark:text-emerald-400 font-semibold">
                Precision: {{ dsr.precision.toFixed(3) }} (&gt;0,90)
              </span>
              <span class="text-slate-400">·</span>
              <span class="text-sky-700 dark:text-sky-400 font-semibold">
                FPR: {{ dsr.fprPercent.toFixed(2) }}% (&lt;5%)
              </span>
              <span class="text-slate-400">·</span>
              <span class="text-slate-700 dark:text-slate-300 font-semibold">
                DD: {{ dsr.detectionDelaySec.toFixed(2) }} s (&lt;10 s)
              </span>
            </div>
          </div>

          <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
            @for (preset of presets; track preset.id) {
              <button
                type="button"
                [attr.data-testid]="'sim-preset-' + preset.id"
                (click)="store.applySimulatorPreset(preset.id)"
                [class]="
                  store.simulatorPreset() === preset.id
                    ? 'text-left p-3 rounded-lg border-2 border-sky-600 dark:border-sky-500 bg-sky-50/60 dark:bg-sky-950/50 transition-colors cursor-pointer'
                    : 'text-left p-3 rounded-lg border border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700 bg-white dark:bg-slate-950/60 transition-colors cursor-pointer'
                "
              >
                <div class="text-xs font-semibold text-slate-900 dark:text-slate-100">{{ preset.title }}</div>
                <div class="text-[11px] font-mono text-slate-500 dark:text-slate-400 mt-1">{{ preset.subtitle }}</div>
              </button>
            }
          </div>
        </div>
      </section>

      <!-- Asymmetric Split Console: Left Parameter Controls / Right 5-Stage Verification Pipeline & Payload -->
      <div class="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <!-- Left 5 Columns: Edge Device Parameter & Attack Vector Configurator -->
        <section class="lg:col-span-5 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5 transition-colors duration-200">
          <h2 class="text-base font-semibold text-slate-900 dark:text-slate-100 pb-3 border-b border-slate-200 dark:border-slate-800">
            1. Konfiguracja Węzła Edge i Wektora Ataku
          </h2>

          <div>
            <label for="sim-station-select" class="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5">
              Węzeł źródłowy (Stacja Pomiarowa)
            </label>
            <select
              id="sim-station-select"
              data-testid="sim-station-select"
              [value]="store.simulatorStationCode()"
              (change)="onStationChange($event)"
              class="w-full px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:border-sky-600 dark:focus:border-sky-500"
            >
              @for (st of store.stations(); track st.stationCode) {
                <option
                  [value]="st.stationCode"
                  [selected]="st.stationCode === store.simulatorStationCode()"
                >
                  {{ st.stationCode }} — {{ st.name }} ({{ st.region }})
                </option>
              }
            </select>
          </div>

          <!-- Pollutant Sliders / Numeric Inputs -->
          <div class="grid grid-cols-2 gap-4">
            <div>
              <label for="sim-pm25-input" class="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                PM2.5 [µg/m³]
              </label>
              <input
                id="sim-pm25-input"
                type="number"
                step="0.5"
                min="0"
                max="400"
                [value]="store.simulatorPm25()"
                (input)="onNumberInput('pm25', $event)"
                class="w-full px-3 py-2 text-sm font-mono tabular-nums bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:border-sky-600 dark:focus:border-sky-500"
              />
            </div>

            <div>
              <label for="sim-pm10-input" class="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                PM10 [µg/m³]
              </label>
              <input
                id="sim-pm10-input"
                type="number"
                step="0.5"
                min="0"
                max="500"
                [value]="store.simulatorPm10()"
                (input)="onNumberInput('pm10', $event)"
                class="w-full px-3 py-2 text-sm font-mono tabular-nums bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:border-sky-600 dark:focus:border-sky-500"
              />
            </div>

            <div>
              <label for="sim-no2-input" class="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                NO₂ [ppb]
              </label>
              <input
                id="sim-no2-input"
                type="number"
                step="0.5"
                min="0"
                max="300"
                [value]="store.simulatorNo2()"
                (input)="onNumberInput('no2', $event)"
                class="w-full px-3 py-2 text-sm font-mono tabular-nums bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:border-sky-600 dark:focus:border-sky-500"
              />
            </div>

            <div>
              <label for="sim-o3-input" class="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                O₃ [ppb]
              </label>
              <input
                id="sim-o3-input"
                type="number"
                step="0.5"
                min="0"
                max="300"
                [value]="store.simulatorO3()"
                (input)="onNumberInput('o3', $event)"
                class="w-full px-3 py-2 text-sm font-mono tabular-nums bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:border-sky-600 dark:focus:border-sky-500"
              />
            </div>
          </div>

          <!-- Security Tampering Toggles -->
          <div class="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-3">
            <div class="text-xs font-semibold text-slate-700 dark:text-slate-300">
              Symulacja wektorów naruszenia bezpieczeństwa (Warstwa 2, 3 i 4):
            </div>

            <label class="flex items-start gap-2.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                [checked]="store.simulatorTamperAfterSign()"
                (change)="onCheckboxChange('tamper', $event)"
                class="mt-0.5 rounded border-slate-300 dark:border-slate-600 dark:bg-slate-950 text-sky-700 focus:ring-sky-600"
              />
              <span>
                <strong class="text-slate-900 dark:text-slate-100">Atak MITM / Spoofing JSON:</strong> Zmień wartość PM2.5 w tranzycie po złożeniu podpisu Ed25519 przez urządzenie Edge.
              </span>
            </label>

            <label class="flex items-start gap-2.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                [checked]="store.simulatorReplayNonce()"
                (change)="onCheckboxChange('replay', $event)"
                class="mt-0.5 rounded border-slate-300 dark:border-slate-600 dark:bg-slate-950 text-sky-700 focus:ring-sky-600"
              />
              <span>
                <strong class="text-slate-900 dark:text-slate-100">Atak Replay (Powtórzenie pakietu):</strong> Użyj wcześniej wykorzystanego identyfikatora <code class="font-mono">nonce=n-slupsk-9034b</code>.
              </span>
            </label>

            <label class="flex items-start gap-2.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                [checked]="store.simulatorInvalidMtls()"
                (change)="onCheckboxChange('mtls', $event)"
                class="mt-0.5 rounded border-slate-300 dark:border-slate-600 dark:bg-slate-950 text-sky-700 focus:ring-sky-600"
              />
              <span>
                <strong class="text-slate-900 dark:text-slate-100">Nieautoryzowany klient mTLS:</strong> Wyślij pakiet z certyfikatem X.509 o niezgodnym CN (<code class="font-mono">rogue-client-untrusted</code>).
              </span>
            </label>

            <label class="flex items-start gap-2.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                data-testid="sim-checkbox-gps-spoof"
                [checked]="store.simulatorGpsSpoof()"
                (change)="onCheckboxChange('gps', $event)"
                class="mt-0.5 rounded border-slate-300 dark:border-slate-600 dark:bg-slate-950 text-sky-700 focus:ring-sky-600"
              />
              <span>
                <strong class="text-slate-900 dark:text-slate-100">GPS Spoofing (Scenariusz S4):</strong> Przesuń współrzędne <code class="font-mono">lat/lon</code> ramki poza strefę PPP stacji.
              </span>
            </label>

            <label class="flex items-start gap-2.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                data-testid="sim-checkbox-flatline"
                [checked]="store.simulatorFlatlineRnZero()"
                (change)="onCheckboxChange('flatline', $event)"
                class="mt-0.5 rounded border-slate-300 dark:border-slate-600 dark:bg-slate-950 text-sky-700 focus:ring-sky-600"
              />
              <span>
                <strong class="text-slate-900 dark:text-slate-100">Awaria Flatline (Scenariusz S5, RN=0):</strong> Wymuś zerową wariancję sygnału przy poprawnym podpisie Ed25519.
              </span>
            </label>
          </div>

          <button
            type="button"
            (click)="store.executeSimulationPacket()"
            class="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-white bg-slate-900 dark:bg-sky-600 hover:bg-slate-800 dark:hover:bg-sky-500 rounded-lg transition-colors cursor-pointer"
          >
            <mat-icon class="!text-base !w-4 !h-4 leading-none">play_arrow</mat-icon>
            <span>Wykonaj pełną weryfikację Zero Trust</span>
          </button>
        </section>

        <!-- Right 7 Columns: Live 5-Step Pipeline Verification Result & Canonical Payload -->
        <section class="lg:col-span-7 space-y-6">
          @if (store.lastVerificationResult(); as res) {
            <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5 transition-colors duration-200">
              <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 pb-4 border-b border-slate-200 dark:border-slate-800">
                <div>
                  <h2 class="text-base font-semibold text-slate-900 dark:text-slate-100">
                    2. Wynik Weryfikacji Potoku Zero Trust (Collector & Anomaly Engine)
                  </h2>
                  <p class="text-xs font-mono text-slate-500 dark:text-slate-400 mt-0.5">
                    Skrót WORM SHA-256: {{ res.payloadHash.slice(0, 32) }}…
                  </p>
                </div>
                <div class="text-xs font-mono font-semibold whitespace-nowrap">
                  @if (res.acceptedIntoStorage && !res.detectedAnomaly) {
                    <span class="text-emerald-700 dark:text-emerald-400">● ZAAKCEPTOWANO DO TIMESCALEDB</span>
                  } @else if (res.acceptedIntoStorage && res.detectedAnomaly) {
                    <span class="text-amber-700 dark:text-amber-400">▲ ZAPISANO Z FLAGĄ ANOMALII (POZIOM {{ res.detectedAnomaly.level }})</span>
                  } @else {
                    <span class="text-rose-700 dark:text-rose-400">✖ PAKIET ODRZUCONY (ZABLOKOWANY SPOOFING)</span>
                  }
                </div>
              </div>

              <!-- 10 Diagnostic Variables Strip (AQI, PM2.5, PM10, TEMP, WIND, CORR, CHI2, RN, SIG, CERT) -->
              @if (res.diagnosticVariables; as vars) {
                <div class="space-y-2" data-testid="sim-diagnostic-variables-grid">
                  <div class="text-[11px] font-mono font-semibold text-slate-500 dark:text-slate-400 uppercase tracking-wider">
                    Wektor 10 zmiennych diagnostycznych modelu (L1 / L2 / Crypto)
                  </div>
                  <div class="grid grid-cols-2 sm:grid-cols-5 gap-2 text-xs font-mono tabular-nums">
                    <div class="p-2 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60">
                      <span class="text-[10px] text-slate-500 block">AQI</span>
                      <strong class="text-slate-900 dark:text-slate-100">{{ vars.aqi }} pkt</strong>
                    </div>
                    <div class="p-2 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60">
                      <span class="text-[10px] text-slate-500 block">PM2.5 / PM10</span>
                      <strong class="text-slate-900 dark:text-slate-100">{{ vars.pm25 }} / {{ vars.pm10 }}</strong>
                    </div>
                    <div class="p-2 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60">
                      <span class="text-[10px] text-slate-500 block">TEMP / WIND</span>
                      <strong class="text-slate-900 dark:text-slate-100">{{ vars.temp }}°C · {{ vars.wind }} m/s</strong>
                    </div>
                    <div class="p-2 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60">
                      <span class="text-[10px] text-slate-500 block">CORR (r) / CHI2</span>
                      <strong class="text-slate-900 dark:text-slate-100">{{ vars.corr.toFixed(2) }} / {{ vars.chi2.toFixed(1) }}</strong>
                    </div>
                    <div class="p-2 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60">
                      <span class="text-[10px] text-slate-500 block">RN · SIG · CERT</span>
                      <strong
                        [class]="
                          vars.sig === 'OK' && vars.cert === 'OK' && vars.rn > 0
                            ? 'text-emerald-700 dark:text-emerald-400'
                            : 'text-rose-700 dark:text-rose-400'
                        "
                      >
                        {{ vars.rn.toFixed(2) }} · {{ vars.sig }} · {{ vars.cert }}
                      </strong>
                    </div>
                  </div>
                </div>
              }

              <!-- 6-Agent Pipeline Execution Trace -->
              @if (res.agentTraces; as agents) {
                <div class="space-y-2" data-testid="sim-six-agents-trace">
                  <div class="text-[11px] font-mono font-semibold text-slate-500 dark:text-slate-400 uppercase tracking-wider">
                    Przepływ 6 Wyspecjalizowanych Agentów Walidacyjnych
                  </div>
                  <div class="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-2">
                    @for (ag of agents; track ag.agentId) {
                      @let hitlDone = ag.agentId === 6 ? store.lastHitlDecision() : null;
                      <div class="p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 text-xs">
                        <div class="flex items-center justify-between gap-1 font-mono">
                          <span class="font-bold text-slate-900 dark:text-slate-100">
                            0{{ ag.agentId }}. {{ ag.agentName }}
                          </span>
                          @if (hitlDone || ag.status === 'pass') {
                            <span class="text-emerald-700 dark:text-emerald-400 font-semibold">● OK</span>
                          } @else if (ag.status === 'warn') {
                            <span class="text-amber-700 dark:text-amber-400 font-semibold">▲ HITL</span>
                          } @else {
                            <span class="text-rose-700 dark:text-rose-400 font-semibold">✖ BLOCK</span>
                          }
                        </div>
                        <div class="text-[10px] font-mono text-slate-500 dark:text-slate-400 mt-0.5">{{ ag.layerLabel }}</div>
                        <div class="text-[11px] text-slate-700 dark:text-slate-300 mt-1">
                          @if (hitlDone) {
                            {{ hitlDone.action === 'confirm_quarantine' ? 'Operator HitL: zatwierdzono kwarantannę' : 'Operator HitL: oznaczono False Positive' }}
                          } @else {
                            {{ ag.verdictSummary }}
                          }
                        </div>
                      </div>
                    }
                  </div>
                </div>
              }

              <!-- Human-in-the-Loop (HitL) Operator Escalation Box -->
              @if (res.detectedAnomaly; as anom) {
                <div
                  data-testid="sim-hitl-decision-panel"
                  class="p-4 rounded-lg border border-amber-300 dark:border-amber-800 bg-amber-50/60 dark:bg-amber-950/30 space-y-3"
                >
                  <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                    <div>
                      <div class="text-xs font-bold text-slate-900 dark:text-slate-100">
                        Nadzór Human-in-the-Loop (HitL) — Decyzja Operatora SOC
                      </div>
                      <p class="text-[11px] text-slate-600 dark:text-slate-400">
                        Incydent {{ anom.anomalyId }} ({{ anom.stationCode }}, score={{ anom.score.toFixed(3) }}) wymaga weryfikacji w celu minimalizacji błędnych decyzji administracyjnych (FPR &lt; 5%).
                      </p>
                    </div>
                    @if (store.lastHitlDecision(); as decision) {
                      <span
                        data-testid="sim-hitl-decision-badge"
                        class="text-xs font-mono font-bold text-emerald-700 dark:text-emerald-400 whitespace-nowrap"
                      >
                        ● Zapisano: {{ decision.action === 'confirm_quarantine' ? 'Kwarantanna zatwierdzona' : 'False Positive' }}
                      </span>
                    }
                  </div>

                  <div class="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      data-testid="hitl-confirm-quarantine-btn"
                      (click)="store.submitHitlDecision('confirm_quarantine')"
                      class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white bg-amber-700 hover:bg-amber-800 dark:bg-amber-600 dark:hover:bg-amber-500 rounded-lg cursor-pointer whitespace-nowrap"
                    >
                      <mat-icon class="!text-sm !w-4 !h-4 leading-none">verified_user</mat-icon>
                      <span>Zatwierdź eskalację / kwarantannę (HitL)</span>
                    </button>
                    <button
                      type="button"
                      data-testid="hitl-false-positive-btn"
                      (click)="store.submitHitlDecision('mark_false_positive')"
                      class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-slate-800 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-lg cursor-pointer whitespace-nowrap"
                    >
                      <mat-icon class="!text-sm !w-4 !h-4 leading-none">rule</mat-icon>
                      <span>Oznacz jako False Positive (FPR)</span>
                    </button>
                  </div>
                </div>
              }

              <!-- 5 Pipeline Verification Steps -->
              <div class="space-y-3">
                @for (step of res.steps; track step.stepNumber) {
                  <div class="border border-slate-200 dark:border-slate-800 rounded-lg p-3.5 bg-slate-50/60 dark:bg-slate-950/60">
                    <div class="flex items-center justify-between text-xs font-mono">
                      <span class="font-semibold text-slate-900 dark:text-slate-100">
                        Krok 0{{ step.stepNumber }}. {{ step.layerName }}
                      </span>
                      <span>
                        @if (step.status === 'pass') {
                          <span class="text-emerald-700 dark:text-emerald-400 font-semibold">● PASS ({{ step.latencyMs }} ms)</span>
                        } @else if (step.status === 'warn') {
                          <span class="text-amber-700 dark:text-amber-400 font-semibold">▲ ALERT ANOMALII ({{ step.latencyMs }} ms)</span>
                        } @else {
                          <span class="text-rose-700 dark:text-rose-400 font-semibold">✖ BLOCKED ({{ step.latencyMs }} ms)</span>
                        }
                      </span>
                    </div>
                    <p class="text-xs text-slate-600 dark:text-slate-400 mt-1.5 font-mono">
                      {{ step.detail }}
                    </p>
                  </div>
                }
              </div>

              <!-- Canonical Payload & Signature Inspection -->
              <div class="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
                <div class="text-xs font-semibold text-slate-800 dark:text-slate-200">
                  Kanoniczna postać bufora podpisywanego kluczem prywatnym Ed25519:
                </div>
                <pre class="p-3 bg-slate-900 dark:bg-slate-950 border border-slate-800 text-slate-100 rounded-lg text-[11px] font-mono overflow-x-auto leading-relaxed">{{ res.canonicalString }}</pre>

                <div class="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs font-mono">
                  <div class="p-3 bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 rounded-lg break-all">
                    <div class="text-slate-400 dark:text-slate-500">Oczekiwana sygnatura Ed25519 (klucz publiczny stacji):</div>
                    <div class="text-slate-800 dark:text-slate-200 mt-1">{{ res.computedSignature.slice(0, 48) }}…</div>
                  </div>
                  <div class="p-3 bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 rounded-lg break-all">
                    <div class="text-slate-400 dark:text-slate-500">Nowy wpis w łańcuchu WORM (#{{ res.wormEntry.logId }}):</div>
                    <div class="text-slate-800 dark:text-slate-200 mt-1">Poprzedni: {{ res.wormEntry.previousHash.slice(0, 20) }}…</div>
                    <div class="text-slate-900 dark:text-slate-100 font-semibold">Bieżący: {{ res.wormEntry.payloadHash.slice(0, 20) }}…</div>
                  </div>
                </div>
              </div>

              <!-- Quick Navigation Links to Inspect Results in WORM or Anomalies -->
              <div class="pt-3 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  (click)="store.setActiveTab('worm-audit')"
                  class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-lg cursor-pointer"
                >
                  <mat-icon class="!text-sm !w-4 !h-4">link</mat-icon>
                  <span>Zobacz wpis #{{ res.wormEntry.logId }} w Logu WORM</span>
                </button>
                @if (res.detectedAnomaly) {
                  <button
                    type="button"
                    (click)="store.setActiveTab('anomalies')"
                    class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-rose-700 dark:text-rose-300 bg-rose-50 dark:bg-rose-950/60 hover:bg-rose-100 dark:hover:bg-rose-900/60 border border-rose-200 dark:border-rose-800/60 rounded-lg cursor-pointer"
                  >
                    <mat-icon class="!text-sm !w-4 !h-4">warning</mat-icon>
                    <span>Przejdź do incydentu w Detekcji Anomalii</span>
                  </button>
                }
              </div>
            </div>
          }
        </section>
      </div>

      <!-- Section 3: Custom AQI Alert Thresholds Configurator & Live Telemetry Visualization -->
      @let cmp = thresholdComparison();
      @let preview = cmp.simulatedPreview;
      <section
        data-testid="sim-aqi-thresholds-section"
        aria-label="Konfiguracja niestandardowych progów alertów AQI i wizualizacja telemetrii"
        class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-6 transition-colors duration-200"
      >
        <div class="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
          <div>
            <p class="text-xs font-mono text-slate-500 dark:text-slate-400">
              Polityka Bezpieczeństwa Środowiskowego · Synchronizacja z Alertami SOC i Wykresem D3
            </p>
            <h2 class="text-base font-bold text-slate-900 dark:text-slate-100 mt-0.5">
              3. Konfiguracja Progów Alertów AQI i Wizualizacja na Tle Bieżącej Telemetrii
            </h2>
            <p class="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Dostosuj niestandardowe progi ostrzegawcze i krytyczne AQI, aby natychmiast ocenić bieżące odczyty stacji Pomorza oraz podgląd symulowanego pakietu (przed lub po wysłaniu).
            </p>
          </div>

          <div class="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              data-testid="sim-scan-alerts-btn"
              (click)="store.triggerAqiThresholdScan()"
              class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <mat-icon class="!text-sm !w-4 !h-4 leading-none">notifications_active</mat-icon>
              <span>Sprawdź alerty AQI</span>
            </button>
            <button
              type="button"
              data-testid="sim-mute-alerts-btn"
              (click)="store.toggleAqiAlertsMuted()"
              [class]="
                store.aqiAlertsMuted()
                  ? 'inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100 bg-slate-200 dark:bg-slate-700 hover:bg-slate-300 dark:hover:bg-slate-600 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer'
                  : 'inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-600 dark:text-slate-300 bg-white dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer'
              "
            >
              <mat-icon class="!text-sm !w-4 !h-4 leading-none">
                {{ store.aqiAlertsMuted() ? 'notifications_off' : 'notifications' }}
              </mat-icon>
              <span>{{ store.aqiAlertsMuted() ? 'Włącz powiadomienia' : 'Wycisz powiadomienia' }}</span>
            </button>
          </div>
        </div>

        <div class="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          <!-- Left 4 Columns: Custom Threshold Sliders, Numeric Inputs & Presets -->
          <div class="lg:col-span-4 space-y-5 lg:pr-6 lg:border-r lg:border-slate-200 dark:lg:border-slate-800">
            <!-- Preset Selector Strip -->
            <div>
              <div class="text-xs font-semibold text-slate-700 dark:text-slate-300 mb-2">
                Szybkie profile progów AQI:
              </div>
              <div class="grid grid-cols-2 gap-2" role="group" aria-label="Szybkie presety progów AQI">
                @for (tp of thresholdPresets; track tp.id) {
                  @let isTpActive =
                    draftWarning() === tp.warningThreshold &&
                    draftCritical() === tp.criticalThreshold;
                  <button
                    type="button"
                    [attr.data-testid]="'sim-threshold-preset-' + tp.id"
                    (click)="applyThresholdPreset(tp.warningThreshold, tp.criticalThreshold)"
                    [class]="
                      isTpActive
                        ? 'px-3 py-2 text-left rounded-lg border-2 border-sky-600 dark:border-sky-500 bg-sky-50/70 dark:bg-sky-950/50 transition-colors cursor-pointer'
                        : 'px-3 py-2 text-left rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/60 hover:border-slate-300 dark:hover:border-slate-700 transition-colors cursor-pointer'
                    "
                  >
                    <div class="text-xs font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      {{ tp.label }}
                    </div>
                    <div class="text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
                      {{ tp.warningThreshold }} / {{ tp.criticalThreshold }} pkt AQI
                    </div>
                  </button>
                }
              </div>
            </div>

            <!-- Custom Warning Threshold Control -->
            <div class="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2">
              <div class="flex items-center justify-between gap-2">
                <label
                  for="sim-warning-threshold-input"
                  class="text-xs font-semibold text-slate-800 dark:text-slate-200"
                >
                  Próg ostrzegawczy (Warning)
                </label>
                <div class="flex items-center gap-1.5">
                  <input
                    id="sim-warning-threshold-input"
                    data-testid="sim-warning-threshold-input"
                    type="number"
                    min="10"
                    max="200"
                    step="5"
                    [value]="draftWarning()"
                    (input)="onThresholdInput('warning', $event)"
                    (change)="onThresholdCommitInput('warning', $event)"
                    class="w-20 px-2.5 py-1 text-xs font-mono tabular-nums text-right bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:border-amber-600 dark:focus:border-amber-400"
                  />
                  <span class="text-[11px] font-mono text-slate-500 dark:text-slate-400">AQI</span>
                </div>
              </div>
              <input
                aria-label="Suwak progu ostrzegawczego AQI"
                data-testid="sim-warning-threshold-slider"
                type="range"
                min="10"
                max="200"
                step="5"
                [value]="draftWarning()"
                (input)="onThresholdInput('warning', $event)"
                (change)="onThresholdCommitInput('warning', $event)"
                class="w-full accent-amber-600 dark:accent-amber-400 cursor-pointer"
              />
              <div class="flex justify-between text-[10px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                <span>10 pkt</span>
                <span>Aktywny w SOC: {{ store.aqiSafetyThresholds().warningThreshold }}</span>
                <span>200 pkt</span>
              </div>
            </div>

            <!-- Custom Critical Threshold Control -->
            <div class="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2">
              <div class="flex items-center justify-between gap-2">
                <label
                  for="sim-critical-threshold-input"
                  class="text-xs font-semibold text-slate-800 dark:text-slate-200"
                >
                  Próg krytyczny (Alarm)
                </label>
                <div class="flex items-center gap-1.5">
                  <input
                    id="sim-critical-threshold-input"
                    data-testid="sim-critical-threshold-input"
                    type="number"
                    min="20"
                    max="300"
                    step="5"
                    [value]="draftCritical()"
                    (input)="onThresholdInput('critical', $event)"
                    (change)="onThresholdCommitInput('critical', $event)"
                    class="w-20 px-2.5 py-1 text-xs font-mono tabular-nums text-right bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:border-rose-600 dark:focus:border-rose-400"
                  />
                  <span class="text-[11px] font-mono text-slate-500 dark:text-slate-400">AQI</span>
                </div>
              </div>
              <input
                aria-label="Suwak progu krytycznego AQI"
                data-testid="sim-critical-threshold-slider"
                type="range"
                min="20"
                max="300"
                step="5"
                [value]="draftCritical()"
                (input)="onThresholdInput('critical', $event)"
                (change)="onThresholdCommitInput('critical', $event)"
                class="w-full accent-rose-600 dark:accent-rose-400 cursor-pointer"
              />
              <div class="flex justify-between text-[10px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                <span>20 pkt</span>
                <span>Aktywny w SOC: {{ store.aqiSafetyThresholds().criticalThreshold }}</span>
                <span>300 pkt</span>
              </div>
            </div>

            <!-- Validation Notice when Warning >= Critical -->
            @if (thresholdValidationError(); as errMsg) {
              <div
                data-testid="sim-threshold-validation-error"
                role="alert"
                class="p-3 rounded-lg border border-rose-300 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/60 text-xs text-rose-800 dark:text-rose-200 font-medium"
              >
                {{ errMsg }}
              </div>
            }

            <!-- Apply / Reset Actions -->
            <div class="flex flex-wrap items-center gap-2 pt-1">
              <button
                type="button"
                data-testid="sim-apply-thresholds-btn"
                [disabled]="thresholdValidationError() !== null"
                (click)="commitDraftThresholds()"
                class="flex-1 inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-sky-700 hover:bg-sky-800 dark:bg-sky-600 dark:hover:bg-sky-500 rounded-lg transition-colors whitespace-nowrap cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
              >
                <mat-icon class="!text-sm !w-4 !h-4 leading-none">tune</mat-icon>
                <span>Zastosuj progi globalnie</span>
              </button>
              <button
                type="button"
                data-testid="sim-reset-thresholds-btn"
                (click)="applyThresholdPreset(50, 100)"
                class="inline-flex items-center justify-center gap-1 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <mat-icon class="!text-sm !w-4 !h-4 leading-none">restart_alt</mat-icon>
                <span>Reset 50/100</span>
              </button>
            </div>

            <!-- Live Simulated Vector Verdict Summary -->
            <div class="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2">
              <div class="flex items-center justify-between text-xs">
                <span class="font-semibold text-slate-700 dark:text-slate-300">
                  Werdykt podglądu symulacji:
                </span>
                <span
                  data-testid="sim-preview-tier-label"
                  [class]="'font-mono font-bold tabular-nums ' + getPreviewTierClass(preview.tier)"
                >
                  {{ preview.aqi }} AQI · {{ preview.tierLabel }}
                </span>
              </div>
              <p class="text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums leading-relaxed">
                @if (!preview.signatureTrusted) {
                  Wektor oznaczony naruszeniem Zero Trust (MITM / Replay / mTLS) — odseparowany od alertów środowiskowych.
                } @else {
                  Węzeł {{ preview.stationCode }} ({{ preview.aqiCategory }}) · do progu ostrzegawczego:
                  {{ preview.deltaToWarning >= 0 ? '+' : '' }}{{ preview.deltaToWarning }} AQI, do krytycznego:
                  {{ preview.deltaToCritical >= 0 ? '+' : '' }}{{ preview.deltaToCritical }} AQI.
                }
              </p>
            </div>
          </div>

          <!-- Right 8 Columns: D3 Visualization Against Current Telemetry Data -->
          <div class="lg:col-span-8 space-y-4">
            <!-- Summary Telemetry Strip -->
            <div class="grid grid-cols-2 sm:grid-cols-5 gap-3 pb-4 border-b border-slate-200 dark:border-slate-800 text-xs">
              <div class="px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800">
                <div class="text-[11px] text-slate-500 dark:text-slate-400">Średnia / Maks. sieci</div>
                <div class="mt-0.5 font-mono font-bold text-slate-900 dark:text-slate-100 tabular-nums">
                  {{ cmp.corridorAvgAqi }} / {{ cmp.corridorMaxAqi }} AQI
                </div>
              </div>
              <div class="px-3 py-2 rounded-lg bg-emerald-50/70 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-900/60">
                <div class="text-[11px] text-emerald-800 dark:text-emerald-300">W normie</div>
                <div
                  data-testid="sim-threshold-norm-count"
                  class="mt-0.5 font-mono font-bold text-emerald-900 dark:text-emerald-200 tabular-nums"
                >
                  {{ cmp.normalCount }} stacji
                </div>
              </div>
              <div class="px-3 py-2 rounded-lg bg-amber-50/70 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-900/60">
                <div class="text-[11px] text-amber-800 dark:text-amber-300">Ostrzegawcze</div>
                <div
                  data-testid="sim-threshold-warning-count"
                  class="mt-0.5 font-mono font-bold text-amber-900 dark:text-amber-200 tabular-nums"
                >
                  {{ cmp.warningCount }} stacji
                </div>
              </div>
              <div class="px-3 py-2 rounded-lg bg-rose-50/70 dark:bg-rose-950/40 border border-rose-200 dark:border-rose-900/60">
                <div class="text-[11px] text-rose-800 dark:text-rose-300">Krytyczne</div>
                <div
                  data-testid="sim-threshold-critical-count"
                  class="mt-0.5 font-mono font-bold text-rose-900 dark:text-rose-200 tabular-nums"
                >
                  {{ cmp.criticalCount }} stacji
                </div>
              </div>
              <div class="px-3 py-2 rounded-lg bg-slate-100/80 dark:bg-slate-800/70 border border-slate-200 dark:border-slate-700">
                <div class="text-[11px] text-slate-600 dark:text-slate-400">Odrzucone ZT</div>
                <div
                  data-testid="sim-threshold-untrusted-count"
                  class="mt-0.5 font-mono font-bold text-slate-800 dark:text-slate-200 tabular-nums"
                >
                  {{ cmp.untrustedCount }} stacji
                </div>
              </div>
            </div>

            <!-- Interactive D3 Horizontal Threshold vs Telemetry Chart -->
            <app-d3-threshold-telemetry-chart
              [summary]="cmp"
              [selectedStationCode]="store.simulatorStationCode()"
              [isDark]="store.isDarkMode()"
              (stationSelected)="onChartStationSelected($event)"
            />

            <!-- Clean Unboxed Legend -->
            <div class="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-200 dark:border-slate-800 text-[11px] font-mono text-slate-500 dark:text-slate-400">
              <span>Kliknij słupek stacji na wykresie, aby załadować ją do konfiguratora pakietu po lewej.</span>
              <span class="tabular-nums">
                Skala: 0–{{ cmp.scaleMax }} AQI · Progi podglądu: {{ cmp.thresholds.warningThreshold }} / {{ cmp.thresholds.criticalThreshold }}
              </span>
            </div>
          </div>
        </div>
      </section>
    </div>
  `,
})
export class SimulatorView {
  readonly store = inject(TelemetryStore);

  readonly draftWarning = signal<number>(this.store.aqiSafetyThresholds().warningThreshold);
  readonly draftCritical = signal<number>(this.store.aqiSafetyThresholds().criticalThreshold);

  readonly thresholdPresets: readonly {
    id: string;
    label: string;
    warningThreshold: number;
    criticalThreshold: number;
  }[] = [
    { id: 'strict', label: 'Rygorystyczny', warningThreshold: 25, criticalThreshold: 50 },
    { id: 'who', label: 'Norma WHO', warningThreshold: 35, criticalThreshold: 75 },
    { id: 'standard', label: 'Standard GIOŚ', warningThreshold: 50, criticalThreshold: 100 },
    { id: 'smog', label: 'Epizod Smogowy', warningThreshold: 75, criticalThreshold: 150 },
  ];

  readonly presets: { id: SimulationPresetId; title: string; subtitle: string }[] = [
    {
      id: 'valid_edge',
      title: 'S1. Warunki bazowe (Nominal)',
      subtitle: 'Ustka · SIG=OK · CORR>0.7',
    },
    {
      id: 'replay_nonce',
      title: 'S2. Atak Replay (Nonce)',
      subtitle: 'Słupsk · Powtórzony pakiet MQTT',
    },
    {
      id: 'spoofing_mitm',
      title: 'S3. Atak FDI / Spoofing MITM',
      subtitle: 'Gdańsk · Zmiana PM2.5 po podpisie',
    },
    {
      id: 'gps_spoofing',
      title: 'S4. GPS Spoofing (Strefa PPP)',
      subtitle: 'Sopot · Rozbieżność lat/lon > 18 km',
    },
    {
      id: 'flatline_rn0',
      title: 'S5. Awaria Flatline (RN = 0)',
      subtitle: 'Gdynia · Zamrożony sygnał L1',
    },
    {
      id: 'worm_tamper',
      title: 'S6. Manipulacja historią WORM',
      subtitle: 'Test blokady UPDATE/DELETE SHA-256',
    },
    {
      id: 'coastal_smog_l1',
      title: 'S7. Epizod smogu (17:00–22:00)',
      subtitle: 'Słupsk Zatorze · Niska emisja r>0.7',
    },
    {
      id: 'sensor_drift_l2',
      title: 'L2. Dryft Czujnika (Skok 92.5)',
      subtitle: 'Gdynia · Odchylenie CHI2 / sąsiedzi',
    },
  ];

  readonly thresholdValidationError = computed<string | null>(() => {
    const warn = this.draftWarning();
    const crit = this.draftCritical();
    if (!Number.isFinite(warn) || !Number.isFinite(crit)) {
      return 'Wprowadź poprawne wartości liczbowe progów AQI.';
    }
    if (warn < 10 || warn > 200) {
      return 'Próg ostrzegawczy musi mieścić się w zakresie 10–200 AQI.';
    }
    if (crit < 20 || crit > 300) {
      return 'Próg krytyczny musi mieścić się w zakresie 20–300 AQI.';
    }
    if (crit - warn < 10) {
      return 'Próg krytyczny musi być wyższy od ostrzegawczego o co najmniej 10 pkt AQI.';
    }
    return null;
  });

  readonly thresholdComparison = computed(() => {
    const rawWarn = this.draftWarning();
    const rawCrit = this.draftCritical();
    const safeThresholds =
      this.thresholdValidationError() === null
        ? normalizeAqiSafetyThresholds({
            warningThreshold: rawWarn,
            criticalThreshold: rawCrit,
          })
        : this.store.aqiSafetyThresholds();

    return buildTelemetryThresholdComparison(
      this.store.stations(),
      safeThresholds,
      {
        stationCode: this.store.simulatorStationCode(),
        pm25: this.store.simulatorPm25(),
        pm10: this.store.simulatorPm10(),
        no2: this.store.simulatorNo2(),
        o3: this.store.simulatorO3(),
        tamperAfterSign: this.store.simulatorTamperAfterSign(),
        replayNonce: this.store.simulatorReplayNonce(),
        invalidMtls: this.store.simulatorInvalidMtls(),
      },
      this.store.simulatedStationCodes()
    );
  });

  constructor() {
    effect(() => {
      const storeThresholds = this.store.aqiSafetyThresholds();
      this.draftWarning.set(storeThresholds.warningThreshold);
      this.draftCritical.set(storeThresholds.criticalThreshold);
    });
  }

  onThresholdInput(kind: 'warning' | 'critical', event: Event): void {
    const raw = parseInt((event.target as HTMLInputElement).value, 10);
    if (!Number.isFinite(raw)) {
      return;
    }
    if (kind === 'warning') {
      this.draftWarning.set(raw);
    } else {
      this.draftCritical.set(raw);
    }
  }

  onThresholdCommitInput(kind: 'warning' | 'critical', event: Event): void {
    this.onThresholdInput(kind, event);
    if (this.thresholdValidationError() === null) {
      this.commitDraftThresholds();
    }
  }

  commitDraftThresholds(): void {
    if (this.thresholdValidationError() !== null) {
      return;
    }
    this.store.updateAqiSafetyThresholds({
      warningThreshold: this.draftWarning(),
      criticalThreshold: this.draftCritical(),
    });
  }

  applyThresholdPreset(warningThreshold: number, criticalThreshold: number): void {
    this.draftWarning.set(warningThreshold);
    this.draftCritical.set(criticalThreshold);
    this.store.updateAqiSafetyThresholds({ warningThreshold, criticalThreshold });
  }

  onChartStationSelected(stationCode: string): void {
    const station = this.store.stations().find((s) => s.stationCode === stationCode);
    this.store.simulatorStationCode.set(stationCode);
    if (station) {
      this.store.simulatorPm25.set(station.latestData.pm25);
      this.store.simulatorPm10.set(station.latestData.pm10);
      this.store.simulatorNo2.set(station.latestData.no2);
      this.store.simulatorO3.set(station.latestData.o3);
    }
  }

  getPreviewTierClass(tier: 'norm' | 'warning' | 'critical' | 'untrusted'): string {
    if (tier === 'critical') return 'text-rose-700 dark:text-rose-400';
    if (tier === 'warning') return 'text-amber-700 dark:text-amber-400';
    if (tier === 'untrusted') return 'text-slate-600 dark:text-slate-400';
    return 'text-emerald-700 dark:text-emerald-400';
  }

  onStationChange(event: Event): void {
    const val = (event.target as HTMLSelectElement).value;
    this.store.simulatorStationCode.set(val);
  }

  onNumberInput(field: 'pm25' | 'pm10' | 'no2' | 'o3', event: Event): void {
    const raw = parseFloat((event.target as HTMLInputElement).value);
    const val = Number.isNaN(raw) ? 0 : raw;
    if (field === 'pm25') this.store.simulatorPm25.set(val);
    if (field === 'pm10') this.store.simulatorPm10.set(val);
    if (field === 'no2') this.store.simulatorNo2.set(val);
    if (field === 'o3') this.store.simulatorO3.set(val);
  }

  onCheckboxChange(field: 'tamper' | 'replay' | 'mtls' | 'gps' | 'flatline', event: Event): void {
    const checked = (event.target as HTMLInputElement).checked;
    if (field === 'tamper') this.store.simulatorTamperAfterSign.set(checked);
    if (field === 'replay') this.store.simulatorReplayNonce.set(checked);
    if (field === 'mtls') this.store.simulatorInvalidMtls.set(checked);
    if (field === 'gps') this.store.simulatorGpsSpoof.set(checked);
    if (field === 'flatline') this.store.simulatorFlatlineRnZero.set(checked);
  }
}

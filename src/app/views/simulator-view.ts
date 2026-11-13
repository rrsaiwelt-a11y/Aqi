import { ChangeDetectionStrategy, Component, inject } from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { SimulationPresetId, TelemetryStore } from '../core/telemetry-store';

@Component({
  selector: 'app-simulator-view',
  imports: [MatIconModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="space-y-6">
      <!-- Header & Scenario Presets -->
      <section class="bg-white border border-slate-200 rounded-xl p-6">
        <div class="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 pb-5 border-b border-slate-200">
          <div>
            <p class="text-xs font-mono text-slate-500">
              Protokół Komunikacyjny Zero Trust · Podpis Ed25519 + mTLS MQTT (Port 8883, QoS 1)
            </p>
            <h1 class="text-xl font-bold text-slate-900 mt-1">
              Symulator Pakietu Telemetrii i Scenariuszy Ataków (Spoofing / Replay / Dryft)
            </h1>
          </div>
          <button
            type="button"
            (click)="store.executeSimulationPacket()"
            class="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold text-white bg-sky-700 hover:bg-sky-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <mat-icon class="!text-base !w-4 !h-4 leading-none">send</mat-icon>
            <span>Wyślij i zweryfikuj pakiet MQTT</span>
          </button>
        </div>

        <!-- 5 One-Click Scenario Presets -->
        <div class="pt-5">
          <div class="text-xs font-semibold text-slate-600 mb-2.5">
            Wybierz gotowy scenariusz testowy lub skonfiguruj własny wektor poniżej:
          </div>
          <div class="grid grid-cols-1 md:grid-cols-3 lg:grid-cols-5 gap-2.5">
            @for (preset of presets; track preset.id) {
              <button
                type="button"
                (click)="store.applySimulatorPreset(preset.id)"
                [class]="
                  store.simulatorPreset() === preset.id
                    ? 'text-left p-3 rounded-lg border-2 border-sky-600 bg-sky-50/60 transition-colors cursor-pointer'
                    : 'text-left p-3 rounded-lg border border-slate-200 hover:border-slate-300 bg-white transition-colors cursor-pointer'
                "
              >
                <div class="text-xs font-semibold text-slate-900">{{ preset.title }}</div>
                <div class="text-[11px] font-mono text-slate-500 mt-1">{{ preset.subtitle }}</div>
              </button>
            }
          </div>
        </div>
      </section>

      <!-- Asymmetric Split Console: Left Parameter Controls / Right 5-Stage Verification Pipeline & Payload -->
      <div class="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <!-- Left 5 Columns: Edge Device Parameter & Attack Vector Configurator -->
        <section class="lg:col-span-5 bg-white border border-slate-200 rounded-xl p-6 space-y-5">
          <h2 class="text-base font-semibold text-slate-900 pb-3 border-b border-slate-200">
            1. Konfiguracja Węzła Edge i Wektora Ataku
          </h2>

          <div>
            <label for="sim-station-select" class="block text-xs font-semibold text-slate-700 mb-1.5">
              Węzeł źródłowy (Stacja Pomiarowa)
            </label>
            <select
              id="sim-station-select"
              [value]="store.simulatorStationCode()"
              (change)="onStationChange($event)"
              class="w-full px-3 py-2 text-xs font-mono bg-slate-50 border border-slate-200 rounded-lg text-slate-900 focus:outline-none focus:border-sky-600"
            >
              @for (st of store.stations(); track st.stationCode) {
                <option [value]="st.stationCode">
                  {{ st.stationCode }} — {{ st.name }} ({{ st.region }})
                </option>
              }
            </select>
          </div>

          <!-- Pollutant Sliders / Numeric Inputs -->
          <div class="grid grid-cols-2 gap-4">
            <div>
              <label for="sim-pm25-input" class="block text-xs font-medium text-slate-600 mb-1">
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
                class="w-full px-3 py-2 text-sm font-mono tabular-nums bg-slate-50 border border-slate-200 rounded-lg text-slate-900"
              />
            </div>

            <div>
              <label for="sim-pm10-input" class="block text-xs font-medium text-slate-600 mb-1">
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
                class="w-full px-3 py-2 text-sm font-mono tabular-nums bg-slate-50 border border-slate-200 rounded-lg text-slate-900"
              />
            </div>

            <div>
              <label for="sim-no2-input" class="block text-xs font-medium text-slate-600 mb-1">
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
                class="w-full px-3 py-2 text-sm font-mono tabular-nums bg-slate-50 border border-slate-200 rounded-lg text-slate-900"
              />
            </div>

            <div>
              <label for="sim-o3-input" class="block text-xs font-medium text-slate-600 mb-1">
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
                class="w-full px-3 py-2 text-sm font-mono tabular-nums bg-slate-50 border border-slate-200 rounded-lg text-slate-900"
              />
            </div>
          </div>

          <!-- Security Tampering Toggles -->
          <div class="pt-3 border-t border-slate-200 space-y-3">
            <div class="text-xs font-semibold text-slate-700">
              Symulacja wektorów naruszenia bezpieczeństwa (Warstwa 2, 3 i 4):
            </div>

            <label class="flex items-start gap-2.5 text-xs text-slate-700 cursor-pointer">
              <input
                type="checkbox"
                [checked]="store.simulatorTamperAfterSign()"
                (change)="onCheckboxChange('tamper', $event)"
                class="mt-0.5 rounded border-slate-300 text-sky-700 focus:ring-sky-600"
              />
              <span>
                <strong>Atak MITM / Spoofing JSON:</strong> Zmień wartość PM2.5 w tranzycie po złożeniu podpisu Ed25519 przez urządzenie Edge.
              </span>
            </label>

            <label class="flex items-start gap-2.5 text-xs text-slate-700 cursor-pointer">
              <input
                type="checkbox"
                [checked]="store.simulatorReplayNonce()"
                (change)="onCheckboxChange('replay', $event)"
                class="mt-0.5 rounded border-slate-300 text-sky-700 focus:ring-sky-600"
              />
              <span>
                <strong>Atak Replay (Powtórzenie pakietu):</strong> Użyj wcześniej wykorzystanego identyfikatora <code class="font-mono">nonce=n-slupsk-9034b</code>.
              </span>
            </label>

            <label class="flex items-start gap-2.5 text-xs text-slate-700 cursor-pointer">
              <input
                type="checkbox"
                [checked]="store.simulatorInvalidMtls()"
                (change)="onCheckboxChange('mtls', $event)"
                class="mt-0.5 rounded border-slate-300 text-sky-700 focus:ring-sky-600"
              />
              <span>
                <strong>Nieautoryzowany klient mTLS:</strong> Wyślij pakiet z certyfikatem X.509 o niezgodnym CN (<code class="font-mono">rogue-client-untrusted</code>).
              </span>
            </label>
          </div>

          <button
            type="button"
            (click)="store.executeSimulationPacket()"
            class="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 rounded-lg transition-colors cursor-pointer"
          >
            <mat-icon class="!text-base !w-4 !h-4 leading-none">play_arrow</mat-icon>
            <span>Wykonaj pełną weryfikację Zero Trust</span>
          </button>
        </section>

        <!-- Right 7 Columns: Live 5-Step Pipeline Verification Result & Canonical Payload -->
        <section class="lg:col-span-7 space-y-6">
          @if (store.lastVerificationResult(); as res) {
            <div class="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
              <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 pb-4 border-b border-slate-200">
                <div>
                  <h2 class="text-base font-semibold text-slate-900">
                    2. Wynik Weryfikacji Potoku Zero Trust (Collector & Anomaly Engine)
                  </h2>
                  <p class="text-xs font-mono text-slate-500 mt-0.5">
                    Skrót WORM SHA-256: {{ res.payloadHash.slice(0, 32) }}…
                  </p>
                </div>
                <div class="text-xs font-mono font-semibold whitespace-nowrap">
                  @if (res.acceptedIntoStorage && !res.detectedAnomaly) {
                    <span class="text-emerald-700">● ZAAKCEPTOWANO DO TIMESCALEDB</span>
                  } @else if (res.acceptedIntoStorage && res.detectedAnomaly) {
                    <span class="text-amber-700">▲ ZAPISANO Z FLAGĄ ANOMALII (POZIOM {{ res.detectedAnomaly.level }})</span>
                  } @else {
                    <span class="text-rose-700">✖ PAKIET ODRZUCONY (ZABLOKOWANY SPOOFING)</span>
                  }
                </div>
              </div>

              <!-- 5 Pipeline Verification Steps -->
              <div class="space-y-3">
                @for (step of res.steps; track step.stepNumber) {
                  <div class="border border-slate-200 rounded-lg p-3.5 bg-slate-50/60">
                    <div class="flex items-center justify-between text-xs font-mono">
                      <span class="font-semibold text-slate-900">
                        Krok 0{{ step.stepNumber }}. {{ step.layerName }}
                      </span>
                      <span>
                        @if (step.status === 'pass') {
                          <span class="text-emerald-700 font-semibold">● PASS ({{ step.latencyMs }} ms)</span>
                        } @else if (step.status === 'warn') {
                          <span class="text-amber-700 font-semibold">▲ ALERT ANOMALII ({{ step.latencyMs }} ms)</span>
                        } @else {
                          <span class="text-rose-700 font-semibold">✖ BLOCKED ({{ step.latencyMs }} ms)</span>
                        }
                      </span>
                    </div>
                    <p class="text-xs text-slate-600 mt-1.5 font-mono">
                      {{ step.detail }}
                    </p>
                  </div>
                }
              </div>

              <!-- Canonical Payload & Signature Inspection -->
              <div class="pt-4 border-t border-slate-200 space-y-3">
                <div class="text-xs font-semibold text-slate-800">
                  Kanoniczna postać bufora podpisywanego kluczem prywatnym Ed25519:
                </div>
                <pre class="p-3 bg-slate-900 text-slate-100 rounded-lg text-[11px] font-mono overflow-x-auto leading-relaxed">{{ res.canonicalString }}</pre>

                <div class="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs font-mono">
                  <div class="p-3 bg-slate-50 border border-slate-200 rounded-lg break-all">
                    <div class="text-slate-400">Oczekiwana sygnatura Ed25519 (klucz publiczny stacji):</div>
                    <div class="text-slate-800 mt-1">{{ res.computedSignature.slice(0, 48) }}…</div>
                  </div>
                  <div class="p-3 bg-slate-50 border border-slate-200 rounded-lg break-all">
                    <div class="text-slate-400">Nowy wpis w łańcuchu WORM (#{{ res.wormEntry.logId }}):</div>
                    <div class="text-slate-800 mt-1">Poprzedni: {{ res.wormEntry.previousHash.slice(0, 20) }}…</div>
                    <div class="text-slate-900 font-semibold">Bieżący: {{ res.wormEntry.payloadHash.slice(0, 20) }}…</div>
                  </div>
                </div>
              </div>

              <!-- Quick Navigation Links to Inspect Results in WORM or Anomalies -->
              <div class="pt-3 border-t border-slate-200 flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  (click)="store.setActiveTab('worm-audit')"
                  class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-lg cursor-pointer"
                >
                  <mat-icon class="!text-sm !w-4 !h-4">link</mat-icon>
                  <span>Zobacz wpis #{{ res.wormEntry.logId }} w Logu WORM</span>
                </button>
                @if (res.detectedAnomaly) {
                  <button
                    type="button"
                    (click)="store.setActiveTab('anomalies')"
                    class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-rose-700 bg-rose-50 hover:bg-rose-100 rounded-lg cursor-pointer"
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
    </div>
  `,
})
export class SimulatorView {
  readonly store = inject(TelemetryStore);

  readonly presets: { id: SimulationPresetId; title: string; subtitle: string }[] = [
    {
      id: 'valid_edge',
      title: '01. Poprawny pomiar Edge',
      subtitle: 'Ustka · Ed25519 OK · PM2.5=10.2',
    },
    {
      id: 'spoofing_mitm',
      title: '02. Atak Spoofing (MITM)',
      subtitle: 'Gdańsk · Zmiana PM2.5 po podpisie',
    },
    {
      id: 'replay_nonce',
      title: '03. Atak Replay (Nonce)',
      subtitle: 'Słupsk · Powtórzony pakiet MQTT',
    },
    {
      id: 'sensor_drift_l2',
      title: '04. Dryft Czujnika (Poziom 2)',
      subtitle: 'Gdynia · Podpis OK, skok 92.5 µg/m³',
    },
    {
      id: 'coastal_smog_l1',
      title: '05. Epizod Smogowy (Poziom 1)',
      subtitle: 'Słupsk Zatorze · Gradient vs Ustka',
    },
  ];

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

  onCheckboxChange(field: 'tamper' | 'replay' | 'mtls', event: Event): void {
    const checked = (event.target as HTMLInputElement).checked;
    if (field === 'tamper') this.store.simulatorTamperAfterSign.set(checked);
    if (field === 'replay') this.store.simulatorReplayNonce.set(checked);
    if (field === 'mtls') this.store.simulatorInvalidMtls.set(checked);
  }
}

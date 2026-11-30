import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { TelemetryStore } from '../core/telemetry-store';
import {
  CRA_NIS2_COMPLIANCE_MATRIX,
  CodeBlueprintTab,
  POMORSKIE_ARCHITECTURE_BLUEPRINTS,
  THREAT_MODEL_RISK_MATRIX,
} from '../core/architecture-blueprints';
import {
  THESIS_ABBREVIATIONS,
  THESIS_CHAPTERS,
  THESIS_DSR_PHASES,
  THESIS_EVALUATION_TARGETS,
  THESIS_IEEE_BIBLIOGRAPHY,
  THESIS_INNOVATION_PILLARS,
  THESIS_META,
  THESIS_MODEL_VARIABLES,
  THESIS_RESEARCH_QUESTIONS,
  THESIS_SCENARIOS,
  THESIS_SIX_AGENTS,
  buildThesisConceptMarkdown,
} from '../core/thesis-concept';

@Component({
  selector: 'app-architecture-view',
  imports: [MatIconModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="space-y-8">
      <!-- Header -->
      <section class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 transition-colors duration-200">
        <p class="text-xs font-mono text-slate-500 dark:text-slate-400">
          Specyfikacja Inżynierska · DDL TimescaleDB · Kod Edge Rust (Ed25519) · Collector Python · Diagramy Systemowe
        </p>
        <h1 class="text-xl font-bold text-slate-900 dark:text-slate-100 mt-1">
          Architektura Systemu, Schemat Bazy Danych i Implementacja Referencyjna
        </h1>
        <p class="text-xs text-slate-600 dark:text-slate-400 mt-1 max-w-4xl leading-relaxed">
          Poniżej znajduje się pełna, rozwinięta dokumentacja techniczna gotowa do wdrożenia i włączenia do pracy inżynierskiej/magisterskiej: produkcyjny skrypt DDL dla PostgreSQL 16 + TimescaleDB z triggerami WORM, kod podpisywania Ed25519 w języku Rust, asynchroniczny Collector w Pythonie, model matematyczny Poziomu 1 i 2 oraz diagramy przepływu.
        </p>

        <!-- Blueprint Selector Tabs -->
        <div class="mt-5 flex flex-wrap items-center gap-1.5 p-1.5 bg-slate-100 dark:bg-slate-800 rounded-lg" role="tablist">
          @for (bp of blueprints; track bp.id) {
            <button
              type="button"
              role="tab"
              [attr.aria-selected]="selectedBlueprintId() === bp.id"
              (click)="selectBlueprint(bp.id)"
              [class]="
                selectedBlueprintId() === bp.id
                  ? 'px-3.5 py-2 text-xs font-semibold rounded-md bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs transition-colors whitespace-nowrap shrink-0 cursor-pointer'
                  : 'px-3.5 py-2 text-xs font-medium rounded-md text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap shrink-0 cursor-pointer'
              "
            >
              {{ bp.shortTabLabel }}
            </button>
          }
        </div>
      </section>

      <!-- Koncepcja i Struktura Pracy Dyplomowej (Zero Trust • AQI • Model PPP) -->
      <section
        data-testid="thesis-methodology-section"
        class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5 transition-colors duration-200"
      >
        <div class="flex flex-col lg:flex-row lg:items-start lg:justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
          <div class="space-y-1.5">
            <p class="text-[11px] font-mono text-sky-700 dark:text-sky-400 font-semibold">
              {{ thesisMeta.subtitle }} · Miasta: {{ thesisMeta.cities.join(' · ') }}
            </p>
            <h2 class="text-lg font-bold text-slate-900 dark:text-slate-100">
              {{ thesisMeta.title }}
            </h2>
            <p class="text-xs text-slate-600 dark:text-slate-400 max-w-4xl leading-relaxed">
              Kompletny dokument koncepcyjno-metodyczny (DSR) obejmujący 5 filarów innowacyjności, architekturę 6 agentów z pętlą HitL, wykaz skrótów, szczegółowy konspekt 6 rozdziałów, pytania badawcze P1–P4, hipotezy H1–H4, scenariusze S1–S7, 10 zmiennych modelu oraz bibliografię IEEE [1–17].
            </p>
          </div>

          <button
            type="button"
            data-testid="copy-thesis-markdown-btn"
            (click)="copyThesisMarkdown()"
            class="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-slate-900 dark:bg-sky-600 hover:bg-slate-800 dark:hover:bg-sky-500 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <mat-icon class="!text-sm !w-4 !h-4 leading-none">
              {{ thesisCopied() ? 'check' : 'content_copy' }}
            </mat-icon>
            <span>{{ thesisCopied() ? 'Skopiowano plan pracy (MD)' : 'Kopiuj dokument pracy (Markdown)' }}</span>
          </button>
        </div>

        <!-- Logical Flow Strip -->
        <div class="flex flex-wrap items-center gap-1.5 text-[11px] font-mono text-slate-600 dark:text-slate-300 bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 rounded-lg px-3.5 py-2.5">
          <span class="font-bold text-slate-800 dark:text-slate-100 mr-1">Przepływ wywodu:</span>
          @for (step of thesisMeta.logicalFlow; track step; let last = $last) {
            <span class="font-semibold text-sky-800 dark:text-sky-300">{{ step }}</span>
            @if (!last) {
              <span class="text-slate-400">→</span>
            }
          }
        </div>

        <!-- Thesis Section Sub-Tabs -->
        <div class="flex flex-wrap items-center gap-1.5 p-1.5 bg-slate-100 dark:bg-slate-800 rounded-lg" role="tablist" aria-label="Sekcje koncepcji pracy dyplomowej">
          @for (tab of thesisTabs; track tab.id) {
            <button
              type="button"
              role="tab"
              [attr.data-testid]="'thesis-tab-' + tab.id"
              [attr.aria-selected]="selectedThesisTab() === tab.id"
              (click)="selectedThesisTab.set(tab.id)"
              [class]="
                selectedThesisTab() === tab.id
                  ? 'inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-md bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs transition-colors whitespace-nowrap shrink-0 cursor-pointer'
                  : 'inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap shrink-0 cursor-pointer'
              "
            >
              <mat-icon class="!text-sm !w-4 !h-4 leading-none">{{ tab.icon }}</mat-icon>
              <span>{{ tab.label }}</span>
            </button>
          }
        </div>

        <!-- Sub-Tab 1: 5 Pillars & 6 Agents -->
        @if (selectedThesisTab() === 'pillars') {
          <div class="space-y-6" data-testid="thesis-panel-pillars">
            <div class="space-y-3">
              <h3 class="text-sm font-bold text-slate-900 dark:text-slate-100">
                Wkład autorski pracy (5 filarów innowacyjności)
              </h3>
              <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-3">
                @for (pillar of thesisPillars; track pillar.number) {
                  <div class="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 flex flex-col justify-between gap-2.5">
                    <div class="space-y-1.5">
                      <div class="text-[11px] font-mono font-bold text-sky-700 dark:text-sky-400">
                        FILAR 0{{ pillar.number }}
                      </div>
                      <h4 class="text-xs font-bold text-slate-900 dark:text-slate-100 leading-snug">
                        {{ pillar.title }}
                      </h4>
                      <p class="text-[11px] text-slate-600 dark:text-slate-400 leading-relaxed">
                        {{ pillar.summary }}
                      </p>
                    </div>
                    <div class="pt-2 border-t border-slate-200/80 dark:border-slate-800 text-[10px] font-mono text-slate-500 dark:text-slate-400">
                      {{ pillar.appModule }}
                    </div>
                  </div>
                }
              </div>
            </div>

            <div class="space-y-3">
              <h3 class="text-sm font-bold text-slate-900 dark:text-slate-100">
                Architektura Wieloagentowa (6 wyspecjalizowanych agentów + pętla HitL)
              </h3>
              <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                @for (agent of thesisAgents; track agent.id) {
                  <div class="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-950/40 space-y-2">
                    <div class="flex items-center justify-between gap-2">
                      <span class="text-xs font-bold text-slate-900 dark:text-slate-100">
                        0{{ agent.id }}. {{ agent.name }}
                      </span>
                      <span class="text-[10px] font-mono text-emerald-700 dark:text-emerald-400 font-semibold">
                        AGENT {{ agent.id }}/6
                      </span>
                    </div>
                    <div class="text-[11px] font-mono text-sky-700 dark:text-sky-400">
                      {{ agent.layer }}
                    </div>
                    <p class="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                      {{ agent.responsibility }}
                    </p>
                    <div class="pt-2 border-t border-slate-100 dark:border-slate-800 space-y-1 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                      <div>Wejście: <span class="text-slate-800 dark:text-slate-200">{{ agent.inputs }}</span></div>
                      <div>Wyjście: <span class="text-slate-800 dark:text-slate-200">{{ agent.outputAction }}</span></div>
                      <div class="text-sky-700 dark:text-sky-400">Moduł: {{ agent.appBinding }}</div>
                    </div>
                  </div>
                }
              </div>
            </div>
          </div>
        }

        <!-- Sub-Tab 2: Abbreviations & 6-Chapter Outline -->
        @if (selectedThesisTab() === 'outline') {
          <div class="space-y-6" data-testid="thesis-panel-outline">
            <div class="space-y-3">
              <div class="flex items-center justify-between">
                <h3 class="text-sm font-bold text-slate-900 dark:text-slate-100">
                  1. Wykaz skrótów i akronimów ({{ thesisAbbreviations.length }} pozycji)
                </h3>
                <span class="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                  Oznaczenia L1/L2 oraz S1–S7 definiowane w rozdziałach 3–4
                </span>
              </div>
              <div class="overflow-x-auto border border-slate-200 dark:border-slate-800 rounded-lg">
                <table class="w-full text-left border-collapse">
                  <thead>
                    <tr class="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                      <th class="py-2.5 px-4 font-semibold">Skrót</th>
                      <th class="py-2.5 px-4 font-semibold">Rozwinięcie angielskie</th>
                      <th class="py-2.5 px-4 font-semibold">Definicja i znaczenie w pracy</th>
                    </tr>
                  </thead>
                  <tbody class="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                    @for (abbr of thesisAbbreviations; track abbr.acronym) {
                      <tr class="hover:bg-slate-50 dark:hover:bg-slate-800/60">
                        <td class="py-2.5 px-4 font-mono font-bold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                          {{ abbr.acronym }}
                        </td>
                        <td class="py-2.5 px-4 font-medium text-sky-800 dark:text-sky-300">
                          {{ abbr.englishExpansion }}
                        </td>
                        <td class="py-2.5 px-4 text-slate-600 dark:text-slate-400 leading-relaxed">
                          {{ abbr.polishDefinition }}
                        </td>
                      </tr>
                    }
                  </tbody>
                </table>
              </div>
            </div>

            <div class="space-y-3">
              <h3 class="text-sm font-bold text-slate-900 dark:text-slate-100">
                2. Pełna struktura pracy dyplomowej (konspekt rozdziałów 1–6)
              </h3>
              <div class="grid grid-cols-1 lg:grid-cols-2 gap-4">
                @for (ch of thesisChapters; track ch.number) {
                  <div class="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/50 space-y-2.5">
                    <h4 class="text-xs font-bold text-slate-900 dark:text-slate-100">
                      {{ ch.title }}
                    </h4>
                    <ul class="space-y-1.5 text-xs text-slate-600 dark:text-slate-400">
                      @for (sec of ch.sections; track sec) {
                        <li class="leading-relaxed pl-2 border-l-2 border-sky-600/40 dark:border-sky-500/40">
                          {{ sec }}
                        </li>
                      }
                    </ul>
                  </div>
                }
              </div>
            </div>
          </div>
        }

        <!-- Sub-Tab 3: Research Questions (P1-P4) & Hypotheses (H1-H4) -->
        @if (selectedThesisTab() === 'questions') {
          <div class="space-y-4" data-testid="thesis-panel-questions">
            <h3 class="text-sm font-bold text-slate-900 dark:text-slate-100">
              3. Pytania badawcze (P1–P4) i hipotezy robocze (H1–H4)
            </h3>
            <div class="overflow-x-auto border border-slate-200 dark:border-slate-800 rounded-lg">
              <table class="w-full text-left border-collapse">
                <thead>
                  <tr class="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                    <th class="py-2.5 px-4 font-semibold">ID</th>
                    <th class="py-2.5 px-4 font-semibold">Pytanie badawcze (P1–P4)</th>
                    <th class="py-2.5 px-4 font-semibold">Hipoteza badawcza (H1–H4)</th>
                    <th class="py-2.5 px-4 font-semibold">Weryfikacja</th>
                  </tr>
                </thead>
                <tbody class="divide-y divide-slate-200 dark:divide-slate-800 text-xs align-top">
                  @for (q of thesisQuestions; track q.id) {
                    <tr class="hover:bg-slate-50 dark:hover:bg-slate-800/60">
                      <td class="py-3 px-4 font-mono font-bold text-sky-700 dark:text-sky-400 whitespace-nowrap">
                        {{ q.id }} / {{ q.hypothesisId }}
                      </td>
                      <td class="py-3 px-4 font-medium text-slate-900 dark:text-slate-100 leading-relaxed">
                        {{ q.question }}
                      </td>
                      <td class="py-3 px-4 text-slate-600 dark:text-slate-300 leading-relaxed">
                        <div>{{ q.hypothesis }}</div>
                        <div class="text-[11px] font-mono text-slate-500 dark:text-slate-400 mt-1">
                          Komponent: {{ q.architectureComponent }}
                        </div>
                      </td>
                      <td class="py-3 px-4 font-mono font-semibold text-emerald-700 dark:text-emerald-400 whitespace-nowrap">
                        {{ q.verificationScenarios }}
                      </td>
                    </tr>
                  }
                </tbody>
              </table>
            </div>
          </div>
        }

        <!-- Sub-Tab 4: DSR Phases, Scenarios S1-S7, 10 Variables & Targets -->
        @if (selectedThesisTab() === 'experiments') {
          <div class="space-y-6" data-testid="thesis-panel-experiments">
            <!-- Evaluation Targets & Defensive Conclusion -->
            <div class="grid grid-cols-1 md:grid-cols-3 gap-3">
              @for (target of thesisTargets; track target.acronym) {
                <div class="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 space-y-1">
                  <div class="text-[11px] font-mono text-slate-500 dark:text-slate-400">{{ target.metric }}</div>
                  <div class="text-lg font-bold font-mono text-emerald-700 dark:text-emerald-400">
                    {{ target.acronym }} {{ target.targetCriterion }}
                  </div>
                  <p class="text-[11px] text-slate-600 dark:text-slate-400 leading-relaxed">{{ target.definition }}</p>
                </div>
              }
            </div>

            <!-- Scenarios S1-S7 Table with Live Simulator Launch -->
            <div class="space-y-2.5">
              <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                <h3 class="text-sm font-bold text-slate-900 dark:text-slate-100">
                  4A. Specyfikacja scenariuszy eksperymentalnych S1–S7 (5 miast Pomorza)
                </h3>
                <span class="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                  Kliknij „Uruchom w Symulatorze”, aby przetestować scenariusz na żywo
                </span>
              </div>
              <div class="overflow-x-auto border border-slate-200 dark:border-slate-800 rounded-lg">
                <table class="w-full text-left border-collapse">
                  <thead>
                    <tr class="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                      <th class="py-2.5 px-4 font-semibold">Scenariusz</th>
                      <th class="py-2.5 px-3 font-semibold">Warstwa</th>
                      <th class="py-2.5 px-4 font-semibold">Oczekiwany rezultat i kluczowe zmienne</th>
                      <th class="py-2.5 px-4 font-semibold text-right">Symulacja</th>
                    </tr>
                  </thead>
                  <tbody class="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                    @for (sc of thesisScenarios; track sc.id) {
                      <tr class="hover:bg-slate-50 dark:hover:bg-slate-800/60">
                        <td class="py-3 px-4">
                          <div class="font-bold text-slate-900 dark:text-slate-100">{{ sc.title }}</div>
                          <div class="text-[11px] text-slate-500 dark:text-slate-400">{{ sc.category }}</div>
                        </td>
                        <td class="py-3 px-3 font-mono font-semibold text-sky-700 dark:text-sky-400 whitespace-nowrap">
                          {{ sc.validationLayer }}
                        </td>
                        <td class="py-3 px-4">
                          <div class="text-slate-700 dark:text-slate-300 leading-relaxed">{{ sc.expectedOutcome }}</div>
                          <div class="text-[11px] font-mono text-slate-500 dark:text-slate-400 mt-0.5">{{ sc.keyVariables }}</div>
                        </td>
                        <td class="py-3 px-4 text-right whitespace-nowrap">
                          <button
                            type="button"
                            [attr.data-testid]="'launch-scenario-' + sc.id"
                            (click)="launchScenarioInSimulator(sc.simulatorPresetId)"
                            class="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-semibold text-slate-800 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-md transition-colors cursor-pointer"
                          >
                            <mat-icon class="!text-sm !w-4 !h-4 leading-none">play_arrow</mat-icon>
                            <span>Uruchom {{ sc.id }}</span>
                          </button>
                        </td>
                      </tr>
                    }
                  </tbody>
                </table>
              </div>
            </div>

            <!-- 10 Model Variables -->
            <div class="space-y-2.5">
              <h3 class="text-sm font-bold text-slate-900 dark:text-slate-100">
                4B. Model zmiennych wejściowych i diagnostycznych (10 zmiennych)
              </h3>
              <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2.5">
                @for (v of thesisVariables; track v.symbol) {
                  <div class="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-950/50 space-y-1">
                    <div class="flex items-center justify-between gap-1">
                      <span class="font-mono font-bold text-xs text-slate-900 dark:text-slate-100">{{ v.symbol }}</span>
                      <span class="font-mono text-[10px] text-sky-700 dark:text-sky-400">{{ v.unitOrDomain }}</span>
                    </div>
                    <div class="text-[11px] font-semibold text-slate-700 dark:text-slate-300">{{ v.name }}</div>
                    <p class="text-[11px] text-slate-500 dark:text-slate-400 leading-snug">{{ v.description }}</p>
                  </div>
                }
              </div>
            </div>

            <!-- DSR 5 Phases -->
            <div class="space-y-2.5">
              <h3 class="text-sm font-bold text-slate-900 dark:text-slate-100">
                4C. Etapy metodyki Design Science Research (DSR wg Hevnera i Peffersa)
              </h3>
              <div class="overflow-x-auto border border-slate-200 dark:border-slate-800 rounded-lg">
                <table class="w-full text-left border-collapse">
                  <thead>
                    <tr class="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                      <th class="py-2 px-4 font-semibold">Etap DSR</th>
                      <th class="py-2 px-4 font-semibold">Działanie w projekcie Zero Trust AQI-PPP</th>
                      <th class="py-2 px-4 font-semibold">Artefakt / Dowód</th>
                    </tr>
                  </thead>
                  <tbody class="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                    @for (ph of thesisDsrPhases; track ph.step) {
                      <tr class="hover:bg-slate-50 dark:hover:bg-slate-800/60">
                        <td class="py-2.5 px-4 whitespace-nowrap">
                          <div class="font-bold text-slate-900 dark:text-slate-100">{{ ph.step }}. {{ ph.phaseName }}</div>
                          <div class="text-[10px] font-mono text-slate-500 dark:text-slate-400">{{ ph.peffersActivity }}</div>
                        </td>
                        <td class="py-2.5 px-4 text-slate-600 dark:text-slate-300 leading-relaxed">{{ ph.artifactAction }}</td>
                        <td class="py-2.5 px-4 font-mono text-sky-700 dark:text-sky-400">{{ ph.outputEvidence }}</td>
                      </tr>
                    }
                  </tbody>
                </table>
              </div>
            </div>

            <!-- Defensive Low-Emission Conclusion & Limitations -->
            <div class="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div class="p-4 rounded-lg border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/50 dark:bg-emerald-950/30 space-y-1.5">
                <div class="text-xs font-mono font-bold text-emerald-800 dark:text-emerald-300">
                  Sformułowanie obronne wniosków środowiskowych (Sezon grzewczy 17:00–22:00)
                </div>
                <p class="text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
                  {{ thesisMeta.defensiveConclusion }}
                </p>
              </div>
              <div class="p-4 rounded-lg border border-amber-200 dark:border-amber-900/60 bg-amber-50/50 dark:bg-amber-950/30 space-y-1.5">
                <div class="text-xs font-mono font-bold text-amber-800 dark:text-amber-300">
                  Ograniczenia przeprowadzonych badań (Rozdział 6.3)
                </div>
                <p class="text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
                  {{ thesisMeta.limitationsNote }}
                </p>
              </div>
            </div>
          </div>
        }

        <!-- Sub-Tab 5: IEEE Bibliography [1]-[17] -->
        @if (selectedThesisTab() === 'bibliography') {
          <div class="space-y-3" data-testid="thesis-panel-bibliography">
            <h3 class="text-sm font-bold text-slate-900 dark:text-slate-100">
              5. Sformatowana bibliografia w standardzie IEEE ({{ thesisBibliography.length }} pozycji)
            </h3>
            <div class="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg">
              @for (ref of thesisBibliography; track ref.number) {
                <div class="p-3.5 flex flex-col sm:flex-row sm:items-start gap-2.5 text-xs hover:bg-slate-50 dark:hover:bg-slate-800/50">
                  <span class="font-mono font-bold text-sky-700 dark:text-sky-400 shrink-0 w-9">[{{ ref.number }}]</span>
                  <div class="flex-1 text-slate-700 dark:text-slate-300 leading-relaxed">{{ ref.citation }}</div>
                  <span class="text-[10px] font-mono text-slate-500 dark:text-slate-400 whitespace-nowrap shrink-0">{{ ref.topicTag }}</span>
                </div>
              }
            </div>
          </div>
        }
      </section>

      <!-- Active Code / Specification Viewer -->
      @let activeBp = activeBlueprint();
      <section class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4 transition-colors duration-200">
        <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 pb-4 border-b border-slate-200 dark:border-slate-800">
          <div>
            <h2 class="text-base font-bold text-slate-900 dark:text-slate-100">{{ activeBp.title }}</h2>
            <p class="text-xs text-slate-600 dark:text-slate-400 mt-0.5">{{ activeBp.subtitle }}</p>
          </div>
          <div class="flex items-center gap-3 shrink-0">
            <span class="text-xs font-mono text-slate-500 dark:text-slate-400 uppercase">Język: {{ activeBp.language }}</span>
            <button
              type="button"
              (click)="copyActiveCode()"
              class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <mat-icon class="!text-sm !w-4 !h-4 leading-none">
                {{ copied() ? 'check' : 'content_copy' }}
              </mat-icon>
              <span>{{ copied() ? 'Skopiowano' : 'Kopiuj kod' }}</span>
            </button>
          </div>
        </div>

        <div class="grid grid-cols-1 md:grid-cols-3 gap-3">
          @for (hl of activeBp.highlights; track idx; let idx = $index) {
            <div class="p-3 bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 rounded-lg text-xs text-slate-700 dark:text-slate-300">
              <span class="font-mono font-bold text-sky-700 dark:text-sky-400">0{{ idx + 1 }}. </span>
              <span>{{ hl }}</span>
            </div>
          }
        </div>

        <pre class="p-4 bg-slate-900 dark:bg-slate-950 border border-slate-800 text-slate-100 rounded-lg text-xs font-mono overflow-x-auto leading-relaxed max-h-[520px]">{{ activeBp.code }}</pre>
      </section>

      <!-- Reference Diagrams Gallery (Embedded from the attached project diagrams) -->
      <section class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5 transition-colors duration-200">
        <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 pb-4 border-b border-slate-200 dark:border-slate-800">
          <div>
            <h2 class="text-base font-bold text-slate-900 dark:text-slate-100">
              Diagramy Architektury, Protokołu Komunikacyjnego i Schematu ER Bazy Danych
            </h2>
            <p class="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Przełączaj między trzema diagramami referencyjnymi projektu dla województwa pomorskiego.
            </p>
          </div>

          <div class="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg">
            @for (diag of diagrams; track diag.id) {
              <button
                type="button"
                (click)="selectedDiagramId.set(diag.id)"
                [class]="
                  selectedDiagramId() === diag.id
                    ? 'px-3 py-1.5 text-xs font-semibold rounded-md bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs cursor-pointer'
                    : 'px-3 py-1.5 text-xs font-medium rounded-md text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer'
                "
              >
                {{ diag.shortLabel }}
              </button>
            }
          </div>
        </div>

        @let diag = activeDiagram();
        <div class="space-y-3">
          <div class="flex items-center justify-between text-xs">
            <span class="font-semibold text-slate-900 dark:text-slate-100">{{ diag.title }}</span>
            <span class="font-mono text-slate-500 dark:text-slate-400">{{ diag.layersSummary }}</span>
          </div>
          <div class="border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden bg-slate-50 dark:bg-slate-950 p-2">
            <img
              [src]="diag.src"
              [alt]="diag.title"
              referrerpolicy="no-referrer"
              class="w-full h-auto max-h-[640px] object-contain mx-auto rounded"
            />
          </div>
        </div>
      </section>

      <!-- CRA Annex I & NIS2 Art. 21(2)(d-e) Compliance Matrix -->
      <section
        data-testid="cra-nis2-compliance-matrix"
        class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden transition-colors duration-200"
      >
        <div class="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <div>
            <h2 class="text-base font-bold text-slate-900 dark:text-slate-100">
              Macierz Zgodności Regulacyjnej — Cyber Resilience Act (CRA Annex I) oraz NIS2 Art. 21(2)(d–e)
            </h2>
            <p class="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Zmapowanie wymagań prawnych na mechanizmy kryptograficzne, CI/CD (OpenVEX, Cosign, CycloneDX) oraz dowody audytowe systemu Pomorskie AQI Zero Trust.
            </p>
          </div>
          <span class="text-xs font-mono text-emerald-700 dark:text-emerald-400 font-semibold whitespace-nowrap">
            ● 6 / 6 kontroli zweryfikowanych
          </span>
        </div>

        <div class="overflow-x-auto">
          <table class="w-full text-left border-collapse">
            <thead>
              <tr class="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                <th class="py-2.5 px-4 font-semibold">Wymóg (CRA / NIS2)</th>
                <th class="py-2.5 px-4 font-semibold">Cel Kontrolny</th>
                <th class="py-2.5 px-4 font-semibold">Realizacja w Systemie</th>
                <th class="py-2.5 px-4 font-semibold">Dowód / Artefakt</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              @for (row of complianceMatrix; track row.id) {
                <tr class="hover:bg-slate-50 dark:hover:bg-slate-800/60">
                  <td class="py-3 px-4 font-mono font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                    {{ row.regulation }}
                  </td>
                  <td class="py-3 px-4 font-medium text-slate-800 dark:text-slate-200">
                    {{ row.requirement }}
                  </td>
                  <td class="py-3 px-4 text-slate-600 dark:text-slate-400 leading-relaxed">
                    {{ row.implementation }}
                  </td>
                  <td class="py-3 px-4 font-mono text-sky-700 dark:text-sky-400 whitespace-nowrap">
                    {{ row.evidenceArtifact }}
                  </td>
                </tr>
              }
            </tbody>
          </table>
        </div>
      </section>

      <!-- Security Gap Assessment & Threat Model Risk Matrix (STRIDE / MITRE ATT&CK for ICS) -->
      <section
        data-testid="threat-model-risk-matrix"
        class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden transition-colors duration-200"
      >
        <div class="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <div>
            <p class="text-[11px] font-mono text-amber-700 dark:text-amber-400 font-semibold">
              Audyt Architektury Zero Trust · Model Zagrożeń STRIDE &amp; MITRE ATT&amp;CK for ICS
            </p>
            <h2 class="text-base font-bold text-slate-900 dark:text-slate-100 mt-0.5">
              Analiza Luk Bezpieczeństwa i Plan Mitygacji Ryzyka (ZT-CP-01 – ZT-CP-04)
            </h2>
            <p class="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Zidentyfikowane 7 ryzyk architektonicznych — od przejęcia urządzenia z ważnym kluczem sprzętowym i zatruwania danych treningowych (Data Poisoning), po cykl życia kluczy oraz ograniczenia pojedynczej instancji WORM.
            </p>
          </div>
          <span class="text-xs font-mono text-rose-700 dark:text-rose-400 font-semibold whitespace-nowrap">
            ▲ 3 Krytyczne · 2 Wysokie · 2 Średnie
          </span>
        </div>

        <div class="overflow-x-auto">
          <table class="w-full text-left border-collapse">
            <thead>
              <tr class="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                <th class="py-2.5 px-4 font-semibold">Priorytet / ID</th>
                <th class="py-2.5 px-4 font-semibold">Zidentyfikowana Luka i Klasyfikacja</th>
                <th class="py-2.5 px-4 font-semibold">Skutek / Wektor Ataku</th>
                <th class="py-2.5 px-4 font-semibold">Docelowa Mitygacja Zero Trust</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              @for (risk of threatModelRisks; track risk.id) {
                <tr class="hover:bg-slate-50 dark:hover:bg-slate-800/60 align-top">
                  <td class="py-3.5 px-4 whitespace-nowrap font-mono">
                    @if (risk.riskLevel === 'critical') {
                      <span class="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-bold bg-rose-50 dark:bg-rose-950/70 text-rose-800 dark:text-rose-300 border border-rose-200 dark:border-rose-800">
                        ✖ {{ risk.riskLabel }}
                      </span>
                    } @else if (risk.riskLevel === 'high') {
                      <span class="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-bold bg-amber-50 dark:bg-amber-950/70 text-amber-800 dark:text-amber-300 border border-amber-200 dark:border-amber-800">
                        ▲ {{ risk.riskLabel }}
                      </span>
                    } @else {
                      <span class="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-bold bg-sky-50 dark:bg-sky-950/70 text-sky-800 dark:text-sky-300 border border-sky-200 dark:border-sky-800">
                        ◆ {{ risk.riskLabel }}
                      </span>
                    }
                    <div class="text-[11px] text-slate-500 dark:text-slate-400 mt-1">{{ risk.id }}</div>
                  </td>
                  <td class="py-3.5 px-4">
                    <div class="font-semibold text-slate-900 dark:text-slate-100">{{ risk.gapTitle }}</div>
                    <div class="text-[11px] font-mono text-sky-700 dark:text-sky-400 mt-0.5">{{ risk.strideCategory }}</div>
                  </td>
                  <td class="py-3.5 px-4 text-slate-700 dark:text-slate-300 leading-relaxed">
                    {{ risk.impactDescription }}
                  </td>
                  <td class="py-3.5 px-4 text-slate-700 dark:text-slate-300 leading-relaxed">
                    {{ risk.mitigationStrategy }}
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
export class ArchitectureView {
  private readonly store = inject(TelemetryStore);
  readonly blueprints: CodeBlueprintTab[] = POMORSKIE_ARCHITECTURE_BLUEPRINTS;
  readonly complianceMatrix = CRA_NIS2_COMPLIANCE_MATRIX;
  readonly threatModelRisks = THREAT_MODEL_RISK_MATRIX;
  readonly thesisMeta = THESIS_META;
  readonly thesisPillars = THESIS_INNOVATION_PILLARS;
  readonly thesisAgents = THESIS_SIX_AGENTS;
  readonly thesisAbbreviations = THESIS_ABBREVIATIONS;
  readonly thesisChapters = THESIS_CHAPTERS;
  readonly thesisQuestions = THESIS_RESEARCH_QUESTIONS;
  readonly thesisDsrPhases = THESIS_DSR_PHASES;
  readonly thesisScenarios = THESIS_SCENARIOS;
  readonly thesisVariables = THESIS_MODEL_VARIABLES;
  readonly thesisTargets = THESIS_EVALUATION_TARGETS;
  readonly thesisBibliography = THESIS_IEEE_BIBLIOGRAPHY;

  readonly thesisTabs = [
    { id: 'pillars', label: 'Filary (5) i Agenci (6)', icon: 'hub' },
    { id: 'outline', label: 'Skróty (13) i Konspekt (R1–R6)', icon: 'menu_book' },
    { id: 'questions', label: 'Pytania (P1–P4) i Hipotezy', icon: 'science' },
    { id: 'experiments', label: 'DSR, Scenariusze S1–S7 i Zmienne', icon: 'analytics' },
    { id: 'bibliography', label: 'Bibliografia IEEE [1–17]', icon: 'format_quote' },
  ] as const;

  readonly selectedThesisTab = signal<'pillars' | 'outline' | 'questions' | 'experiments' | 'bibliography'>('pillars');
  readonly thesisCopied = signal<boolean>(false);
  readonly selectedBlueprintId = signal<CodeBlueprintTab['id']>('sql-ddl');
  readonly copied = signal<boolean>(false);

  readonly diagrams = [
    {
      id: 'arch',
      shortLabel: '1. Architektura 8-warstwowa',
      title: 'System Telemetrii Jakości Powietrza (AQI) — Architektura Zero Trust dla Województwa Pomorskiego',
      layersSummary: 'Ustka / Słupsk / Trójmiasto → Podpis Ed25519 + mTLS → Mosquitto → Collector + WORM → TimescaleDB → Detekcja Poziom 1 i 2',
      src: '/assets/aistudio/image_cb270541.png',
    },
    {
      id: 'proto',
      shortLabel: '2. Protokół mTLS + Ed25519',
      title: 'IoT Air Quality Sensor Telemetry — Zero Trust Communication Protocol (Port 8883)',
      layersSummary: 'Readings → Sign Payload (Ed25519) → Encrypt & Send (TLS 1.3) → Verify Client Cert → Verify Signature & Nonce → WORM & DB',
      src: '/assets/aistudio/image_9dc195d3.png',
    },
    {
      id: 'er',
      shortLabel: '3. Diagram ER Bazy TimescaleDB',
      title: 'AQI Telemetry and Anomaly Detection System — Database Schema ER Diagram',
      layersSummary: 'Tabele: stations, sensors, measurements (hypertable), signatures_audit, anomalies, spatial_correlations, worm_log_entries, api_ingest_log',
      src: '/assets/aistudio/image_717dc2d6.png',
    },
  ] as const;

  readonly selectedDiagramId = signal<'arch' | 'proto' | 'er'>('arch');

  readonly activeBlueprint = computed(() => {
    const id = this.selectedBlueprintId();
    return this.blueprints.find((b) => b.id === id) ?? this.blueprints[0];
  });

  readonly activeDiagram = computed(() => {
    const id = this.selectedDiagramId();
    return this.diagrams.find((d) => d.id === id) ?? this.diagrams[0];
  });

  selectBlueprint(id: CodeBlueprintTab['id']): void {
    this.selectedBlueprintId.set(id);
    this.copied.set(false);
  }

  copyActiveCode(): void {
    const bp = this.activeBlueprint();
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      navigator.clipboard.writeText(bp.code).catch(() => undefined);
    }
    this.copied.set(true);
    this.store.showToast('success', 'Skopiowano kod referencyjny', bp.title);
  }

  copyThesisMarkdown(): void {
    const markdown = buildThesisConceptMarkdown();
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      navigator.clipboard.writeText(markdown).catch(() => undefined);
    }
    this.thesisCopied.set(true);
    this.store.showToast(
      'success',
      'Skopiowano koncepcję pracy dyplomowej',
      'Pełny dokument DSR (filary, skróty, R1–R6, P1–P4, S1–S7, IEEE) w formacie Markdown.'
    );
  }

  launchScenarioInSimulator(presetId?: string): void {
    if (
      presetId === 'valid_edge' ||
      presetId === 'spoofing_mitm' ||
      presetId === 'replay_nonce' ||
      presetId === 'sensor_drift_l2' ||
      presetId === 'coastal_smog_l1' ||
      presetId === 'gps_spoofing' ||
      presetId === 'flatline_rn0' ||
      presetId === 'worm_tamper'
    ) {
      this.store.applySimulatorPreset(presetId);
      this.store.setActiveTab('simulator');
    }
  }
}

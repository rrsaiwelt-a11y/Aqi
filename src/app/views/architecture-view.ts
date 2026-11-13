import { ChangeDetectionStrategy, Component, computed, signal } from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import {
  CRA_NIS2_COMPLIANCE_MATRIX,
  CodeBlueprintTab,
  POMORSKIE_ARCHITECTURE_BLUEPRINTS,
} from '../core/architecture-blueprints';

@Component({
  selector: 'app-architecture-view',
  imports: [MatIconModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="space-y-8">
      <!-- Header -->
      <section class="bg-white border border-slate-200 rounded-xl p-6">
        <p class="text-xs font-mono text-slate-500">
          Specyfikacja Inżynierska · DDL TimescaleDB · Kod Edge Rust (Ed25519) · Collector Python · Diagramy Systemowe
        </p>
        <h1 class="text-xl font-bold text-slate-900 mt-1">
          Architektura Systemu, Schemat Bazy Danych i Implementacja Referencyjna
        </h1>
        <p class="text-xs text-slate-600 mt-1 max-w-4xl leading-relaxed">
          Poniżej znajduje się pełna, rozwinięta dokumentacja techniczna gotowa do wdrożenia i włączenia do pracy inżynierskiej/magisterskiej: produkcyjny skrypt DDL dla PostgreSQL 16 + TimescaleDB z triggerami WORM, kod podpisywania Ed25519 w języku Rust, asynchroniczny Collector w Pythonie, model matematyczny Poziomu 1 i 2 oraz diagramy przepływu.
        </p>

        <!-- Blueprint Selector Tabs -->
        <div class="mt-5 flex flex-wrap items-center gap-1.5 p-1.5 bg-slate-100 rounded-lg" role="tablist">
          @for (bp of blueprints; track bp.id) {
            <button
              type="button"
              role="tab"
              [attr.aria-selected]="selectedBlueprintId() === bp.id"
              (click)="selectBlueprint(bp.id)"
              [class]="
                selectedBlueprintId() === bp.id
                  ? 'px-3.5 py-2 text-xs font-semibold rounded-md bg-white text-slate-900 shadow-xs transition-colors whitespace-nowrap shrink-0 cursor-pointer'
                  : 'px-3.5 py-2 text-xs font-medium rounded-md text-slate-600 hover:text-slate-900 transition-colors whitespace-nowrap shrink-0 cursor-pointer'
              "
            >
              {{ bp.shortTabLabel }}
            </button>
          }
        </div>
      </section>

      <!-- Active Code / Specification Viewer -->
      @let activeBp = activeBlueprint();
      <section class="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
        <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 pb-4 border-b border-slate-200">
          <div>
            <h2 class="text-base font-bold text-slate-900">{{ activeBp.title }}</h2>
            <p class="text-xs text-slate-600 mt-0.5">{{ activeBp.subtitle }}</p>
          </div>
          <div class="flex items-center gap-3 shrink-0">
            <span class="text-xs font-mono text-slate-500 uppercase">Język: {{ activeBp.language }}</span>
            <button
              type="button"
              (click)="copyActiveCode()"
              class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <mat-icon class="!text-sm !w-4 !h-4 leading-none">
                {{ copied() ? 'check' : 'content_copy' }}
              </mat-icon>
              <span>{{ copied() ? 'Skopiowano' : 'Kopiuj kod' }}</span>
            </button>
          </div>
        </div>

        <div class="grid grid-cols-1 md:grid-cols-3 gap-3">
          @for (hl of activeBp.highlights; track hl; let idx = $index) {
            <div class="p-3 bg-slate-50 border border-slate-200 rounded-lg text-xs text-slate-700">
              <span class="font-mono font-bold text-sky-700">0{{ idx + 1 }}. </span>
              <span>{{ hl }}</span>
            </div>
          }
        </div>

        <pre class="p-4 bg-slate-900 text-slate-100 rounded-lg text-xs font-mono overflow-x-auto leading-relaxed max-h-[520px]">{{ activeBp.code }}</pre>
      </section>

      <!-- Reference Diagrams Gallery (Embedded from the attached project diagrams) -->
      <section class="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
        <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 pb-4 border-b border-slate-200">
          <div>
            <h2 class="text-base font-bold text-slate-900">
              Diagramy Architektury, Protokołu Komunikacyjnego i Schematu ER Bazy Danych
            </h2>
            <p class="text-xs text-slate-500 mt-0.5">
              Przełączaj między trzema diagramami referencyjnymi projektu dla województwa pomorskiego.
            </p>
          </div>

          <div class="flex items-center gap-1 p-1 bg-slate-100 rounded-lg">
            @for (diag of diagrams; track diag.id) {
              <button
                type="button"
                (click)="selectedDiagramId.set(diag.id)"
                [class]="
                  selectedDiagramId() === diag.id
                    ? 'px-3 py-1.5 text-xs font-semibold rounded-md bg-white text-slate-900 shadow-xs cursor-pointer'
                    : 'px-3 py-1.5 text-xs font-medium rounded-md text-slate-600 hover:text-slate-900 cursor-pointer'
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
            <span class="font-semibold text-slate-900">{{ diag.title }}</span>
            <span class="font-mono text-slate-500">{{ diag.layersSummary }}</span>
          </div>
          <div class="border border-slate-200 rounded-lg overflow-hidden bg-slate-50 p-2">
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
        class="bg-white border border-slate-200 rounded-xl overflow-hidden"
      >
        <div class="px-6 py-4 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <div>
            <h2 class="text-base font-bold text-slate-900">
              Macierz Zgodności Regulacyjnej — Cyber Resilience Act (CRA Annex I) oraz NIS2 Art. 21(2)(d–e)
            </h2>
            <p class="text-xs text-slate-500 mt-0.5">
              Zmapowanie wymagań prawnych na mechanizmy kryptograficzne, CI/CD (OpenVEX, Cosign, CycloneDX) oraz dowody audytowe systemu Pomorskie AQI Zero Trust.
            </p>
          </div>
          <span class="text-xs font-mono text-emerald-700 font-semibold whitespace-nowrap">
            ● 6 / 6 kontroli zweryfikowanych
          </span>
        </div>

        <div class="overflow-x-auto">
          <table class="w-full text-left border-collapse">
            <thead>
              <tr class="border-b border-slate-200 bg-slate-50 text-[11px] font-mono text-slate-500">
                <th class="py-2.5 px-4 font-semibold">Wymóg (CRA / NIS2)</th>
                <th class="py-2.5 px-4 font-semibold">Cel Kontrolny</th>
                <th class="py-2.5 px-4 font-semibold">Realizacja w Systemie</th>
                <th class="py-2.5 px-4 font-semibold">Dowód / Artefakt</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-200 text-xs">
              @for (row of complianceMatrix; track row.id) {
                <tr class="hover:bg-slate-50">
                  <td class="py-3 px-4 font-mono font-semibold text-slate-900 whitespace-nowrap">
                    {{ row.regulation }}
                  </td>
                  <td class="py-3 px-4 font-medium text-slate-800">
                    {{ row.requirement }}
                  </td>
                  <td class="py-3 px-4 text-slate-600 leading-relaxed">
                    {{ row.implementation }}
                  </td>
                  <td class="py-3 px-4 font-mono text-sky-700 whitespace-nowrap">
                    {{ row.evidenceArtifact }}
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
  readonly blueprints: CodeBlueprintTab[] = POMORSKIE_ARCHITECTURE_BLUEPRINTS;
  readonly complianceMatrix = CRA_NIS2_COMPLIANCE_MATRIX;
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
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      navigator.clipboard.writeText(this.activeBlueprint().code).catch(() => undefined);
    }
    this.copied.set(true);
  }
}

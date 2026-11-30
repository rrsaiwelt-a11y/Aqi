import { isPlatformBrowser } from '@angular/common';
import { ChangeDetectionStrategy, Component, DestroyRef, PLATFORM_ID, inject, signal } from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { FirebaseSocStore } from './core/firebase-soc-store';
import { ActiveWorkspaceTab, TelemetryStore } from './core/telemetry-store';
import { AiAssistantView } from './views/ai-assistant-view';
import { AnomaliesView } from './views/anomalies-view';
import { ArchitectureView } from './views/architecture-view';
import { Corridor3dView } from './views/corridor-3d-view';
import { DashboardView } from './views/dashboard-view';
import { SimulatorView } from './views/simulator-view';
import { WormAuditView } from './views/worm-audit-view';

@Component({
  changeDetection: ChangeDetectionStrategy.OnPush,
  selector: 'app-root',
  imports: [
    MatIconModule,
    DashboardView,
    Corridor3dView,
    AiAssistantView,
    SimulatorView,
    AnomaliesView,
    WormAuditView,
    ArchitectureView,
  ],
  templateUrl: './app.html',
  styleUrl: './app.css',
})
export class App {
  readonly store = inject(TelemetryStore);
  readonly firebaseStore = inject(FirebaseSocStore);
  private readonly platformId = inject(PLATFORM_ID);
  private readonly destroyRef = inject(DestroyRef);

  readonly mapsQuotaExceeded = signal(false);

  readonly navItems: { id: ActiveWorkspaceTab; label: string }[] = [
    { id: 'dashboard', label: 'Dashboard AQI' },
    { id: 'corridor-3d', label: 'Korytarz 3D' },
    { id: 'ai-assistant', label: 'Asystent AI' },
    { id: 'simulator', label: 'Symulator ZT' },
    { id: 'anomalies', label: 'Anomalie' },
    { id: 'worm-audit', label: 'Audyt mTLS' },
    { id: 'architecture', label: 'Architektura DDL' },
  ];

  constructor() {
    if (isPlatformBrowser(this.platformId)) {
      const onQuotaExceeded = () => this.mapsQuotaExceeded.set(true);
      window.addEventListener('gmp-quota-exceeded', onQuotaExceeded);
      this.destroyRef.onDestroy(() => {
        window.removeEventListener('gmp-quota-exceeded', onQuotaExceeded);
      });
    }
  }

  openQuickSimulation(): void {
    this.store.setActiveTab('simulator');
    this.store.executeSimulationPacket();
  }
}

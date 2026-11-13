import { ChangeDetectionStrategy, Component, inject } from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { ActiveWorkspaceTab, TelemetryStore } from './core/telemetry-store';
import { AnomaliesView } from './views/anomalies-view';
import { ArchitectureView } from './views/architecture-view';
import { DashboardView } from './views/dashboard-view';
import { SimulatorView } from './views/simulator-view';
import { WormAuditView } from './views/worm-audit-view';

@Component({
  changeDetection: ChangeDetectionStrategy.OnPush,
  selector: 'app-root',
  imports: [
    MatIconModule,
    DashboardView,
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

  readonly navItems: { id: ActiveWorkspaceTab; label: string }[] = [
    { id: 'dashboard', label: 'Dashboard AQI' },
    { id: 'simulator', label: 'Symulator Zero Trust' },
    { id: 'anomalies', label: 'Detekcja Anomalii' },
    { id: 'worm-audit', label: 'Log WORM' },
    { id: 'architecture', label: 'Architektura i DDL' },
  ];

  openQuickSimulation(): void {
    this.store.setActiveTab('simulator');
    this.store.executeSimulationPacket();
  }
}

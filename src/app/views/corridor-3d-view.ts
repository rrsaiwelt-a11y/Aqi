import { isPlatformBrowser } from '@angular/common';
import {
  AfterViewInit,
  ChangeDetectionStrategy,
  Component,
  DestroyRef,
  ElementRef,
  PLATFORM_ID,
  ViewChild,
  computed,
  effect,
  inject,
  signal,
} from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import type * as THREE from 'three';
import type { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js';
import { FirebaseSocStore } from '../core/firebase-soc-store';
import { TelemetryStore } from '../core/telemetry-store';
import type { StationNode } from '../core/zero-trust-engine';

type ThreeNamespace = typeof import('three');
type CameraPresetId = 'corridor' | 'ustka' | 'slupsk' | 'trojmiasto' | 'selected';

interface StationTowerRig {
  stationCode: string;
  root: THREE.Group;
  anemometerRotor: THREE.Group;
  beaconMesh: THREE.Mesh;
  beaconMaterial: THREE.MeshStandardMaterial;
  selectionRing: THREE.Mesh;
  explodeParts: { mesh: THREE.Object3D; baseY: number; offsetY: number }[];
  windSpeedMs: number;
}

function projectStationToScene(lat: number, lon: number): { x: number; z: number } {
  const x = ((lon - 17.75) / 1.05) * 44;
  const z = ((54.48 - lat) / 0.18) * 18 + 3;
  return { x, z };
}

function computeTerrainHeight(x: number, z: number): number {
  if (z < -6.5) {
    return -0.25;
  }
  const coastBlend = Math.max(0, Math.min(1, (z + 6.5) / 8));
  const hills =
    Math.sin(x * 0.11) * 0.65 +
    Math.cos(z * 0.18 + 0.5) * 0.45 +
    Math.sin((x + z) * 0.08) * 0.55;
  return Math.max(0.1, (0.75 + hills) * coastBlend);
}

function createTerrainCanvasTexture(THREE_NS: ThreeNamespace): THREE.CanvasTexture {
  const canvas = document.createElement('canvas');
  canvas.width = 512;
  canvas.height = 512;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    const grad = ctx.createLinearGradient(0, 0, 0, 512);
    grad.addColorStop(0.0, '#1e3a5f');
    grad.addColorStop(0.26, '#275b82');
    grad.addColorStop(0.32, '#c8b88e');
    grad.addColorStop(0.38, '#4e7348');
    grad.addColorStop(0.75, '#3b5d3a');
    grad.addColorStop(1.0, '#2c462f');
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, 512, 512);

    ctx.strokeStyle = 'rgba(255, 255, 255, 0.06)';
    ctx.lineWidth = 1;
    for (let i = 0; i <= 512; i += 32) {
      ctx.beginPath();
      ctx.moveTo(i, 0);
      ctx.lineTo(i, 512);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(0, i);
      ctx.lineTo(512, i);
      ctx.stroke();
    }
  }
  const tex = new THREE_NS.CanvasTexture(canvas);
  tex.colorSpace = THREE_NS.SRGBColorSpace;
  tex.anisotropy = 4;
  return tex;
}

function createSolarCellTexture(THREE_NS: ThreeNamespace): THREE.CanvasTexture {
  const canvas = document.createElement('canvas');
  canvas.width = 128;
  canvas.height = 128;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    ctx.fillStyle = '#0f274a';
    ctx.fillRect(0, 0, 128, 128);
    ctx.strokeStyle = '#38bdf8';
    ctx.lineWidth = 1.5;
    for (let i = 16; i < 128; i += 16) {
      ctx.beginPath();
      ctx.moveTo(i, 0);
      ctx.lineTo(i, 128);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(0, i);
      ctx.lineTo(128, i);
      ctx.stroke();
    }
  }
  const tex = new THREE_NS.CanvasTexture(canvas);
  tex.colorSpace = THREE_NS.SRGBColorSpace;
  return tex;
}

@Component({
  changeDetection: ChangeDetectionStrategy.OnPush,
  selector: 'app-corridor-3d-view',
  imports: [MatIconModule],
  template: `
    <section
      data-testid="corridor-3d-view"
      class="flex flex-col gap-4"
      aria-label="Cyfrowy bliźniak 3D korytarza Pomorskie AQI Zero Trust"
    >
      <div
        class="relative w-full rounded-2xl overflow-hidden border border-slate-200 dark:border-slate-800 bg-slate-900 shadow-sm"
        [style.height]="'calc(100vh - 165px)'"
        [style.minHeight]="'560px'"
      >
        <!-- Isolated WebGL Canvas Container -->
        <div
          #threeViewport
          data-testid="three-canvas-host"
          class="w-full h-full cursor-grab active:cursor-grabbing"
          (pointerdown)="onCanvasPointerDown($event)"
          (pointerup)="onCanvasPointerUp($event)"
        ></div>

        <!-- Top Floating Telemetry & Station Inspector Overlay -->
        <div class="absolute top-4 left-4 right-4 flex flex-wrap items-start justify-between gap-3 pointer-events-none">
          <div class="pointer-events-auto bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-xl px-4 py-3 shadow-md max-w-md">
            <div class="flex items-center gap-2">
              <mat-icon class="!text-base !w-4 !h-4 text-sky-600 dark:text-sky-400">view_in_ar</mat-icon>
              <h1 class="text-sm font-bold text-slate-900 dark:text-slate-100">
                Cyfrowy Bliźniak 3D — Ustka · Słupsk · Trójmiasto
              </h1>
            </div>
            <p class="text-[11px] text-slate-600 dark:text-slate-400 mt-1 leading-snug">
              Kliknij wieżę czujnika na mapie 3D lub użyj kamery. Kolor pierścienia oznacza status kryptografii Ed25519 / mTLS.
            </p>
          </div>

          @if (selectedStation(); as st) {
            <div
              data-testid="three-selected-station-card"
              class="pointer-events-auto bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-xl px-4 py-3 shadow-md min-w-[260px] max-w-xs"
            >
              <div class="flex items-center justify-between gap-2">
                <span class="text-xs font-mono font-bold text-slate-900 dark:text-slate-100">
                  {{ st.stationCode }}
                </span>
                <span
                  [class]="
                    st.signatureStatus === 'verified'
                      ? 'px-2 py-0.5 rounded text-[10px] font-semibold bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300 border border-emerald-300 dark:border-emerald-800'
                      : st.signatureStatus === 'external_api'
                      ? 'px-2 py-0.5 rounded text-[10px] font-semibold bg-sky-100 text-sky-800 dark:bg-sky-950 dark:text-sky-300 border border-sky-300 dark:border-sky-800'
                      : 'px-2 py-0.5 rounded text-[10px] font-semibold bg-rose-100 text-rose-800 dark:bg-rose-950 dark:text-rose-300 border border-rose-300 dark:border-rose-800'
                  "
                >
                  {{ signatureBadgeLabel(st) }}
                </span>
              </div>
              <p class="text-xs font-medium text-slate-700 dark:text-slate-300 mt-1 truncate">
                {{ st.name }}
              </p>
              <div class="grid grid-cols-3 gap-2 mt-2.5 pt-2 border-t border-slate-100 dark:border-slate-800 text-[11px] tabular-nums">
                <div>
                  <div class="text-slate-500 dark:text-slate-400">AQI</div>
                  <div class="font-bold text-slate-900 dark:text-white">{{ st.aqi }}</div>
                </div>
                <div>
                  <div class="text-slate-500 dark:text-slate-400">PM2.5</div>
                  <div class="font-bold text-slate-900 dark:text-white">{{ st.latestData.pm25 }} µg/m³</div>
                </div>
                <div>
                  <div class="text-slate-500 dark:text-slate-400">Wiatr</div>
                  <div class="font-bold text-slate-900 dark:text-white">{{ st.latestData.wind_speed }} m/s</div>
                </div>
              </div>
              <div class="mt-2.5 flex items-center justify-between gap-2">
                <button
                  type="button"
                  (click)="saveThreeDInspection(st)"
                  [disabled]="savingCase()"
                  class="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-[11px] font-semibold bg-slate-900 dark:bg-sky-600 text-white hover:bg-slate-800 dark:hover:bg-sky-500 disabled:opacity-50 transition-colors cursor-pointer"
                >
                  <mat-icon class="!text-xs !w-3.5 !h-3.5 leading-none">bookmark_add</mat-icon>
                  <span>{{ savingCase() ? 'Zapisywanie...' : 'Zapisz inspekcję 3D' }}</span>
                </button>
                <button
                  type="button"
                  (click)="focusPreset('selected')"
                  class="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-[11px] font-semibold bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-200 hover:bg-slate-200 dark:hover:bg-slate-700 transition-colors cursor-pointer"
                >
                  <mat-icon class="!text-xs !w-3.5 !h-3.5 leading-none">center_focus_strong</mat-icon>
                  <span>Zbliż</span>
                </button>
              </div>
            </div>
          }
        </div>

        <!-- Single Collapsible Bottom Dock -->
        <div class="absolute bottom-4 left-4 right-4 flex flex-col items-center pointer-events-none">
          <div class="pointer-events-auto w-full max-w-4xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-xl shadow-lg overflow-hidden">
            <div class="flex items-center justify-between px-4 py-2 border-b border-slate-100 dark:border-slate-800">
              <div class="flex items-center gap-2 text-xs font-semibold text-slate-800 dark:text-slate-200">
                <mat-icon class="!text-sm !w-4 !h-4 text-sky-600 dark:text-sky-400">tune</mat-icon>
                <span>Sterowanie sceną 3D i inspekcja modułów Edge</span>
                @if (softwareGlDetected()) {
                  <span class="px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-[10px] font-mono text-slate-600 dark:text-slate-400">
                    Tryb zgodności GL
                  </span>
                }
              </div>
              <button
                type="button"
                data-testid="three-toggle-dock-btn"
                (click)="dockCollapsed.set(!dockCollapsed())"
                class="inline-flex items-center gap-1 text-xs font-medium text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white cursor-pointer"
              >
                <mat-icon class="!text-sm !w-4 !h-4 leading-none">
                  {{ dockCollapsed() ? 'expand_less' : 'expand_more' }}
                </mat-icon>
                <span>{{ dockCollapsed() ? 'Pokaż panel' : 'Ukryj panel' }}</span>
              </button>
            </div>

            @if (!dockCollapsed()) {
              <div class="px-4 py-3 flex flex-wrap items-center justify-between gap-4">
                <div class="flex flex-wrap items-center gap-1.5">
                  <button
                    type="button"
                    (click)="focusPreset('corridor')"
                    [class]="presetButtonClass('corridor')"
                  >
                    <mat-icon class="!text-xs !w-3.5 !h-3.5 leading-none">public</mat-icon>
                    <span>Korytarz</span>
                  </button>
                  <button
                    type="button"
                    (click)="focusPreset('ustka')"
                    [class]="presetButtonClass('ustka')"
                  >
                    <mat-icon class="!text-xs !w-3.5 !h-3.5 leading-none">waves</mat-icon>
                    <span>Ustka</span>
                  </button>
                  <button
                    type="button"
                    (click)="focusPreset('slupsk')"
                    [class]="presetButtonClass('slupsk')"
                  >
                    <mat-icon class="!text-xs !w-3.5 !h-3.5 leading-none">location_city</mat-icon>
                    <span>Słupsk</span>
                  </button>
                  <button
                    type="button"
                    (click)="focusPreset('trojmiasto')"
                    [class]="presetButtonClass('trojmiasto')"
                  >
                    <mat-icon class="!text-xs !w-3.5 !h-3.5 leading-none">anchor</mat-icon>
                    <span>Trójmiasto</span>
                  </button>
                </div>

                <div class="flex items-center gap-2.5 min-w-[210px]">
                  <label for="explode-slider" class="text-[11px] font-medium text-slate-600 dark:text-slate-300 whitespace-nowrap">
                    Rozstrzał wieży ({{ explodePercent() }}%)
                  </label>
                  <input
                    id="explode-slider"
                    data-testid="three-explode-slider"
                    type="range"
                    min="0"
                    max="100"
                    [value]="explodePercent()"
                    (input)="onExplodeInput($event)"
                    class="w-28 accent-sky-600 cursor-pointer"
                  />
                </div>

                <div class="flex items-center gap-2">
                  <button
                    type="button"
                    (click)="togglePlume()"
                    class="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-[11px] font-semibold border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-700 cursor-pointer"
                  >
                    <mat-icon class="!text-xs !w-3.5 !h-3.5 leading-none">air</mat-icon>
                    <span>{{ showPlume() ? 'Aerozol PM2.5: WŁ' : 'Aerozol PM2.5: WYŁ' }}</span>
                  </button>
                  <button
                    type="button"
                    (click)="toggleLinks()"
                    class="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-[11px] font-semibold border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-700 cursor-pointer"
                  >
                    <mat-icon class="!text-xs !w-3.5 !h-3.5 leading-none">hub</mat-icon>
                    <span>{{ showMtlsLinks() ? 'Łącza mTLS: WŁ' : 'Łącza mTLS: WYŁ' }}</span>
                  </button>
                </div>
              </div>
            }
          </div>
        </div>
      </div>
    </section>
  `,
})
export class Corridor3dView implements AfterViewInit {
  private readonly platformId = inject(PLATFORM_ID);
  private readonly destroyRef = inject(DestroyRef);
  readonly store = inject(TelemetryStore);
  readonly firebaseStore = inject(FirebaseSocStore);

  @ViewChild('threeViewport', { static: true })
  private readonly viewportRef!: ElementRef<HTMLDivElement>;

  readonly selectedStation = computed(() => this.store.selectedStation());
  readonly activePreset = signal<CameraPresetId>('corridor');
  readonly explodePercent = signal<number>(0);
  readonly showPlume = signal<boolean>(true);
  readonly showMtlsLinks = signal<boolean>(true);
  readonly dockCollapsed = signal<boolean>(false);
  readonly softwareGlDetected = signal<boolean>(false);
  readonly savingCase = signal<boolean>(false);

  private threeNs: ThreeNamespace | null = null;
  private scene: THREE.Scene | null = null;
  private camera: THREE.PerspectiveCamera | null = null;
  private renderer: THREE.WebGLRenderer | null = null;
  private controls: OrbitControls | null = null;
  private pmremGenerator: THREE.PMREMGenerator | null = null;
  private envRenderTarget: THREE.WebGLRenderTarget | null = null;
  private plumePoints: THREE.Points | null = null;
  private linksGroup: THREE.Group | null = null;
  private resizeObserver: ResizeObserver | null = null;
  private rafId: number | null = null;
  private pointerDownPos = { x: 0, y: 0 };
  private disposed = false;

  private readonly towerRigs = new Map<string, StationTowerRig>();
  private raycaster: THREE.Raycaster | null = null;
  private readonly disposables: { dispose: () => void }[] = [];
  private cameraLerpTarget: { pos: THREE.Vector3; lookAt: THREE.Vector3 } | null = null;
  private isSoftwareGl = false;
  private renderScheduled = false;

  constructor() {
    effect(() => {
      const dark = this.store.isDarkMode();
      this.applySceneTheme(dark);
    });

    effect(() => {
      const stations = this.store.stations();
      const selectedCode = this.store.selectedStationCode();
      this.syncStationsIntoScene(stations, selectedCode);
    });

    this.destroyRef.onDestroy(() => {
      this.disposed = true;
    });
  }

  ngAfterViewInit(): void {
    if (!isPlatformBrowser(this.platformId)) {
      return;
    }
    void this.initThreeScene();
  }

  presetButtonClass(id: CameraPresetId): string {
    const active = this.activePreset() === id;
    return active
      ? 'inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-[11px] font-semibold bg-slate-900 dark:bg-sky-600 text-white cursor-pointer transition-colors'
      : 'inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-[11px] font-semibold bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-200 hover:bg-slate-200 dark:hover:bg-slate-700 cursor-pointer transition-colors';
  }

  signatureBadgeLabel(station: StationNode): string {
    switch (station.signatureStatus) {
      case 'verified':
        return 'Ed25519 + mTLS OK';
      case 'external_api':
        return 'API TLS 1.3';
      case 'expired_cert':
        return 'CERT mTLS ODWOŁANY';
      default:
        return 'PODPIS NARUSZONY';
    }
  }

  onExplodeInput(event: Event): void {
    const target = event.target as HTMLInputElement | null;
    const val = target ? Number(target.value) : 0;
    this.explodePercent.set(Number.isFinite(val) ? val : 0);
    const factor = (this.explodePercent() / 100) * 3.8;
    for (const rig of this.towerRigs.values()) {
      for (const item of rig.explodeParts) {
        item.mesh.position.y = item.baseY + item.offsetY * factor;
      }
    }
    this.requestRender();
  }

  togglePlume(): void {
    const next = !this.showPlume();
    this.showPlume.set(next);
    if (this.plumePoints) {
      this.plumePoints.visible = next;
    }
    this.requestRender();
  }

  toggleLinks(): void {
    const next = !this.showMtlsLinks();
    this.showMtlsLinks.set(next);
    if (this.linksGroup) {
      this.linksGroup.visible = next;
    }
    this.requestRender();
  }

  focusPreset(preset: CameraPresetId): void {
    const THREE_NS = this.threeNs;
    if (!THREE_NS) return;

    this.activePreset.set(preset);
    if (preset === 'corridor') {
      this.cameraLerpTarget = {
        pos: new THREE_NS.Vector3(0, 32, 54),
        lookAt: new THREE_NS.Vector3(0, 1.5, 2),
      };
      this.requestRender();
      return;
    }
    if (preset === 'ustka') {
      const p = projectStationToScene(54.5882, 16.8541);
      this.cameraLerpTarget = {
        pos: new THREE_NS.Vector3(p.x - 8, 12, p.z + 18),
        lookAt: new THREE_NS.Vector3(p.x, 2.5, p.z),
      };
      this.requestRender();
      return;
    }
    if (preset === 'slupsk') {
      const p = projectStationToScene(54.4641, 17.0285);
      this.cameraLerpTarget = {
        pos: new THREE_NS.Vector3(p.x, 14, p.z + 20),
        lookAt: new THREE_NS.Vector3(p.x, 2.2, p.z),
      };
      this.requestRender();
      return;
    }
    if (preset === 'trojmiasto') {
      const p = projectStationToScene(54.44, 18.58);
      this.cameraLerpTarget = {
        pos: new THREE_NS.Vector3(p.x + 8, 16, p.z + 24),
        lookAt: new THREE_NS.Vector3(p.x, 2.0, p.z),
      };
      this.requestRender();
      return;
    }

    const st = this.selectedStation();
    if (st) {
      const p = projectStationToScene(st.location.lat, st.location.lon);
      const y = computeTerrainHeight(p.x, p.z);
      this.cameraLerpTarget = {
        pos: new THREE_NS.Vector3(p.x + 4, y + 7.5, p.z + 10.5),
        lookAt: new THREE_NS.Vector3(p.x, y + 2.6, p.z),
      };
      this.requestRender();
    }
  }

  onCanvasPointerDown(event: PointerEvent): void {
    this.pointerDownPos = { x: event.clientX, y: event.clientY };
  }

  onCanvasPointerUp(event: PointerEvent): void {
    const dist = Math.hypot(
      event.clientX - this.pointerDownPos.x,
      event.clientY - this.pointerDownPos.y
    );
    if (dist > 6 || !this.camera || !this.renderer || !this.raycaster || !this.threeNs) {
      return;
    }
    const rect = this.renderer.domElement.getBoundingClientRect();
    const mouse = new this.threeNs.Vector2(
      ((event.clientX - rect.left) / rect.width) * 2 - 1,
      -((event.clientY - rect.top) / rect.height) * 2 + 1
    );
    this.raycaster.setFromCamera(mouse, this.camera);
    const roots = Array.from(this.towerRigs.values()).map((r) => r.root);
    const hits = this.raycaster.intersectObjects(roots, true);
    if (hits.length > 0) {
      let obj: THREE.Object3D | null = hits[0].object;
      while (obj && !obj.userData['stationCode']) {
        obj = obj.parent;
      }
      const code = obj?.userData['stationCode'];
      if (typeof code === 'string') {
        this.store.selectStation(code);
        this.focusPreset('selected');
      }
    }
  }

  async saveThreeDInspection(station: StationNode): Promise<void> {
    if (!this.firebaseStore.isSignedIn()) {
      this.store.showToast(
        'info',
        'Wymagane logowanie Google',
        'Zaloguj się kontem Google w górnym pasku, aby zapisać notatkę z inspekcji 3D w Firestore.'
      );
      return;
    }
    this.savingCase.set(true);
    try {
      await this.firebaseStore.saveOperatorCase({
        stationCode: station.stationCode,
        category: 'three_d_inspection',
        title: `Inspekcja 3D węzła ${station.stationCode} (AQI ${station.aqi})`,
        summary: `Stan stacji ${station.name}: PM2.5=${station.latestData.pm25} µg/m³, PM10=${station.latestData.pm10} µg/m³, wiatr=${station.latestData.wind_speed} m/s, status=${station.signatureStatus}.`,
        severity:
          station.signatureStatus === 'tampered' || station.signatureStatus === 'expired_cert'
            ? 'critical'
            : station.aqi > 50
            ? 'warning'
            : 'info',
      });
      this.store.showToast(
        'success',
        'Zapisano inspekcję 3D w Firestore',
        `Wpis dla stacji ${station.stationCode} utrwalono w chmurze.`
      );
    } catch {
      this.store.showToast('danger', 'Błąd zapisu w Firestore', 'Nie udało się zapisać inspekcji 3D.');
    } finally {
      this.savingCase.set(false);
    }
  }

  private requestRender(): void {
    if (this.disposed || !this.renderer || !this.scene || !this.camera) return;
    if (this.isSoftwareGl && !this.cameraLerpTarget) {
      if (this.renderScheduled) return;
      this.renderScheduled = true;
      requestAnimationFrame(() => {
        this.renderScheduled = false;
        if (this.disposed || !this.renderer || !this.scene || !this.camera) return;
        this.controls?.update();
        this.renderer.render(this.scene, this.camera);
      });
      return;
    }
    if (this.isSoftwareGl && this.cameraLerpTarget && this.rafId === null) {
      this.startLerpOnlyLoop();
    }
  }

  private startLerpOnlyLoop(): void {
    let lastTs = performance.now();
    const step = (now: number) => {
      if (this.disposed || !this.renderer || !this.scene || !this.camera || !this.controls) {
        this.rafId = null;
        return;
      }
      const dt = Math.min((now - lastTs) / 1000, 0.05);
      lastTs = now;
      if (this.cameraLerpTarget) {
        const alpha = 1 - Math.exp(-8 * dt);
        this.camera.position.lerp(this.cameraLerpTarget.pos, alpha);
        this.controls.target.lerp(this.cameraLerpTarget.lookAt, alpha);
        if (this.camera.position.distanceTo(this.cameraLerpTarget.pos) < 0.2) {
          this.camera.position.copy(this.cameraLerpTarget.pos);
          this.controls.target.copy(this.cameraLerpTarget.lookAt);
          this.cameraLerpTarget = null;
        }
      }
      this.controls.update();
      this.renderer.render(this.scene, this.camera);
      if (this.cameraLerpTarget) {
        this.rafId = requestAnimationFrame(step);
      } else {
        this.rafId = null;
      }
    };
    this.rafId = requestAnimationFrame(step);
  }

  private async initThreeScene(): Promise<void> {
    const [THREE_NS, { OrbitControls: OrbitControlsCtor }, { RoomEnvironment: RoomEnvironmentCtor }] =
      await Promise.all([
        import('three'),
        import('three/examples/jsm/controls/OrbitControls.js'),
        import('three/examples/jsm/environments/RoomEnvironment.js'),
      ]);

    if (this.disposed) return;

    this.threeNs = THREE_NS;
    this.raycaster = new THREE_NS.Raycaster();

    const host = this.viewportRef.nativeElement;
    const width = Math.max(host.clientWidth, 640);
    const height = Math.max(host.clientHeight, 520);

    const renderer = new THREE_NS.WebGLRenderer({
      antialias: true,
      powerPreference: 'high-performance',
    });
    const gl = renderer.getContext();
    const glRenderer = String(gl.getParameter(gl.RENDERER) ?? '');
    const isSoftwareGl = /SwiftShader|llvmpipe|Software Rasterizer/i.test(glRenderer);
    this.isSoftwareGl = isSoftwareGl;
    this.softwareGlDetected.set(isSoftwareGl);

    renderer.setPixelRatio(isSoftwareGl ? 1 : Math.min(window.devicePixelRatio || 1, 2));
    renderer.setSize(width, height);
    renderer.toneMapping = THREE_NS.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.05;
    renderer.outputColorSpace = THREE_NS.SRGBColorSpace;
    host.appendChild(renderer.domElement);
    this.renderer = renderer;

    const scene = new THREE_NS.Scene();
    this.scene = scene;

    const pmrem = new THREE_NS.PMREMGenerator(renderer);
    const roomEnv = new RoomEnvironmentCtor();
    const envTarget = pmrem.fromScene(roomEnv, 0.04);
    scene.environment = envTarget.texture;
    roomEnv.dispose();
    this.pmremGenerator = pmrem;
    this.envRenderTarget = envTarget;

    const camera = new THREE_NS.PerspectiveCamera(45, width / height, 0.25, 280);
    camera.position.set(0, 32, 54);
    this.camera = camera;

    const controls = new OrbitControlsCtor(camera, renderer.domElement);
    controls.enableDamping = !isSoftwareGl;
    controls.dampingFactor = 0.06;
    controls.maxPolarAngle = Math.PI * 0.46;
    controls.minDistance = 8;
    controls.maxDistance = 115;
    controls.target.set(0, 1.5, 2);
    controls.update();
    if (isSoftwareGl) {
      controls.addEventListener('change', () => this.requestRender());
    }
    this.controls = controls;

    const hemi = new THREE_NS.HemisphereLight(0xdbeafe, 0x334155, 0.85);
    scene.add(hemi);

    const sun = new THREE_NS.DirectionalLight(0xfff4e0, 2.2);
    sun.position.set(28, 42, 24);
    scene.add(sun);

    const rim = new THREE_NS.DirectionalLight(0x38bdf8, 0.75);
    rim.position.set(-34, 18, -28);
    scene.add(rim);

    // 1. Pomeranian Corridor Terrain & Baltic Sea Plane
    const terrainGeo = new THREE_NS.PlaneGeometry(110, 56, 72, 36);
    terrainGeo.rotateX(-Math.PI / 2);
    const posAttr = terrainGeo.attributes['position'] as THREE.BufferAttribute;
    for (let i = 0; i < posAttr.count; i++) {
      const vx = posAttr.getX(i);
      const vz = posAttr.getZ(i);
      posAttr.setY(i, computeTerrainHeight(vx, vz));
    }
    terrainGeo.computeVertexNormals();
    const terrainTex = createTerrainCanvasTexture(THREE_NS);
    const terrainMat = new THREE_NS.MeshStandardMaterial({
      map: terrainTex,
      roughness: 0.88,
      metalness: 0.05,
    });
    const terrainMesh = new THREE_NS.Mesh(terrainGeo, terrainMat);
    scene.add(terrainMesh);
    this.disposables.push(terrainGeo, terrainTex, terrainMat);

    // Baltic Sea Plane (fast PBR metallic water without expensive multi-pass transmission FBO)
    const seaGeo = new THREE_NS.PlaneGeometry(110, 26);
    seaGeo.rotateX(-Math.PI / 2);
    const seaMat = new THREE_NS.MeshStandardMaterial({
      color: 0x0c4a6e,
      roughness: 0.16,
      metalness: 0.35,
    });
    const seaMesh = new THREE_NS.Mesh(seaGeo, seaMat);
    seaMesh.position.set(0, -0.05, -16);
    scene.add(seaMesh);
    this.disposables.push(seaGeo, seaMat);

    // 2. Hero Landmark: Ustka Maritime Lighthouse
    const lighthouse = this.buildUstkaLighthouseGroup(THREE_NS);
    const ustkaPos = projectStationToScene(54.5882, 16.8541);
    lighthouse.position.set(
      ustkaPos.x - 2.6,
      computeTerrainHeight(ustkaPos.x - 2.6, ustkaPos.z - 2.2),
      ustkaPos.z - 2.2
    );
    scene.add(lighthouse);

    // 3. Central Zero Trust Collector Hub
    const hubGroup = this.buildCollectorHubGroup(THREE_NS);
    hubGroup.position.set(0, computeTerrainHeight(0, 12), 12);
    scene.add(hubGroup);

    // 4. Station Edge Sensor Towers + mTLS Corridor Tube Links
    const solarTex = createSolarCellTexture(THREE_NS);
    this.disposables.push(solarTex);

    const linksGroup = new THREE_NS.Group();
    scene.add(linksGroup);
    this.linksGroup = linksGroup;

    const stations = this.store.stations();
    for (const st of stations) {
      const rig = this.buildEdgeSensorTowerGroup(THREE_NS, st, solarTex);
      const pos = projectStationToScene(st.location.lat, st.location.lon);
      const groundY = computeTerrainHeight(pos.x, pos.z);
      rig.root.position.set(pos.x, groundY, pos.z);
      scene.add(rig.root);
      this.towerRigs.set(st.stationCode, rig);

      const startPt = new THREE_NS.Vector3(pos.x, groundY + 4.3, pos.z);
      const endPt = new THREE_NS.Vector3(0, computeTerrainHeight(0, 12) + 2.8, 12);
      const midPt = startPt.clone().lerp(endPt, 0.5);
      midPt.y += 4.5 + startPt.distanceTo(endPt) * 0.12;
      const curve = new THREE_NS.CatmullRomCurve3([startPt, midPt, endPt]);
      const tubeGeo = new THREE_NS.TubeGeometry(curve, 24, st.source === 'own' ? 0.09 : 0.06, 6, false);
      const tubeMat = new THREE_NS.MeshStandardMaterial({
        color: st.source === 'own' ? 0x0ea5e9 : 0x64748b,
        emissive: st.source === 'own' ? 0x0369a1 : 0x1e293b,
        emissiveIntensity: 0.45,
        roughness: 0.3,
        metalness: 0.5,
      });
      const tubeMesh = new THREE_NS.Mesh(tubeGeo, tubeMat);
      linksGroup.add(tubeMesh);
      this.disposables.push(tubeGeo, tubeMat);
    }

    // 5. Atmospheric PM2.5 Aerosol Plume Particles
    const particleCount = isSoftwareGl ? 650 : 1600;
    const particleGeo = new THREE_NS.BufferGeometry();
    const positions = new Float32Array(particleCount * 3);
    const colors = new Float32Array(particleCount * 3);
    for (let i = 0; i < particleCount; i++) {
      positions[i * 3] = (Math.random() - 0.5) * 96;
      positions[i * 3 + 1] = 1.2 + Math.random() * 9.5;
      positions[i * 3 + 2] = (Math.random() - 0.5) * 44;

      const eastBias = (positions[i * 3] + 48) / 96;
      colors[i * 3] = 0.25 + eastBias * 0.55;
      colors[i * 3 + 1] = 0.72 - eastBias * 0.25;
      colors[i * 3 + 2] = 0.92 - eastBias * 0.42;
    }
    particleGeo.setAttribute('position', new THREE_NS.BufferAttribute(positions, 3));
    particleGeo.setAttribute('color', new THREE_NS.BufferAttribute(colors, 3));
    const particleMat = new THREE_NS.PointsMaterial({
      size: 0.36,
      vertexColors: true,
      transparent: true,
      opacity: 0.65,
      depthWrite: false,
    });
    const plume = new THREE_NS.Points(particleGeo, particleMat);
    scene.add(plume);
    this.plumePoints = plume;
    this.disposables.push(particleGeo, particleMat);

    this.applySceneTheme(this.store.isDarkMode());
    this.syncStationsIntoScene(stations, this.store.selectedStationCode());

    const ro = new ResizeObserver((entries) => {
      for (const entry of entries) {
        const w = Math.max(entry.contentRect.width, 320);
        const h = Math.max(entry.contentRect.height, 320);
        camera.aspect = w / h;
        camera.updateProjectionMatrix();
        renderer.setSize(w, h);
        this.requestRender();
      }
    });
    ro.observe(host);
    this.resizeObserver = ro;

    // Initial synchronous render
    renderer.render(scene, camera);

    if (!isSoftwareGl) {
      let lastTs = performance.now();
      const animate = (now: number) => {
        if (this.disposed) return;
        this.rafId = requestAnimationFrame(animate);
        if (document.hidden) return;

        const dt = Math.min((now - lastTs) / 1000, 0.05);
        lastTs = now;

        for (const rig of this.towerRigs.values()) {
          rig.anemometerRotor.rotation.y += dt * (1.2 + rig.windSpeedMs * 0.45);
        }

        if (this.plumePoints && this.plumePoints.visible) {
          const attr = this.plumePoints.geometry.attributes['position'] as THREE.BufferAttribute;
          for (let i = 0; i < attr.count; i++) {
            let x = attr.getX(i) + dt * 2.2;
            if (x > 48) x = -48;
            attr.setX(i, x);
          }
          attr.needsUpdate = true;
        }

        if (this.cameraLerpTarget) {
          const alpha = 1 - Math.exp(-5 * dt);
          camera.position.lerp(this.cameraLerpTarget.pos, alpha);
          controls.target.lerp(this.cameraLerpTarget.lookAt, alpha);
          if (camera.position.distanceTo(this.cameraLerpTarget.pos) < 0.15) {
            this.cameraLerpTarget = null;
          }
        }

        controls.update();
        renderer.render(scene, camera);
      };
      this.rafId = requestAnimationFrame(animate);
    }

    this.destroyRef.onDestroy(() => {
      if (this.rafId !== null) {
        cancelAnimationFrame(this.rafId);
      }
      this.resizeObserver?.disconnect();
      controls.dispose();
      for (const d of this.disposables) {
        d.dispose();
      }
      this.envRenderTarget?.dispose();
      this.pmremGenerator?.dispose();
      renderer.dispose();
      if (renderer.domElement.parentElement === host) {
        host.removeChild(renderer.domElement);
      }
    });
  }

  private buildUstkaLighthouseGroup(THREE_NS: ThreeNamespace): THREE.Group {
    const group = new THREE_NS.Group();
    const stoneMat = new THREE_NS.MeshStandardMaterial({ color: 0xcbd5e1, roughness: 0.85 });
    const brickMat = new THREE_NS.MeshStandardMaterial({ color: 0x991b1b, roughness: 0.72 });
    const brassMat = new THREE_NS.MeshStandardMaterial({ color: 0x1e293b, metalness: 0.85, roughness: 0.25 });
    const lanternMat = new THREE_NS.MeshStandardMaterial({
      color: 0xfef08a,
      emissive: 0xfacc15,
      emissiveIntensity: 1.5,
      roughness: 0.15,
    });
    this.disposables.push(stoneMat, brickMat, brassMat, lanternMat);

    const baseGeo = new THREE_NS.CylinderGeometry(1.1, 1.35, 1.3, 8);
    const base = new THREE_NS.Mesh(baseGeo, stoneMat);
    base.position.y = 0.65;

    const towerGeo = new THREE_NS.CylinderGeometry(0.58, 0.82, 3.6, 12);
    const tower = new THREE_NS.Mesh(towerGeo, brickMat);
    tower.position.y = 3.0;

    const galleryGeo = new THREE_NS.CylinderGeometry(0.95, 0.82, 0.28, 12);
    const gallery = new THREE_NS.Mesh(galleryGeo, stoneMat);
    gallery.position.y = 4.9;

    const lanternGeo = new THREE_NS.CylinderGeometry(0.45, 0.45, 0.8, 10);
    const lantern = new THREE_NS.Mesh(lanternGeo, lanternMat);
    lantern.position.y = 5.45;

    const domeGeo = new THREE_NS.ConeGeometry(0.58, 0.65, 10);
    const dome = new THREE_NS.Mesh(domeGeo, brassMat);
    dome.position.y = 6.15;

    this.disposables.push(baseGeo, towerGeo, galleryGeo, lanternGeo, domeGeo);
    group.add(base, tower, gallery, lantern, dome);
    return group;
  }

  private buildCollectorHubGroup(THREE_NS: ThreeNamespace): THREE.Group {
    const group = new THREE_NS.Group();
    const plinthMat = new THREE_NS.MeshStandardMaterial({ color: 0x1e293b, roughness: 0.5, metalness: 0.6 });
    const shieldMat = new THREE_NS.MeshStandardMaterial({
      color: 0x0284c7,
      emissive: 0x0369a1,
      emissiveIntensity: 0.5,
      roughness: 0.25,
      metalness: 0.65,
    });
    const coreMat = new THREE_NS.MeshStandardMaterial({
      color: 0x38bdf8,
      emissive: 0x0ea5e9,
      emissiveIntensity: 1.1,
      roughness: 0.2,
    });

    const baseGeo = new THREE_NS.CylinderGeometry(2.6, 3.1, 0.7, 8);
    const base = new THREE_NS.Mesh(baseGeo, plinthMat);
    base.position.y = 0.35;

    const ringGeo = new THREE_NS.TorusGeometry(2.1, 0.14, 10, 28);
    ringGeo.rotateX(Math.PI / 2);
    const ring = new THREE_NS.Mesh(ringGeo, shieldMat);
    ring.position.y = 1.1;

    const spireGeo = new THREE_NS.CylinderGeometry(0.35, 0.9, 2.2, 6);
    const spire = new THREE_NS.Mesh(spireGeo, plinthMat);
    spire.position.y = 1.65;

    const coreGeo = new THREE_NS.OctahedronGeometry(0.65, 0);
    const core = new THREE_NS.Mesh(coreGeo, coreMat);
    core.position.y = 3.1;

    this.disposables.push(plinthMat, shieldMat, coreMat, baseGeo, ringGeo, spireGeo, coreGeo);
    group.add(base, ring, spire, core);
    return group;
  }

  private buildEdgeSensorTowerGroup(
    THREE_NS: ThreeNamespace,
    station: StationNode,
    solarTex: THREE.CanvasTexture
  ): StationTowerRig {
    const root = new THREE_NS.Group();
    root.userData['stationCode'] = station.stationCode;

    const concreteMat = new THREE_NS.MeshStandardMaterial({ color: 0x64748b, roughness: 0.9 });
    const mastMat = new THREE_NS.MeshStandardMaterial({ color: 0xcbd5e1, metalness: 0.75, roughness: 0.3 });
    const shieldMat = new THREE_NS.MeshStandardMaterial({ color: 0xf8fafc, roughness: 0.45 });
    const chamberMat = new THREE_NS.MeshStandardMaterial({ color: 0x0f172a, metalness: 0.4, roughness: 0.45 });
    const solarMat = new THREE_NS.MeshStandardMaterial({ map: solarTex, metalness: 0.55, roughness: 0.22 });
    const beaconMaterial = new THREE_NS.MeshStandardMaterial({
      color: 0x10b981,
      emissive: 0x059669,
      emissiveIntensity: 1.1,
      roughness: 0.2,
    });
    const ringMat = new THREE_NS.MeshStandardMaterial({
      color: 0x38bdf8,
      emissive: 0x0284c7,
      emissiveIntensity: 0.85,
      roughness: 0.25,
    });

    const plinthGeo = new THREE_NS.BoxGeometry(1.5, 0.45, 1.5);
    const plinth = new THREE_NS.Mesh(plinthGeo, concreteMat);
    plinth.position.y = 0.225;

    const selGeo = new THREE_NS.RingGeometry(1.25, 1.55, 24);
    selGeo.rotateX(-Math.PI / 2);
    const selectionRing = new THREE_NS.Mesh(selGeo, ringMat);
    selectionRing.position.y = 0.08;
    selectionRing.visible = false;

    const mastGeo = new THREE_NS.CylinderGeometry(0.14, 0.18, 3.3, 10);
    const mast = new THREE_NS.Mesh(mastGeo, mastMat);
    mast.position.y = 2.05;

    const shieldGroup = new THREE_NS.Group();
    shieldGroup.position.y = 2.55;
    const plateGeo = new THREE_NS.CylinderGeometry(0.45, 0.55, 0.14, 12);
    for (let i = 0; i < 3; i++) {
      const plate = new THREE_NS.Mesh(plateGeo, shieldMat);
      plate.position.y = i * 0.22;
      shieldGroup.add(plate);
    }

    const chamberGeo = new THREE_NS.BoxGeometry(0.66, 0.52, 0.52);
    const chamber = new THREE_NS.Mesh(chamberGeo, chamberMat);
    chamber.position.set(0.55, 1.75, 0);

    const solarGeo = new THREE_NS.BoxGeometry(1.3, 0.08, 0.85);
    const solar = new THREE_NS.Mesh(solarGeo, solarMat);
    solar.position.set(-0.55, 3.15, 0.2);
    solar.rotation.x = 0.45;
    solar.rotation.z = 0.15;

    const anemometerRotor = new THREE_NS.Group();
    anemometerRotor.position.set(0, 3.85, 0);
    const armGeo = new THREE_NS.BoxGeometry(0.85, 0.04, 0.04);
    const arm1 = new THREE_NS.Mesh(armGeo, mastMat);
    const arm2 = new THREE_NS.Mesh(armGeo, mastMat);
    arm2.rotation.y = Math.PI / 2;
    const cupGeo = new THREE_NS.SphereGeometry(0.11, 8, 8);
    const cup1 = new THREE_NS.Mesh(cupGeo, mastMat);
    cup1.position.x = 0.44;
    const cup2 = new THREE_NS.Mesh(cupGeo, mastMat);
    cup2.position.x = -0.44;
    const cup3 = new THREE_NS.Mesh(cupGeo, mastMat);
    cup3.position.z = 0.44;
    anemometerRotor.add(arm1, arm2, cup1, cup2, cup3);

    const beaconGeo = new THREE_NS.OctahedronGeometry(0.32, 0);
    const beaconMesh = new THREE_NS.Mesh(beaconGeo, beaconMaterial);
    beaconMesh.position.y = 4.35;

    root.add(plinth, selectionRing, mast, shieldGroup, chamber, solar, anemometerRotor, beaconMesh);

    this.disposables.push(
      concreteMat,
      mastMat,
      shieldMat,
      chamberMat,
      solarMat,
      beaconMaterial,
      ringMat,
      plinthGeo,
      selGeo,
      mastGeo,
      plateGeo,
      chamberGeo,
      solarGeo,
      armGeo,
      cupGeo,
      beaconGeo
    );

    return {
      stationCode: station.stationCode,
      root,
      anemometerRotor,
      beaconMesh,
      beaconMaterial,
      selectionRing,
      windSpeedMs: station.latestData.wind_speed,
      explodeParts: [
        { mesh: mast, baseY: 2.05, offsetY: 0.4 },
        { mesh: chamber, baseY: 1.75, offsetY: 0.8 },
        { mesh: shieldGroup, baseY: 2.55, offsetY: 1.3 },
        { mesh: solar, baseY: 3.15, offsetY: 1.8 },
        { mesh: anemometerRotor, baseY: 3.85, offsetY: 2.4 },
        { mesh: beaconMesh, baseY: 4.35, offsetY: 3.0 },
      ],
    };
  }

  private syncStationsIntoScene(stations: readonly StationNode[], selectedCode: string): void {
    for (const st of stations) {
      const rig = this.towerRigs.get(st.stationCode);
      if (!rig) continue;

      rig.windSpeedMs = st.latestData.wind_speed;
      rig.selectionRing.visible = st.stationCode === selectedCode;

      if (st.signatureStatus === 'tampered' || st.signatureStatus === 'expired_cert') {
        rig.beaconMaterial.color.setHex(0xf43f5e);
        rig.beaconMaterial.emissive.setHex(0xe11d48);
      } else if (st.signatureStatus === 'external_api') {
        rig.beaconMaterial.color.setHex(0x38bdf8);
        rig.beaconMaterial.emissive.setHex(0x0284c7);
      } else {
        rig.beaconMaterial.color.setHex(0x10b981);
        rig.beaconMaterial.emissive.setHex(0x059669);
      }
    }
    this.requestRender();
  }

  private applySceneTheme(isDark: boolean): void {
    if (!this.scene || !this.threeNs) return;
    const skyColor = isDark ? 0x0b1526 : 0xdbeafe;
    this.scene.background = new this.threeNs.Color(skyColor);
    this.scene.fog = new this.threeNs.FogExp2(skyColor, 0.0085);
    this.requestRender();
  }
}

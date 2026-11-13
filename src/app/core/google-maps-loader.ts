import { isPlatformBrowser } from '@angular/common';
import { Injectable, PLATFORM_ID, computed, inject, signal } from '@angular/core';

export type GoogleMapsLoadStatus = 'idle' | 'loading' | 'ready' | 'missing_key' | 'error';

interface MapsConfigResponse {
  apiKey?: string;
  apiKeyConfigured?: boolean;
  mapId?: string;
  language?: string;
  region?: string;
}

interface GoogleMapsGlobal {
  maps?: {
    importLibrary?: (libraryName: string) => Promise<unknown>;
    __ib__?: () => void;
  };
}

@Injectable({ providedIn: 'root' })
export class GoogleMapsLoader {
  private readonly platformId = inject(PLATFORM_ID);

  readonly status = signal<GoogleMapsLoadStatus>('idle');
  readonly errorMessage = signal<string | null>(null);
  readonly mapId = signal<string>('DEMO_MAP_ID');

  readonly isReady = computed(() => this.status() === 'ready');

  private loadPromise: Promise<boolean> | null = null;

  ensureLoaded(): Promise<boolean> {
    if (!isPlatformBrowser(this.platformId)) {
      return Promise.resolve(false);
    }

    if (this.status() === 'ready') {
      return Promise.resolve(true);
    }

    if (this.loadPromise) {
      return this.loadPromise;
    }

    this.loadPromise = this.performLoad();
    return this.loadPromise;
  }

  private async performLoad(): Promise<boolean> {
    this.status.set('loading');
    this.errorMessage.set(null);

    try {
      const response = await fetch('/api/maps-config', {
        headers: { Accept: 'application/json' },
      });

      if (!response.ok) {
        throw new Error(`Błąd pobierania konfiguracji Maps API (HTTP ${response.status}).`);
      }

      const config = (await response.json()) as MapsConfigResponse;
      if (config.mapId) {
        this.mapId.set(config.mapId);
      }

      const apiKey = (config.apiKey ?? '').trim();
      if (!apiKey) {
        this.status.set('missing_key');
        this.errorMessage.set(
          'Brak aktywnego klucza GOOGLE_MAPS_API_KEY w środowisku serwera. Wyświetlono alternatywną mapę topologii SVG.'
        );
        this.loadPromise = null;
        return false;
      }

      this.installDynamicBootstrapLoader({
        key: apiKey,
        v: 'weekly',
        language: config.language ?? 'pl',
        region: config.region ?? 'PL',
      });

      await Promise.all([
        google.maps.importLibrary('maps'),
        google.maps.importLibrary('marker'),
      ]);

      this.status.set('ready');
      return true;
    } catch (err: unknown) {
      const msg =
        err instanceof Error
          ? err.message
          : 'Nie udało się zainicjować Google Maps JavaScript API.';
      this.status.set('error');
      this.errorMessage.set(msg);
      this.loadPromise = null;
      return false;
    }
  }

  private installDynamicBootstrapLoader(params: {
    key: string;
    v: string;
    language: string;
    region: string;
  }): void {
    const win = window as unknown as { google?: GoogleMapsGlobal };
    const existingGoogle = win.google ?? {};
    win.google = existingGoogle;
    const mapsNs = existingGoogle.maps ?? {};
    existingGoogle.maps = mapsNs;

    if (typeof mapsNs.importLibrary === 'function') {
      return;
    }

    let bootstrapPromise: Promise<void> | null = null;
    const requestedLibraries = new Set<string>();
    const searchParams = new URLSearchParams();

    const loadScriptOnce = (): Promise<void> => {
      if (bootstrapPromise) {
        return bootstrapPromise;
      }

      bootstrapPromise = new Promise<void>((resolve, reject) => {
        const script = document.createElement('script');
        searchParams.set('libraries', [...requestedLibraries].join(','));
        searchParams.set('key', params.key);
        searchParams.set('v', params.v);
        searchParams.set('language', params.language);
        searchParams.set('region', params.region);
        searchParams.set('callback', 'google.maps.__ib__');

        script.src = `https://maps.googleapis.com/maps/api/js?${searchParams.toString()}`;
        script.async = true;

        mapsNs.__ib__ = () => resolve();
        script.onerror = () => {
          bootstrapPromise = null;
          reject(new Error('Nie udało się załadować skryptu Google Maps JavaScript API.'));
        };

        const nonceEl = document.querySelector('script[nonce]') as HTMLScriptElement | null;
        if (nonceEl?.nonce) {
          script.nonce = nonceEl.nonce;
        }
        document.head.appendChild(script);
      });

      return bootstrapPromise;
    };

    mapsNs.importLibrary = (libName: string): Promise<unknown> => {
      requestedLibraries.add(libName);
      return loadScriptOnce().then(() => {
        const currentImport = win.google?.maps?.importLibrary;
        if (typeof currentImport !== 'function') {
          throw new Error('Google Maps importLibrary nie zostało zarejestrowane.');
        }
        return currentImport(libName);
      });
    };
  }
}

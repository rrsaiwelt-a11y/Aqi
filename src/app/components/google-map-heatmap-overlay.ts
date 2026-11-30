import { PomeraniaHeatmapField } from '../core/zero-trust-engine';

export interface PollutionHeatmapOverlayHandle {
  updateField(field: PomeraniaHeatmapField, visible: boolean): void;
  destroy(): void;
}

interface ColorStop {
  stop: number;
  r: number;
  g: number;
  b: number;
}

const HEATMAP_STOPS: readonly ColorStop[] = [
  { stop: 0.0, r: 5, g: 150, b: 105 },   // #059669 Emerald (Bardzo dobry)
  { stop: 0.25, r: 22, g: 163, b: 74 },   // #16a34a Green (Dobry)
  { stop: 0.5, r: 217, g: 119, b: 6 },    // #d97706 Amber (Umiarkowany)
  { stop: 0.75, r: 234, g: 88, b: 12 },   // #ea580c Orange (Dostateczny)
  { stop: 1.0, r: 220, g: 38, b: 38 },    // #dc2626 Crimson (Zły / Krytyczny)
];

function buildColorPaletteLut(): Uint8ClampedArray {
  const lut = new Uint8ClampedArray(256 * 4);
  for (let i = 0; i < 256; i++) {
    const t = i / 255;
    let lower = HEATMAP_STOPS[0];
    let upper = HEATMAP_STOPS[HEATMAP_STOPS.length - 1];
    for (let s = 0; s < HEATMAP_STOPS.length - 1; s++) {
      if (t >= HEATMAP_STOPS[s].stop && t <= HEATMAP_STOPS[s + 1].stop) {
        lower = HEATMAP_STOPS[s];
        upper = HEATMAP_STOPS[s + 1];
        break;
      }
    }
    const span = Math.max(0.0001, upper.stop - lower.stop);
    const localT = (t - lower.stop) / span;
    const idx = i * 4;
    lut[idx] = Math.round(lower.r + (upper.r - lower.r) * localT);
    lut[idx + 1] = Math.round(lower.g + (upper.g - lower.g) * localT);
    lut[idx + 2] = Math.round(lower.b + (upper.b - lower.b) * localT);
    // Smooth perceptual alpha ramp so clean coastal background stays readable
    lut[idx + 3] = i < 10 ? 0 : Math.min(205, Math.round(Math.pow(t, 0.85) * 205));
  }
  return lut;
}

const COLOR_LUT = buildColorPaletteLut();

/**
 * Creates a custom Google Maps `OverlayView` rendering a real-time 2D HTML5 Canvas
 * pollution heatmap across Pomerania without deprecated `google.maps.visualization`
 * or WebGL2-only failures in headless environments.
 *
 * Defined inside a factory so SSR (`node` runtime without `window.google`) never
 * evaluates `extends google.maps.OverlayView` at module import time.
 */
export function createPollutionHeatmapOverlay(
  map: google.maps.Map
): PollutionHeatmapOverlayHandle | null {
  if (typeof google === 'undefined' || !google.maps?.OverlayView) {
    return null;
  }

  class CanvasPollutionHeatmapOverlay extends google.maps.OverlayView {
    private canvas: HTMLCanvasElement | null = null;
    private bufferCanvas: HTMLCanvasElement | null = null;
    private currentField: PomeraniaHeatmapField | null = null;
    private isVisible = true;
    private boundsListener: google.maps.MapsEventListener | null = null;

    constructor(targetMap: google.maps.Map) {
      super();
      this.setMap(targetMap);
      this.boundsListener = targetMap.addListener('idle', () => {
        this.draw();
      });
    }

    override onAdd(): void {
      if (this.canvas) return;
      const canvas = document.createElement('canvas');
      canvas.setAttribute('data-testid', 'google-map-heatmap-canvas');
      canvas.style.position = 'absolute';
      canvas.style.pointerEvents = 'none';
      canvas.style.top = '0';
      canvas.style.left = '0';
      this.canvas = canvas;
      this.bufferCanvas = document.createElement('canvas');

      const panes = this.getPanes();
      panes?.overlayLayer.appendChild(canvas);
    }

    override draw(): void {
      const canvas = this.canvas;
      const buffer = this.bufferCanvas;
      const projection = this.getProjection();
      const targetMap = this.getMap() as google.maps.Map | null;

      if (!canvas || !buffer || !projection || !targetMap) {
        return;
      }

      if (!this.isVisible || !this.currentField || this.currentField.points.length === 0) {
        canvas.style.display = 'none';
        return;
      }

      const mapDiv = targetMap.getDiv();
      const width = mapDiv.clientWidth || 720;
      const height = mapDiv.clientHeight || 400;
      if (width <= 0 || height <= 0) {
        return;
      }

      canvas.style.display = 'block';
      const bounds = targetMap.getBounds();
      if (!bounds) {
        return;
      }

      const topRight = projection.fromLatLngToDivPixel(bounds.getNorthEast());
      const bottomLeft = projection.fromLatLngToDivPixel(bounds.getSouthWest());
      if (!topRight || !bottomLeft) {
        return;
      }

      const leftPx = Math.round(bottomLeft.x);
      const topPx = Math.round(topRight.y);

      canvas.style.left = `${leftPx}px`;
      canvas.style.top = `${topPx}px`;
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;

      if (canvas.width !== width || canvas.height !== height) {
        canvas.width = width;
        canvas.height = height;
      }
      if (buffer.width !== width || buffer.height !== height) {
        buffer.width = width;
        buffer.height = height;
      }

      const bCtx = buffer.getContext('2d', { willReadFrequently: true });
      const ctx = canvas.getContext('2d');
      if (!bCtx || !ctx) {
        return;
      }

      bCtx.clearRect(0, 0, width, height);
      ctx.clearRect(0, 0, width, height);

      const zoom = targetMap.getZoom() ?? 9;
      const zoomScale = Math.max(0.55, Math.min(2.4, Math.pow(1.22, zoom - 9)));

      // Draw grayscale intensity kernels onto offscreen buffer
      for (const pt of this.currentField.points) {
        const divPt = projection.fromLatLngToDivPixel(
          new google.maps.LatLng(pt.lat, pt.lon)
        );
        if (!divPt) continue;

        const x = divPt.x - leftPx;
        const y = divPt.y - topPx;
        const baseRadius = pt.isRegionalAggregate ? 72 : 52;
        const radius = Math.round(baseRadius * zoomScale);

        if (x + radius < 0 || x - radius > width || y + radius < 0 || y - radius > height) {
          continue;
        }

        const alpha = Math.max(0.16, Math.min(0.92, pt.normalizedIntensity * (pt.isRegionalAggregate ? 0.58 : 0.88)));
        const grad = bCtx.createRadialGradient(x, y, 2, x, y, radius);
        grad.addColorStop(0, `rgba(0, 0, 0, ${alpha.toFixed(3)})`);
        grad.addColorStop(0.55, `rgba(0, 0, 0, ${(alpha * 0.48).toFixed(3)})`);
        grad.addColorStop(1, 'rgba(0, 0, 0, 0)');

        bCtx.fillStyle = grad;
        bCtx.beginPath();
        bCtx.arc(x, y, radius, 0, Math.PI * 2);
        bCtx.fill();
      }

      // Colorize alpha field using perceptual air-quality palette LUT
      const imgData = bCtx.getImageData(0, 0, width, height);
      const data = imgData.data;
      for (let i = 0; i < data.length; i += 4) {
        const alphaVal = data[i + 3];
        if (alphaVal === 0) continue;
        const lutOffset = alphaVal * 4;
        data[i] = COLOR_LUT[lutOffset];
        data[i + 1] = COLOR_LUT[lutOffset + 1];
        data[i + 2] = COLOR_LUT[lutOffset + 2];
        data[i + 3] = COLOR_LUT[lutOffset + 3];
      }

      ctx.putImageData(imgData, 0, 0);
    }

    override onRemove(): void {
      if (this.boundsListener) {
        google.maps.event.removeListener(this.boundsListener);
        this.boundsListener = null;
      }
      if (this.canvas && this.canvas.parentNode) {
        this.canvas.parentNode.removeChild(this.canvas);
      }
      this.canvas = null;
      this.bufferCanvas = null;
    }

    updateField(field: PomeraniaHeatmapField, visible: boolean): void {
      this.currentField = field;
      this.isVisible = visible;
      this.draw();
    }

    destroy(): void {
      this.setMap(null);
    }
  }

  return new CanvasPollutionHeatmapOverlay(map);
}

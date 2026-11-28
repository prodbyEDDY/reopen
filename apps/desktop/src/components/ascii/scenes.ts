import type { AsciiScene, SceneFrame } from './AsciiField';

// ---------------------------------------------------------------- noise helpers

function hash2(x: number, y: number): number {
  let h = Math.imul(x | 0, 374761393) + Math.imul(y | 0, 668265263);
  h = Math.imul(h ^ (h >>> 13), 1274126177);
  return ((h ^ (h >>> 16)) >>> 0) / 4294967295;
}

function hash3(x: number, y: number, z: number): number {
  return hash2(x + Math.imul(z | 0, 1442695041), y ^ Math.imul(z | 0, 2246822519));
}

const smooth = (t: number) => t * t * (3 - 2 * t);
const lerp = (a: number, b: number, t: number) => a + (b - a) * t;
export const clamp01 = (v: number) => (v < 0 ? 0 : v > 1 ? 1 : v);

export function noise2(x: number, y: number): number {
  const xi = Math.floor(x);
  const yi = Math.floor(y);
  const xf = smooth(x - xi);
  const yf = smooth(y - yi);
  const a = hash2(xi, yi);
  const b = hash2(xi + 1, yi);
  const c = hash2(xi, yi + 1);
  const d = hash2(xi + 1, yi + 1);
  return lerp(lerp(a, b, xf), lerp(c, d, xf), yf);
}

export function noise3(x: number, y: number, z: number): number {
  const xi = Math.floor(x);
  const yi = Math.floor(y);
  const zi = Math.floor(z);
  const xf = smooth(x - xi);
  const yf = smooth(y - yi);
  const zf = smooth(z - zi);
  const n = (dx: number, dy: number, dz: number) => hash3(xi + dx, yi + dy, zi + dz);
  const x00 = lerp(n(0, 0, 0), n(1, 0, 0), xf);
  const x10 = lerp(n(0, 1, 0), n(1, 1, 0), xf);
  const x01 = lerp(n(0, 0, 1), n(1, 0, 1), xf);
  const x11 = lerp(n(0, 1, 1), n(1, 1, 1), xf);
  return lerp(lerp(x00, x10, yf), lerp(x01, x11, yf), zf);
}

export function fbm2(x: number, y: number): number {
  return noise2(x, y) * 0.55 + noise2(x * 2.03, y * 2.03) * 0.3 + noise2(x * 4.1, y * 4.1) * 0.15;
}

function fbm3(x: number, y: number, z: number): number {
  return noise3(x, y, z) * 0.6 + noise3(x * 2.1, y * 2.1, z * 2.1) * 0.28 + noise3(x * 4.3, y * 4.3, z * 4.3) * 0.12;
}

/** Runs `fn` once per frame (scenes are called per cell). */
function perFrame(fn: (f: SceneFrame, dt: number) => void) {
  let lastT = -1;
  return (f: SceneFrame) => {
    if (f.t !== lastT) {
      const dt = lastT < 0 ? 0 : Math.min(0.1, Math.max(0, f.t - lastT));
      lastT = f.t;
      fn(f, dt);
    }
  };
}

// ---------------------------------------------------------------- signal (Home bypass hero)

export interface SignalScene extends AsciiScene {
  setOn: (on: boolean) => void;
}

/**
 * Bypass hero background. Off: sparse, slowly drifting dust. On: concentric signal rings
 * radiating from the anchor (the power button) over a flowing field. Morphs smoothly.
 * Palette: 0 = neutral, 1 = accent.
 */
export function createSignalScene(opts: { cx: number; cy: number; on: boolean }): SignalScene {
  let target = opts.on ? 1 : 0;
  let m = target;
  const tick = perFrame((_f, dt) => {
    const k = Math.min(1, dt * 2.2);
    m += (target - m) * k;
  });
  const scene = ((x: number, y: number, f: SceneFrame): [number, number] => {
    tick(f);
    const dx = (x - opts.cx) * f.aspect;
    const dy = y - opts.cy;
    const d = Math.sqrt(dx * dx + dy * dy);
    const t = f.t;

    // Off: dust
    const dust = fbm2(x * 7 + t * 0.06, y * 3.2 - t * 0.03);
    const off = clamp01((dust - 0.56) * 2.4) * 0.55 * (1 - clamp01(d * 0.5));

    // On: rings + flow
    const rings = Math.sin(d * 20 - t * 3.4) * 0.5 + 0.5;
    const env = Math.exp(-d * 1.7);
    const flow = fbm2(x * 4 - t * 0.35, y * 2.4 + Math.sin(t * 0.4 + x * 3) * 0.3);
    let on = rings * env * 0.85 + clamp01(flow - 0.35) * 0.55 * (1 - clamp01(d * 0.45));
    if (f.pointer.active) {
      const px = (x - f.pointer.x) * f.aspect;
      const py = y - f.pointer.y;
      on += Math.exp(-(px * px + py * py) * 40) * 0.6;
    }
    const v = lerp(off, on * 0.95, m);
    const accent = m > 0.5 && rings * env > 0.32 ? 1 : 0;
    return [v, accent];
  }) as SignalScene;
  scene.setOn = (on: boolean) => {
    target = on ? 1 : 0;
  };
  return scene;
}

// ---------------------------------------------------------------- globe (VPN)

/**
 * Rotating ASCII globe with land masses, graticule and soft rim light.
 * Palette: 0 = sea/grid, 1 = land (accent).
 */
export function createGlobeScene(opts: { cx?: number; cy?: number; r?: number; speed?: number } = {}): AsciiScene {
  const cx = opts.cx ?? 0.5;
  const cy = opts.cy ?? 0.5;
  const r = opts.r ?? 0.42;
  const speed = opts.speed ?? 0.35;
  // light direction (view space), upper-left-front
  const L = [-0.55, -0.55, 0.63];
  return (x, y, f) => {
    const nx = ((x - cx) * f.aspect) / r;
    const ny = (y - cy) / r;
    const d2 = nx * nx + ny * ny;
    if (d2 > 1) {
      const halo = Math.exp(-(Math.sqrt(d2) - 1) * 14) * 0.32;
      return [halo, 0];
    }
    const nz = Math.sqrt(1 - d2);
    const rot = f.t * speed;
    const lon = Math.atan2(nx, nz) + rot;
    const lat = Math.asin(-ny);
    const cl = Math.cos(lat);
    const sx = cl * Math.cos(lon);
    const sy = Math.sin(lat);
    const sz = cl * Math.sin(lon);
    const land = fbm3(sx * 1.7 + 7.1, sy * 1.7 + 3.3, sz * 1.7 + 1.7) > 0.57;
    const shade = Math.max(0, nx * L[0] + ny * L[1] + nz * L[2]);
    const step = Math.PI / 6;
    const gLat = Math.abs(((lat / step) % 1 + 1) % 1 - 0.5);
    const gLon = Math.abs(((lon / step) % 1 + 1) % 1 - 0.5);
    const grid = Math.max(clamp01((gLat - 0.43) * 14), clamp01((gLon - 0.43) * 14)) * 0.5;
    const rim = Math.pow(1 - nz, 3) * 0.35;
    if (land) return [0.42 + shade * 0.58, 1];
    return [0.2 + shade * 0.38 + grid * 0.45 + rim, 0];
  };
}

// ---------------------------------------------------------------- radar (Scan)

/**
 * Radar sweep with rings and blips that light up as the beam passes.
 * Palette: 0 = neutral, 1 = accent (beam head + blips).
 */
export function createRadarScene(opts: { cx?: number; cy?: number; r?: number; speed?: number } = {}): AsciiScene {
  const cx = opts.cx ?? 0.5;
  const cy = opts.cy ?? 0.5;
  const R = opts.r ?? 0.46;
  const speed = opts.speed ?? 1.7;
  const TAU = Math.PI * 2;
  return (x, y, f) => {
    const dx = ((x - cx) * f.aspect) / R;
    const dy = (y - cy) / R;
    const d = Math.sqrt(dx * dx + dy * dy);
    if (d > 1.04) return 0;
    const a = Math.atan2(dy, dx);
    const sweep = (f.t * speed) % TAU;
    const delta = (((sweep - a) % TAU) + TAU) % TAU;
    const trail = Math.exp(-delta * 1.9) * (1 - d * 0.25);
    const ringPos = (d * 3) % 1;
    const ring = ringPos < 0.08 || ringPos > 0.92 ? 0.42 : 0;
    const edge = d > 0.94 ? 0.6 : 0;
    const cross = Math.abs(dy) < 0.5 / f.rows || Math.abs(dx) < (0.5 / f.cols) * f.aspect / R ? 0.22 : 0;
    const bg = 0.12;
    const cell = hash2(Math.floor(x * f.cols), Math.floor(y * f.rows));
    let blip = 0;
    if (cell > 0.986 && d < 0.95) blip = Math.exp(-delta * 0.7);
    const v = Math.max(trail * 0.95, ring, edge, cross, blip, bg);
    return [v, blip > 0.25 || delta < 0.12 ? 1 : 0];
  };
}

// ---------------------------------------------------------------- word mark (Help hero, first run)

/**
 * Renders `text` as ASCII with a staggered reveal, diagonal shimmer and drifting dust behind.
 * Palette: 0 = dust, 1 = letters.
 */
export function createWordScene(text: string, opts: { weight?: number; scale?: number } = {}): AsciiScene {
  let mask: Float32Array | null = null;
  let mCols = 0;
  let mRows = 0;
  const build = (f: SceneFrame) => {
    if (mask && mCols === f.cols && mRows === f.rows) return;
    mCols = f.cols;
    mRows = f.rows;
    mask = new Float32Array(mCols * mRows);
    if (typeof document === 'undefined') return;
    // Offscreen canvas with the same geometry as the cell grid (cells are taller than wide),
    // so letters keep their real proportions once sampled into cells.
    const cw = 6;
    const ch = cw / Math.max(0.2, f.cellAspect);
    const pw = Math.ceil(mCols * cw);
    const ph = Math.ceil(mRows * ch);
    const cv = document.createElement('canvas');
    cv.width = pw;
    cv.height = ph;
    const g = cv.getContext('2d', { willReadFrequently: true });
    if (!g) return;
    const weight = opts.weight ?? 700;
    let fontPx = Math.floor(ph * (opts.scale ?? 0.78));
    g.font = `${weight} ${fontPx}px Inter, "Segoe UI", sans-serif`;
    const w = g.measureText(text).width;
    if (w > pw * 0.94) {
      fontPx = Math.floor((fontPx * pw * 0.94) / w);
      g.font = `${weight} ${fontPx}px Inter, "Segoe UI", sans-serif`;
    }
    g.fillStyle = '#fff';
    g.textAlign = 'center';
    g.textBaseline = 'middle';
    g.fillText(text, pw / 2, ph / 2 + fontPx * 0.04);
    const img = g.getImageData(0, 0, pw, ph).data;
    const S = 3;
    for (let r = 0; r < mRows; r++) {
      for (let c = 0; c < mCols; c++) {
        let sum = 0;
        for (let sy = 0; sy < S; sy++) {
          for (let sx = 0; sx < S; sx++) {
            const px = Math.min(pw - 1, Math.floor((c + (sx + 0.5) / S) * cw));
            const py = Math.min(ph - 1, Math.floor((r + (sy + 0.5) / S) * ch));
            sum += img[(py * pw + px) * 4 + 3];
          }
        }
        mask[r * mCols + c] = sum / (S * S * 255);
      }
    }
  };
  return (x, y, f) => {
    build(f);
    const c = Math.min(mCols - 1, Math.floor(x * mCols));
    const r = Math.min(mRows - 1, Math.floor(y * mRows));
    const mv = mask ? mask[r * mCols + c] : 0;
    const dust = clamp01((fbm2(x * 9 + f.t * 0.08, y * 4 - f.t * 0.05) - 0.6) * 2) * 0.35;
    if (mv < 0.05) return [dust, 0];
    const order = hash2(c, r) * 0.6 + x * 0.7;
    const reveal = clamp01((f.t * 1.1 - order) * 3);
    const band = Math.sin((x * 2.2 - y * 0.8) * 3.2 - f.t * 1.4);
    const shimmer = band > 0.86 ? 0.35 : 0;
    const flicker = hash2(c + Math.floor(f.t * 12), r) > 0.992 ? -0.6 : 0;
    const v = clamp01(mv * (0.9 + shimmer) + flicker) * reveal;
    return [Math.max(v, dust), 1];
  };
}

// ---------------------------------------------------------------- calm flow (cards, empty states)

/** Soft domain-warped flow, good as a quiet background texture. Palette: 0 only. */
export function createFlowScene(opts: { intensity?: number; speed?: number; scale?: number } = {}): AsciiScene {
  const k = opts.intensity ?? 0.6;
  const sp = opts.speed ?? 0.25;
  const sc = opts.scale ?? 3;
  return (x, y, f) => {
    const wx = fbm2(x * sc + f.t * sp, y * sc);
    const wy = fbm2(x * sc - 3.1, y * sc + f.t * sp * 0.7);
    const v = fbm2(x * sc * 1.6 + wx * 1.4, y * sc * 1.6 + wy * 1.4);
    return clamp01((v - 0.42) * 2.2) * k;
  };
}

// ---------------------------------------------------------------- shield (VPN empty state)

/** Pulsing shield outline with scanning lines inside. Palette: 0 = neutral, 1 = accent. */
export function createShieldScene(): AsciiScene {
  const inside = (x: number, y: number) => {
    // shield shape in [-1,1] coords: flat top, curved sides converging to a point
    if (y < -0.85 || y > 1) return -1;
    const halfW = y < 0.1 ? 0.78 : 0.78 * Math.sqrt(Math.max(0, 1 - ((y - 0.1) / 0.9) ** 2));
    return halfW - Math.abs(x);
  };
  return (x, y, f) => {
    const sx = (x - 0.5) * 2 * f.aspect * 0.9;
    const sy = (y - 0.5) * 2.1;
    const s = inside(sx, sy);
    if (s < -0.05) {
      const dust = clamp01((fbm2(x * 8 + f.t * 0.05, y * 5) - 0.62) * 2) * 0.3;
      return [dust, 0];
    }
    const edge = s < 0.07 ? 1 : 0;
    const pulse = 0.5 + 0.5 * Math.sin(f.t * 2);
    const scan = Math.sin(sy * 9 - f.t * 3) > 0.92 ? 0.5 : 0;
    const fill = fbm2(x * 6, y * 6 + f.t * 0.2) * 0.35;
    if (edge) return [0.75 + pulse * 0.25, 1];
    return [fill + scan, scan > 0 ? 1 : 0];
  };
}

import React, { useEffect, useRef } from 'react';

/**
 * Generic ASCII renderer (Section 8.2): a scene function returns brightness 0..1 for every
 * character cell; the field maps it to a glyph ramp with 8×8 Bayer ordered dithering.
 *
 * - Fills its parent (ResizeObserver), DPR-aware, ≤30 fps.
 * - Pauses when the document is hidden or the canvas is off-screen.
 * - `prefers-reduced-motion`: renders a single still frame.
 * - Optional pointer interaction: scenes receive the pointer position in 0..1 coords.
 */

export const BAYER_8 = [
  [0, 32, 8, 40, 2, 34, 10, 42],
  [48, 16, 56, 24, 50, 18, 58, 26],
  [12, 44, 4, 36, 14, 46, 6, 38],
  [60, 28, 52, 20, 62, 30, 54, 22],
  [3, 35, 11, 43, 1, 33, 9, 41],
  [51, 19, 59, 27, 49, 17, 57, 25],
  [15, 47, 7, 39, 13, 45, 5, 37],
  [63, 31, 55, 23, 61, 29, 53, 21],
];

export const RAMP_DEFAULT = ' .·:-=+*#%@';

export interface SceneFrame {
  /** seconds since mount (frozen when reduced motion) */
  t: number;
  cols: number;
  rows: number;
  /** cell width / cell height — scenes use it to keep circles round */
  cellAspect: number;
  /** canvas width / height */
  aspect: number;
  pointer: { x: number; y: number; active: boolean };
}

/**
 * Returns brightness 0..1, or [brightness, paletteIndex] to pick a color from `palette`.
 * x, y are cell centers in 0..1.
 */
export type AsciiScene = (x: number, y: number, f: SceneFrame) => number | [number, number];

export interface AsciiFieldProps {
  scene: AsciiScene;
  /** Colors indexed by the scene's palette index; index 0 is the default. */
  palette?: string[];
  ramp?: string;
  fontSize?: number;
  /** line height multiplier of fontSize */
  lineHeight?: number;
  fps?: number;
  dither?: number;
  interactive?: boolean;
  /** Freeze time at this value (seconds) — for still illustrations. */
  stillAt?: number;
  className?: string;
  style?: React.CSSProperties;
  ariaLabel?: string;
}

const ALPHA_BUCKETS = 6;

function prefersReducedMotion(): boolean {
  try {
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  } catch {
    return false;
  }
}

export const AsciiField: React.FC<AsciiFieldProps> = ({
  scene,
  palette = ['#F7F8F8'],
  ramp = RAMP_DEFAULT,
  fontSize = 11,
  lineHeight = 1.35,
  fps = 30,
  dither = 0.22,
  interactive = false,
  stillAt,
  className,
  style,
  ariaLabel,
}) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const sceneRef = useRef(scene);
  const paletteRef = useRef(palette);
  sceneRef.current = scene;
  paletteRef.current = palette;

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    let ctx: CanvasRenderingContext2D | null = null;
    try {
      ctx = canvas.getContext('2d');
    } catch {
      return;
    }
    if (!ctx) return;
    const c2d = ctx;

    const reduced = prefersReducedMotion();
    const frameMs = 1000 / Math.min(30, Math.max(1, fps));
    const pointer = { x: 0.5, y: 0.5, active: false };
    let width = 0;
    let height = 0;
    let cols = 0;
    let rows = 0;
    let cellW = 0;
    let cellH = fontSize * lineHeight;
    let raf = 0;
    let last = 0;
    let visible = true;
    let onScreen = true;
    let disposed = false;
    const start = performance.now();

    const measure = () => {
      // Layout size (unaffected by CSS transforms used for hover/press animations).
      const host = canvas.parentElement ?? canvas;
      width = Math.max(1, Math.round(host.clientWidth));
      height = Math.max(1, Math.round(host.clientHeight));
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      c2d.setTransform(dpr, 0, 0, dpr, 0, 0);
      c2d.font = `${fontSize}px "JetBrains Mono", ui-monospace, monospace`;
      c2d.textBaseline = 'top';
      cellW = Math.max(4, c2d.measureText('M').width || fontSize * 0.6);
      cellH = fontSize * lineHeight;
      cols = Math.max(1, Math.floor(width / cellW));
      rows = Math.max(1, Math.floor(height / cellH));
    };

    // Reused buckets: per palette color × alpha bucket -> list of (glyph, x, y)
    const draw = (now: number) => {
      const t = stillAt ?? (reduced ? 1.6 : (now - start) / 1000);
      const f: SceneFrame = {
        t,
        cols,
        rows,
        cellAspect: cellW / cellH,
        aspect: width / height,
        pointer,
      };
      c2d.clearRect(0, 0, width, height);
      const pal = paletteRef.current;
      const sc = sceneRef.current;
      const rampLen = ramp.length;
      const offX = (width - cols * cellW) / 2;
      const offY = (height - rows * cellH) / 2;
      const buckets: Array<Array<Array<[string, number, number]>>> = pal.map(() =>
        Array.from({ length: ALPHA_BUCKETS }, () => []),
      );
      for (let r = 0; r < rows; r++) {
        const y = (r + 0.5) / rows;
        const brow = BAYER_8[r & 7];
        for (let c = 0; c < cols; c++) {
          const x = (c + 0.5) / cols;
          const out = sc(x, y, f);
          let v: number;
          let pi = 0;
          if (typeof out === 'number') v = out;
          else {
            v = out[0];
            pi = out[1] | 0;
          }
          if (!(v > 0.015)) continue;
          const th = (brow[c & 7] + 0.5) / 64 - 0.5;
          const dv = Math.min(1, Math.max(0, v + th * dither));
          const gi = Math.min(rampLen - 1, Math.floor(dv * (rampLen - 0.001)));
          if (gi <= 0) continue;
          const glyph = ramp[gi];
          if (glyph === ' ') continue;
          const ai = Math.min(ALPHA_BUCKETS - 1, Math.floor(Math.min(1, v) * ALPHA_BUCKETS));
          const bucket = buckets[Math.min(pi, pal.length - 1)];
          bucket[ai].push([glyph, offX + c * cellW, offY + r * cellH]);
        }
      }
      for (let p = 0; p < pal.length; p++) {
        c2d.fillStyle = pal[p];
        for (let a = 0; a < ALPHA_BUCKETS; a++) {
          const list = buckets[p][a];
          if (!list.length) continue;
          c2d.globalAlpha = 0.28 + (0.72 * (a + 1)) / ALPHA_BUCKETS;
          for (const [g, gx, gy] of list) c2d.fillText(g, gx, gy);
        }
      }
      c2d.globalAlpha = 1;
    };

    const loop = (now: number) => {
      if (disposed) return;
      raf = requestAnimationFrame(loop);
      if (!visible || !onScreen) return;
      if (now - last < frameMs) return;
      last = now;
      draw(now);
    };

    measure();
    draw(performance.now());
    const still = reduced || stillAt !== undefined;
    if (!still) raf = requestAnimationFrame(loop);

    const ro =
      typeof ResizeObserver !== 'undefined'
        ? new ResizeObserver(() => {
            measure();
            draw(performance.now());
          })
        : null;
    if (ro && canvas.parentElement) ro.observe(canvas.parentElement);

    const io =
      typeof IntersectionObserver !== 'undefined'
        ? new IntersectionObserver((entries) => {
            onScreen = entries.some((e) => e.isIntersecting);
          })
        : null;
    io?.observe(canvas);

    const onVis = () => {
      visible = document.visibilityState !== 'hidden';
    };
    document.addEventListener('visibilitychange', onVis);

    const onMove = (e: PointerEvent) => {
      const rect = canvas.getBoundingClientRect();
      pointer.x = (e.clientX - rect.left) / Math.max(1, rect.width);
      pointer.y = (e.clientY - rect.top) / Math.max(1, rect.height);
      // (rect is in transformed space; ratios stay correct under uniform scale)
      pointer.active = pointer.x >= -0.1 && pointer.x <= 1.1 && pointer.y >= -0.1 && pointer.y <= 1.1;
    };
    const onLeave = () => {
      pointer.active = false;
    };
    if (interactive && !still) {
      window.addEventListener('pointermove', onMove, { passive: true });
      document.addEventListener('pointerleave', onLeave);
    }

    return () => {
      disposed = true;
      cancelAnimationFrame(raf);
      ro?.disconnect();
      io?.disconnect();
      document.removeEventListener('visibilitychange', onVis);
      window.removeEventListener('pointermove', onMove);
      document.removeEventListener('pointerleave', onLeave);
    };
  }, [fontSize, lineHeight, fps, dither, ramp, interactive, stillAt]);

  return (
    <canvas
      ref={canvasRef}
      className={className}
      role={ariaLabel ? 'img' : undefined}
      aria-label={ariaLabel}
      aria-hidden={ariaLabel ? undefined : true}
      style={{ position: 'absolute', inset: 0, pointerEvents: 'none', ...style }}
    />
  );
};

export default AsciiField;

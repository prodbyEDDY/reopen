import React, { useEffect, useRef } from 'react';

// 8x8 Bayer ordered dithering matrix (Section 8.2)
const BAYER_8 = [
  [0, 32, 8, 40, 2, 34, 10, 42],
  [48, 16, 56, 24, 50, 18, 58, 26],
  [12, 44, 4, 36, 14, 46, 6, 38],
  [60, 28, 52, 20, 62, 30, 54, 22],
  [3, 35, 11, 43, 1, 33, 9, 41],
  [51, 19, 59, 27, 49, 17, 57, 25],
  [15, 47, 7, 39, 13, 45, 5, 37],
  [63, 31, 55, 23, 61, 29, 53, 21],
];

const RAMP = ' .:-=+*#%@';

function hash2d(x: number, y: number): number {
  const n = Math.sin(x * 127.1 + y * 311.7) * 43758.5453123;
  return n - Math.floor(n);
}

export type AsciiMode = 'panel-off' | 'panel-on' | 'panel-paused' | 'scan' | 'shield' | 'settled';

interface AsciiCanvasProps {
  mode: AsciiMode;
  width: number;
  height: number;
  /** 0..1 for scan mode */
  progress?: number;
  className?: string;
  style?: React.CSSProperties;
}

export const AsciiCanvas: React.FC<AsciiCanvasProps> = ({
  mode,
  width,
  height,
  progress = 0,
  className,
  style,
}) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const morphRef = useRef<number>(mode === 'panel-on' ? 1 : 0);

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

    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const reducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    const targetMorph = mode === 'panel-on' ? 1 : 0;
    const cellW = mode === 'scan' ? 11 : 10.5;
    const cellH = mode === 'scan' ? 16 : 15;
    const cols = Math.floor((width - 12) / cellW);
    const rows = Math.floor((height - 10) / cellH);

    let rafId = 0;
    let lastDraw = 0;
    const frameInterval = 1000 / 24; // Strictly <= 30fps (Section 8.2)
    let cancelled = false;

    const drawFrame = (now: number) => {
      if (cancelled) return;
      ctx.clearRect(0, 0, width, height);
      ctx.font = '10px "JetBrains Mono", monospace';
      ctx.textBaseline = 'top';

      // Smooth ~600ms morph between off and on
      const dt = lastDraw ? Math.min(now - lastDraw, 80) : 16;
      if (reducedMotion) {
        morphRef.current = targetMorph;
      } else {
        const step = dt / 600;
        if (morphRef.current < targetMorph) morphRef.current = Math.min(1, morphRef.current + step);
        else if (morphRef.current > targetMorph) morphRef.current = Math.max(0, morphRef.current - step);
      }

      const phase = reducedMotion ? 0 : (now / 1000) * 0.7;
      const m = morphRef.current;

      if (mode === 'scan') {
        const fillW = Math.round(width * Math.max(0, Math.min(1, progress)));
        ctx.fillStyle = '#2EA043';
        ctx.fillRect(0, 0, fillW, height);
        if (fillW > 2 && fillW < width) {
          ctx.fillStyle = 'rgba(126, 231, 135, 0.72)';
          ctx.fillRect(Math.max(0, fillW - 3), 0, 3, height);
        }

        for (let r = 0; r < rows; r++) {
          const rowNorm = Math.abs((r + 0.5) / rows - 0.5) * 2;
          const rowEnv = 1 - rowNorm * 0.22;
          for (let c = 0; c < cols; c++) {
            const u = (c + 0.5) / cols;
            const th = (BAYER_8[r & 7][c & 7] + 0.5) / 64;
            const x = 8 + c * cellW;
            const y = 7 + r * cellH;
            if (u <= progress) {
              const dist = progress - u;
              const pulse = 0.06 * Math.sin(phase * 3 + r * 0.9 + c * 0.35);
              const density = (0.38 + 0.62 * Math.exp(-dist * 3.0) + pulse) * rowEnv;
              const val = density + (th - 0.5) * 0.24;
              const idx = Math.max(1, Math.min(RAMP.length - 1, Math.floor(val * (RAMP.length - 0.5))));
              ctx.fillStyle = dist < 0.055 ? 'rgba(255, 255, 255, 0.72)' : 'rgba(4, 22, 8, 0.44)';
              ctx.fillText(RAMP[idx], x, y);
            } else {
              const h = hash2d(c * 1.73 + 5, r * 2.89 + 13);
              if (h > 0.54) {
                ctx.fillStyle = 'rgba(86, 211, 100, 0.18)';
                ctx.fillText(h > 0.82 ? ':' : '.', x, y);
              }
            }
          }
        }
      } else if (mode === 'shield') {
        for (let r = 0; r < rows; r++) {
          const ny = ((r + 0.5) / rows) * 2 - 1;
          for (let c = 0; c < cols; c++) {
            const nx = ((c + 0.5) / cols) * 2 - 1;
            const ax = Math.abs(nx);
            const topCurve = -0.82 + 0.1 * ax * ax;
            const halfW =
              ny < 0.05
                ? 0.72 - 0.04 * Math.max(0, ny + 0.82)
                : 0.68 * Math.pow(Math.max(0, 1 - Math.pow((ny - 0.05) / 0.82, 2)), 0.72);
            const insideY = ny >= topCurve && ny <= 0.87;
            const edgeDist = insideY
              ? Math.min(halfW - ax, ny - topCurve, 0.87 - ny)
              : -Math.hypot(Math.max(0, ax - halfW), Math.max(0, topCurve - ny, ny - 0.87));
            let d = 0;
            let accent = false;
            if (edgeDist >= 0) {
              const rim = Math.exp(-Math.pow(edgeDist / 0.14, 2));
              const body = 0.34 + 0.16 * (1 - ax) * (1 - Math.abs(ny));
              const spine = 0.24 * Math.exp(-Math.pow(ax / 0.08, 2)) * (ny > -0.55 && ny < 0.58 ? 1 : 0);
              d = Math.min(1, Math.max(rim * 0.96, body + spine));
              accent = rim > 0.52 || spine > 0.14;
            } else {
              d = 0.25 * Math.exp(-Math.pow(edgeDist / 0.16, 2));
            }
            const th = (BAYER_8[r & 7][c & 7] + 0.5) / 64;
            const val = d + (th - 0.5) * 0.22;
            if (val >= 0.16) {
              const idx = Math.max(1, Math.min(RAMP.length - 1, Math.floor(val * (RAMP.length - 0.5))));
              ctx.fillStyle = accent ? 'rgba(247, 248, 248, 0.26)' : 'rgba(247, 248, 248, 0.12)';
              ctx.fillText(RAMP[idx], 8 + c * cellW, 6 + r * cellH);
            }
          }
        }
      } else if (mode === 'settled') {
        for (let r = 0; r < rows; r++) {
          const rowEnv = 1 - Math.abs((r + 0.5) / rows - 0.5) * 1.1;
          for (let c = 0; c < cols; c++) {
            const u = (c + 0.5) / cols;
            const val =
              Math.sin(u * Math.PI) * rowEnv * (0.55 + 0.25 * Math.cos((u - 0.5) * Math.PI * 6)) +
              ((BAYER_8[r & 7][c & 7] + 0.5) / 64 - 0.5) * 0.22;
            if (val >= 0.14) {
              const idx = Math.max(1, Math.min(5, Math.floor(val * 6)));
              ctx.fillStyle = 'rgba(86, 211, 100, 0.32)';
              ctx.fillText(RAMP[idx], 8 + c * cellW, 5 + r * cellH);
            }
          }
        }
      } else {
        // panel-off / panel-on / panel-paused
        const bx = width * 0.2;
        const by = height * 0.56;
        const innerColor =
          mode === 'panel-paused' ? 'rgba(210, 153, 34, 0.14)' : 'rgba(63, 185, 80, 0.17)';
        for (let r = 0; r < rows; r++) {
          const py = (r + 0.5) * cellH;
          for (let c = 0; c < cols; c++) {
            const px = (c + 0.5) * cellW;
            const sx = Math.max(0, Math.abs(px - bx) - 54);
            const sy = Math.max(0, Math.abs(py - by) - 54);
            const sqDist = Math.hypot(sx, sy);
            if (sqDist < 4) continue;

            // Quiet text mask on right side & header
            let textMask = 1;
            if (px > width * 0.36 && py > height * 0.3 && py < height * 0.82) textMask = 0.1;
            if (py < 42) textMask *= 0.2;

            // Off field (sparse static noise)
            const noise = hash2d(c * 1.19 + 5, r * 1.43 + 9) * hash2d(c * 2.17 + 17, r * 0.93 + 3) * 1.6;

            // On field (concentric harmonic rectangular rings)
            const waveShift = Math.sin(phase) * 3;
            const ring1 = Math.exp(-Math.pow((sqDist - (24 + waveShift)) / 22, 2));
            const ring2 = 0.5 * Math.exp(-Math.pow((sqDist - (68 + waveShift * 1.2)) / 20, 2));
            const ring3 = 0.24 * Math.exp(-Math.pow((sqDist - 118) / 24, 2));
            const onField = Math.max(ring1, ring2, ring3);

            const field = (noise * (1 - m) + onField * m) * textMask;
            const th = (BAYER_8[r & 7][c & 7] + 0.5) / 64;
            const val = field + (th - 0.5) * 0.2;

            if (val >= 0.15) {
              const maxIdx = m > 0.3 ? RAMP.length - 1 : 4;
              const idx = Math.max(1, Math.min(maxIdx, Math.floor(val * (maxIdx + 0.5))));
              const isInner = m > 0.25 && ring1 > 0.34 && sqDist < 48;
              ctx.fillStyle = isInner ? innerColor : 'rgba(247, 248, 248, 0.085)';
              ctx.fillText(RAMP[idx], 8 + c * cellW, 6 + r * cellH);
            }
          }
        }
      }
    };

    const needsAnimation = () => {
      if (reducedMotion || document.hidden) return false;
      if (mode === 'scan') return true;
      if (mode === 'panel-on') return true;
      if (Math.abs(morphRef.current - targetMorph) > 0.01) return true;
      return false;
    };

    const loop = (now: number) => {
      if (cancelled) return;
      if (document.hidden) return;
      if (!lastDraw || now - lastDraw >= frameInterval) {
        drawFrame(now);
        lastDraw = now;
      }
      if (needsAnimation()) {
        rafId = requestAnimationFrame(loop);
      }
    };

    const onVisibility = () => {
      if (document.hidden) {
        if (rafId) cancelAnimationFrame(rafId);
        rafId = 0;
      } else {
        lastDraw = 0;
        drawFrame(performance.now());
        if (needsAnimation()) rafId = requestAnimationFrame(loop);
      }
    };

    drawFrame(performance.now());
    if (needsAnimation()) rafId = requestAnimationFrame(loop);
    document.addEventListener('visibilitychange', onVisibility);

    return () => {
      cancelled = true;
      if (rafId) cancelAnimationFrame(rafId);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [mode, width, height, progress]);

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      className={className}
      style={{
        width,
        height,
        display: 'block',
        pointerEvents: 'none',
        ...style,
      }}
    />
  );
};

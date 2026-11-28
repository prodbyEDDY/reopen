// Dev-only gallery of ASCII illustrations (not bundled into the app).
import { useState } from 'react';
import ReactDOM from 'react-dom/client';
import '@fontsource/inter/400.css';
import '@fontsource/inter/600.css';
import '@fontsource/jetbrains-mono/400.css';
import '@/styles/tokens.css';
import '@/styles/global.css';
import '@/styles/motion.css';
import { BypassArt, GlobeArt, RadarArt, ShieldArt } from '@/components/ascii/Art';

const box = (w: number, h: number): React.CSSProperties => ({
  position: 'relative',
  width: w,
  height: h,
  background: 'var(--bg-panel-hero)',
  borderRadius: 12,
  overflow: 'hidden',
});

function Gallery() {
  const [on, setOn] = useState(true);
  return (
    <div style={{ padding: 24, display: 'flex', flexWrap: 'wrap', gap: 16, background: 'var(--bg-canvas)', minHeight: '100vh' }}>
      <div style={box(560, 280)}>
        <BypassArt on={on} anchorX={0.2} anchorY={0.5} />
        <button
          className="press breathe"
          onClick={() => setOn(!on)}
          style={{ position: 'absolute', left: 56, top: 80, width: 120, height: 120, borderRadius: 14, background: on ? 'var(--power-on-bg)' : 'var(--bg-elevated)', fontWeight: 600 }}
        >
          {on ? 'ON' : 'OFF'}
        </button>
      </div>
      <div style={box(280, 280)}>
        <GlobeArt active />
      </div>
      <div style={box(280, 280)}>
        <GlobeArt active={false} />
      </div>
      <div style={box(280, 280)}>
        <RadarArt />
      </div>
      <div style={box(240, 206)}>
        <ShieldArt />
      </div>
    </div>
  );
}

ReactDOM.createRoot(document.getElementById('root')!).render(<Gallery />);

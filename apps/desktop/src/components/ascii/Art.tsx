import React, { useEffect, useMemo } from 'react';
import { AsciiField } from './AsciiField';
import { createGlobeScene, createRadarScene, createSignalScene, createShieldScene } from './scenes';

/**
 * Ready-made ASCII illustrations for the main screens. Each one fills its positioned parent.
 * Colors follow the badge tokens: green = working, amber = VPN, neutral = idle.
 */

const GREEN = '#56D364';
const AMBER = '#E3B341';
const NEUTRAL = '#4B5059';
const NEUTRAL_LIGHT = '#7A808A';

/** Home "Обход" hero: drifting dust when off, signal rings from the power button when on. */
export const BypassArt: React.FC<{ on: boolean; paused?: boolean; anchorX?: number; anchorY?: number }> = ({
  on,
  paused = false,
  anchorX = 0.2,
  anchorY = 0.5,
}) => {
  const scene = useMemo(() => createSignalScene({ cx: anchorX, cy: anchorY, on }), [anchorX, anchorY]);
  useEffect(() => {
    scene.setOn(on && !paused);
  }, [scene, on, paused]);
  // Keep the headline readable: the field fades out to the right of the button.
  const fadeFrom = Math.round((anchorX + 0.12) * 100);
  const mask = `linear-gradient(90deg, #000 0%, #000 ${fadeFrom}%, rgba(0,0,0,0.22) ${fadeFrom + 22}%, rgba(0,0,0,0.12) 100%)`;
  return (
    <div aria-hidden="true" style={{ position: 'absolute', inset: 0, WebkitMaskImage: mask, maskImage: mask, pointerEvents: 'none' }}>
      <AsciiField
        scene={scene}
        palette={[NEUTRAL, paused ? AMBER : GREEN]}
        fontSize={10}
        lineHeight={1.4}
        interactive
      />
    </div>
  );
};

/** VPN card / screen: rotating globe; amber land when the VPN is active. */
export const GlobeArt: React.FC<{ active: boolean; radius?: number; fontSize?: number }> = ({
  active,
  radius = 0.44,
  fontSize = 8,
}) => {
  const scene = useMemo(() => createGlobeScene({ r: radius, speed: active ? 0.45 : 0.12 }), [radius, active]);
  return (
    <AsciiField
      scene={scene}
      palette={[NEUTRAL_LIGHT, active ? AMBER : '#B4B8C0']}
      fontSize={fontSize}
      lineHeight={1.15}
    />
  );
};

/** Scan screen: radar sweep. */
export const RadarArt: React.FC<{ fontSize?: number; done?: boolean }> = ({ fontSize = 8, done = false }) => {
  const scene = useMemo(() => createRadarScene({ r: 0.46, speed: done ? 0.6 : 1.7 }), [done]);
  return <AsciiField scene={scene} palette={[NEUTRAL_LIGHT, GREEN]} fontSize={fontSize} lineHeight={1.15} />;
};

/** VPN empty state: pulsing shield. */
export const ShieldArt: React.FC<{ fontSize?: number }> = ({ fontSize = 8 }) => {
  const scene = useMemo(() => createShieldScene(), []);
  return <AsciiField scene={scene} palette={[NEUTRAL, AMBER]} fontSize={fontSize} lineHeight={1.15} />;
};

import React from 'react';

type Tone = 'err' | 'neutral' | 'vpn';

interface StatePanelProps {
  icon: React.ReactNode;
  tone?: Tone;
  title: string;
  description?: React.ReactNode;
  children?: React.ReactNode;
}

const TONES: Record<Tone, { bg: string; fg: string }> = {
  err: { bg: 'var(--badge-err-bg)', fg: 'var(--badge-err-text)' },
  neutral: { bg: 'var(--bg-surface)', fg: 'var(--text-secondary)' },
  vpn: { bg: 'var(--badge-vpn-bg)', fg: 'var(--badge-vpn-text)' },
};

/** Full-page system state (Section 8.3): icon tile, title, short description, actions. */
export const StatePanel: React.FC<StatePanelProps> = ({ icon, tone = 'neutral', title, description, children }) => (
  <div style={centeredBoxStyle}>
    <div style={{ ...stateIconBoxStyle, background: TONES[tone].bg, color: TONES[tone].fg }}>{icon}</div>
    <h1 style={stateTitleStyle}>{title}</h1>
    {description && <p style={stateDescStyle}>{description}</p>}
    {children}
  </div>
);

export const centeredBoxStyle: React.CSSProperties = {
  flex: 1,
  display: 'flex',
  flexDirection: 'column',
  alignItems: 'center',
  justifyContent: 'center',
  padding: '0 48px 24px 48px',
  textAlign: 'center',
};

export const stateIconBoxStyle: React.CSSProperties = {
  width: 56,
  height: 56,
  borderRadius: 12,
  display: 'flex',
  alignItems: 'center',
  justifyContent: 'center',
  marginBottom: 18,
};

export const stateTitleStyle: React.CSSProperties = {
  margin: '0 0 8px 0',
  fontSize: 25,
  fontWeight: 600,
  letterSpacing: '-0.6px',
  maxWidth: 480,
};

export const stateDescStyle: React.CSSProperties = {
  margin: '0 0 22px 0',
  fontSize: 13,
  lineHeight: 1.5,
  color: 'var(--text-secondary)',
  maxWidth: 460,
};

export const primaryBtnStyle: React.CSSProperties = {
  height: 40,
  padding: '0 22px',
  borderRadius: 'var(--radius-md)',
  background: 'var(--accent)',
  color: 'var(--accent-fg)',
  display: 'inline-flex',
  alignItems: 'center',
  gap: 8,
  fontSize: 13,
  fontWeight: 600,
};

export const secondaryBtnStyle: React.CSSProperties = {
  height: 40,
  padding: '0 20px',
  borderRadius: 'var(--radius-md)',
  background: 'var(--bg-elevated)',
  color: 'var(--text-primary)',
  display: 'inline-flex',
  alignItems: 'center',
  gap: 8,
  fontSize: 13,
  fontWeight: 500,
};

/** Small inline action used next to error sentences on cards. */
export const inlineActionStyle: React.CSSProperties = {
  height: 26,
  padding: '0 10px',
  borderRadius: 'var(--radius-sm)',
  background: 'var(--bg-elevated)',
  color: 'var(--text-primary)',
  fontSize: 12,
  fontWeight: 500,
  display: 'inline-flex',
  alignItems: 'center',
  gap: 6,
  flexShrink: 0,
};

import React from 'react';
import { LoaderCircle, Shield, Gamepad2 } from 'lucide-react';

export type BadgeVariant = 'ok' | 'scan' | 'err' | 'idle' | 'vpn';

interface StatusBadgeProps {
  variant: BadgeVariant;
  label: string;
  showIcon?: boolean;
  iconType?: 'auto' | 'shield' | 'spinner' | 'game' | 'none';
  compact?: boolean;
}

const STYLES: Record<BadgeVariant, { bg: string; color: string }> = {
  ok: { bg: 'var(--badge-ok-bg)', color: 'var(--badge-ok-text)' },
  scan: { bg: 'var(--badge-scan-bg)', color: 'var(--badge-scan-text)' },
  err: { bg: 'var(--badge-err-bg)', color: 'var(--badge-err-text)' },
  idle: { bg: 'var(--badge-idle-bg)', color: 'var(--badge-idle-text)' },
  vpn: { bg: 'var(--badge-vpn-bg)', color: 'var(--badge-vpn-text)' },
};

export const StatusBadge: React.FC<StatusBadgeProps> = ({
  variant,
  label,
  showIcon = true,
  iconType = 'auto',
  compact = false,
}) => {
  const { bg, color } = STYLES[variant];
  const resolvedIcon =
    iconType !== 'auto'
      ? iconType
      : variant === 'scan'
        ? 'spinner'
        : variant === 'vpn'
          ? 'shield'
          : 'none';

  return (
    <span
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: 5,
        padding: compact ? '3px 8px' : '4px 9px',
        borderRadius: 'var(--radius-sm)',
        background: bg,
        color,
        fontSize: compact ? 11 : 12,
        fontWeight: 500,
        lineHeight: 1.2,
        whiteSpace: 'nowrap',
      }}
    >
      {showIcon && resolvedIcon === 'spinner' && (
        <LoaderCircle size={12} strokeWidth={1.75} className="icon-spin" aria-hidden="true" />
      )}
      {showIcon && resolvedIcon === 'shield' && (
        <Shield size={12} strokeWidth={1.6} aria-hidden="true" />
      )}
      {showIcon && resolvedIcon === 'game' && (
        <Gamepad2 size={12} strokeWidth={1.6} aria-hidden="true" />
      )}
      <span>{label}</span>
    </span>
  );
};

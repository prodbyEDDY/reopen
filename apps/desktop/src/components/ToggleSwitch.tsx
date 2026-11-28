import React from 'react';

interface ToggleSwitchProps {
  checked: boolean;
  disabled?: boolean;
  onChange: (next: boolean) => void;
  ariaLabel: string;
}

export const ToggleSwitch: React.FC<ToggleSwitchProps> = ({
  checked,
  disabled = false,
  onChange,
  ariaLabel,
}) => {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={ariaLabel}
      disabled={disabled}
      onClick={() => !disabled && onChange(!checked)}
      style={{
        width: 34,
        height: 20,
        padding: 3,
        borderRadius: 'var(--radius-full)',
        background: disabled
          ? '#141518'
          : checked
            ? 'var(--accent)'
            : 'var(--bg-hover)',
        display: 'inline-flex',
        alignItems: 'center',
        justifyContent: checked ? 'flex-end' : 'flex-start',
        transition: 'background 140ms ease',
        flexShrink: 0,
      }}
    >
      <span
        style={{
          width: 14,
          height: 14,
          borderRadius: '50%',
          background: disabled
            ? '#454952'
            : checked
              ? 'var(--accent-fg)'
              : 'var(--text-secondary)',
          transition: 'background 140ms ease',
        }}
      />
    </button>
  );
};

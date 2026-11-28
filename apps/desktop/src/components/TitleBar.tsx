import React from 'react';
import { Minus, Square, X } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { isDemoMode, isTauri } from '@/ipc';
import { StatusBadge } from './StatusBadge';

async function runWindowAction(action: 'minimize' | 'maximize' | 'close') {
  if (!isTauri()) return; // plain browser preview
  try {
    const { getCurrentWindow } = await import('@tauri-apps/api/window');
    const win = getCurrentWindow();
    if (action === 'minimize') await win.minimize();
    else if (action === 'maximize') await win.toggleMaximize();
    else await win.hide(); // Closing main window minimizes to tray (Section 8.1)
  } catch {
    // Running inside plain Vite dev/test browser without Tauri runtime
  }
}

export const TitleBar: React.FC = () => {
  const { t } = useTranslation();
  const demo = isDemoMode();

  return (
    <header
      data-tauri-drag-region
      style={{
        height: 'var(--titlebar-height)',
        width: '100%',
        display: 'flex',
        alignItems: 'center',
        justifyContent: demo ? 'space-between' : 'flex-end',
        padding: '0 10px 0 20px',
        flexShrink: 0,
      }}
    >
      {demo && <StatusBadge variant="vpn" label={t('app.demoBadge')} iconType="none" compact />}
      <div style={{ display: 'flex', alignItems: 'center', gap: 2 }}>
        <button
          type="button"
          aria-label={t('a11y.minimize')}
          onClick={() => runWindowAction('minimize')}
          style={{
            width: 32,
            height: 26,
            borderRadius: 4,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            color: 'var(--text-tertiary)',
          }}
        >
          <Minus size={13} strokeWidth={1.5} />
        </button>
        <button
          type="button"
          aria-label={t('a11y.maximize')}
          onClick={() => runWindowAction('maximize')}
          style={{
            width: 32,
            height: 26,
            borderRadius: 4,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            color: 'var(--text-tertiary)',
          }}
        >
          <Square size={11} strokeWidth={1.5} />
        </button>
        <button
          type="button"
          aria-label={t('a11y.close')}
          onClick={() => runWindowAction('close')}
          style={{
            width: 32,
            height: 26,
            borderRadius: 4,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            color: 'var(--text-tertiary)',
          }}
        >
          <X size={13} strokeWidth={1.5} />
        </button>
      </div>
    </header>
  );
};

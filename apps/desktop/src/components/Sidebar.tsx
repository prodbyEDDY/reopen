import React from 'react';
import { ArrowUpRight, Power, Radar, Globe, Shield, Settings, Download, LifeBuoy, LoaderCircle } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import type { UpdateStatus } from '@/store/useAppStore';
import { StatusBadge, BadgeVariant } from './StatusBadge';

export type NavTab = 'home' | 'scan' | 'services' | 'vpn' | 'settings' | 'help';

interface SidebarProps {
  activeTab: NavTab;
  onSelect: (tab: NavTab) => void;
  statusVariant: BadgeVariant;
  statusLabel: string;
  statusIcon?: 'auto' | 'shield' | 'spinner' | 'game' | 'none';
  update?: UpdateStatus | null;
  onInstallUpdate?: () => void;
}

/** What the update card says under the version. */
function updateHint(update: UpdateStatus): { key: string; percent?: number } {
  if (update.percent !== null) return { key: 'update.downloading', percent: update.percent };
  if (update.installing) return { key: 'update.starting' };
  if (update.ready) return { key: 'update.readyHint' };
  if (update.error === 'download_failed') return { key: 'update.retryHint' };
  return { key: 'update.installHint' };
}

const NAV_ITEMS: { id: NavTab; key: string; icon: React.ComponentType<{ size?: number; strokeWidth?: number }> }[] = [
  { id: 'home', key: 'nav.home', icon: Power },
  { id: 'scan', key: 'nav.scan', icon: Radar },
  { id: 'services', key: 'nav.services', icon: Globe },
  { id: 'vpn', key: 'nav.vpn', icon: Shield },
  { id: 'settings', key: 'nav.settings', icon: Settings },
];

export const Sidebar: React.FC<SidebarProps> = ({
  activeTab,
  onSelect,
  statusVariant,
  statusLabel,
  statusIcon = 'auto',
  update,
  onInstallUpdate,
}) => {
  const { t } = useTranslation();
  const updateBusy = Boolean(update && (update.installing || update.percent !== null));
  const hint = update ? updateHint(update) : null;

  return (
    <aside
      aria-label={t('a11y.sidebarNav')}
      style={{
        width: 'var(--sidebar-width)',
        height: '100%',
        background: 'var(--bg-sidebar)',
        borderRight: '1px solid var(--border-subtle)',
        display: 'flex',
        flexDirection: 'column',
        justifyContent: 'space-between',
        padding: '16px 12px',
        flexShrink: 0,
      }}
    >
      <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
        {/* Brand Logo (Reopen) */}
        <div
          data-tauri-drag-region
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 8,
            padding: '4px 8px',
          }}
        >
          <span
            style={{
              width: 22,
              height: 22,
              borderRadius: 'var(--radius-sm)',
              background: 'var(--bg-elevated)',
              display: 'inline-flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: 'var(--text-primary)',
            }}
          >
            <ArrowUpRight size={13} strokeWidth={1.75} aria-hidden="true" />
          </span>
          <span
            style={{
              fontSize: 14,
              fontWeight: 600,
              letterSpacing: '-0.25px',
              color: 'var(--text-primary)',
            }}
          >
            {t('app.name')}
          </span>
        </div>

        {/* Navigation */}
        <nav style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
          {NAV_ITEMS.map(({ id, key, icon: Icon }) => {
            const active = activeTab === id;
            return (
              <button
                key={id}
                type="button"
                aria-current={active ? 'page' : undefined}
                onClick={() => onSelect(id)}
                style={{
                  width: '100%',
                  height: 34,
                  padding: '0 10px',
                  borderRadius: 'var(--radius-sm)',
                  display: 'flex',
                  alignItems: 'center',
                  gap: 10,
                  background: active ? 'var(--bg-elevated)' : 'transparent',
                  color: active ? 'var(--text-primary)' : 'var(--text-secondary)',
                  fontSize: 13,
                  fontWeight: active ? 500 : 400,
                  textAlign: 'left',
                }}
              >
                <Icon
                  size={15}
                  strokeWidth={1.5}
                />
                <span>{t(key)}</span>
              </button>
            );
          })}
        </nav>
      </div>

      {/* Bottom: help, optional update card, status */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
        <button
          type="button"
          aria-current={activeTab === 'help' ? 'page' : undefined}
          onClick={() => onSelect('help')}
          title="F1"
          style={{
            width: '100%',
            height: 34,
            padding: '0 10px',
            borderRadius: 'var(--radius-sm)',
            display: 'flex',
            alignItems: 'center',
            gap: 10,
            background: activeTab === 'help' ? 'var(--bg-elevated)' : 'transparent',
            color: activeTab === 'help' ? 'var(--text-primary)' : 'var(--text-secondary)',
            fontSize: 13,
            fontWeight: activeTab === 'help' ? 500 : 400,
            textAlign: 'left',
            transition: 'background-color 160ms ease, color 160ms ease',
          }}
        >
          <LifeBuoy size={15} strokeWidth={1.5} />
          <span>{t('nav.help')}</span>
        </button>
        {update?.version && hint && (
          <button
            type="button"
            onClick={onInstallUpdate}
            disabled={update.installing}
            aria-busy={updateBusy}
            style={{
              width: '100%',
              padding: '8px 10px',
              borderRadius: 'var(--radius-sm)',
              background: 'var(--bg-elevated)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              textAlign: 'left',
              cursor: update.installing ? 'default' : 'pointer',
            }}
          >
            <div style={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
              <span style={{ fontSize: 12, fontWeight: 500, color: 'var(--text-primary)' }}>
                {t('update.available', { version: update.version })}
              </span>
              <span style={{ fontSize: 11, color: 'var(--text-tertiary)' }}>
                {t(hint.key, { percent: hint.percent })}
              </span>
            </div>
            {updateBusy ? (
              <LoaderCircle
                size={13}
                strokeWidth={1.5}
                color="var(--text-secondary)"
                style={{ animation: 'spin 1s linear infinite' }}
              />
            ) : (
              <Download size={13} strokeWidth={1.5} color="var(--text-secondary)" />
            )}
          </button>
        )}

        <div style={{ padding: '4px 8px' }}>
          <StatusBadge
            variant={statusVariant}
            label={statusLabel}
            iconType={statusIcon}
            compact
          />
        </div>
      </div>
    </aside>
  );
};

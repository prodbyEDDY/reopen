import React from 'react';
import { ArrowUpRight, Maximize2, Settings, Power, Shield } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useAppStore } from '@/store/useAppStore';
import { AsciiCanvas } from '@/components/AsciiCanvas';
import { ServiceIcon } from '@/components/ServiceIcon';

interface TrayWindowProps {
  onOpenMain: (tab?: 'home' | 'settings' | 'vpn' | 'scan') => void;
}

export const TrayWindow: React.FC<TrayWindowProps> = ({ onOpenMain }) => {
  const { t, i18n } = useTranslation();
  const lang = i18n.language.startsWith('ru') ? 'ru' : 'en';
  const { status, catalog, toggleBypass, toggleVpn } = useAppStore();

  const effectiveCountry = status.settings.country_override || status.network.country_code || 'VN';
  const countryName = t(`countries.${effectiveCountry}`, { defaultValue: effectiveCountry });

  const pinned = catalog
    .filter((s) => status.services[s.id]?.pinned)
    .sort((a, b) => (a.regions[effectiveCountry]?.pinRank ?? 99) - (b.regions[effectiveCountry]?.pinRank ?? 99))
    .slice(0, 6);
  const displayServices =
    pinned.length > 0
      ? pinned
      : catalog
          .filter((s) => s.regions[effectiveCountry])
          .sort((a, b) => (a.regions[effectiveCountry]?.pinRank ?? 99) - (b.regions[effectiveCountry]?.pinRank ?? 99))
          .slice(0, 6);

  const selectedServer = status.vpn_servers.find((s) => s.selected) ?? status.vpn_servers[0] ?? null;

  return (
    <div
      style={{
        width: '100%',
        height: '100%',
        background: 'var(--bg-canvas)',
        display: 'flex',
        flexDirection: 'column',
      }}
    >
      {/* Header */}
      <header
        data-tauri-drag-region
        style={{
          height: 46,
          padding: '0 14px 0 16px',
          borderBottom: '1px solid var(--border-subtle)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexShrink: 0,
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <span
            style={{
              width: 20,
              height: 20,
              borderRadius: 5,
              background: 'var(--bg-elevated)',
              display: 'inline-flex',
              alignItems: 'center',
              justifyContent: 'center',
            }}
          >
            <ArrowUpRight size={12} strokeWidth={1.75} />
          </span>
          <span style={{ fontSize: 13, fontWeight: 600, letterSpacing: '-0.2px' }}>
            {t('app.name')}
          </span>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
          <button
            type="button"
            aria-label={t('app.openWindow')}
            onClick={() => onOpenMain('home')}
            style={{ width: 28, height: 28, borderRadius: 6, color: 'var(--text-tertiary)', display: 'flex', alignItems: 'center', justifyContent: 'center' }}
          >
            <Maximize2 size={14} strokeWidth={1.5} />
          </button>
          <button
            type="button"
            aria-label={t('nav.settings')}
            onClick={() => onOpenMain('settings')}
            style={{ width: 28, height: 28, borderRadius: 6, color: 'var(--text-tertiary)', display: 'flex', alignItems: 'center', justifyContent: 'center' }}
          >
            <Settings size={14} strokeWidth={1.5} />
          </button>
        </div>
      </header>

      {/* Body */}
      <div style={{ flex: 1, padding: '14px 16px', display: 'flex', flexDirection: 'column', gap: 12 }}>
        {/* Obhod Hero Card */}
        <section
          style={{
            position: 'relative',
            height: 156,
            padding: 16,
            borderRadius: 'var(--radius-lg)',
            background: 'var(--bg-panel-hero)',
            display: 'flex',
            flexDirection: 'column',
            justifyContent: 'space-between',
            overflow: 'hidden',
          }}
        >
          <AsciiCanvas
            mode={status.bypass_on ? 'panel-on' : 'panel-off'}
            width={328}
            height={156}
            style={{ position: 'absolute', inset: 0, width: '100%', height: '100%' }}
          />

          <div style={{ position: 'relative', zIndex: 1, display: 'flex', justifyContent: 'space-between' }}>
            <span style={{ fontSize: 12, fontWeight: 500, color: 'var(--text-secondary)' }}>
              {t('home.bypassTitle')}
            </span>
            <span style={{ fontSize: 11, color: 'var(--text-tertiary)' }}>{t('home.ipUnchanged')}</span>
          </div>

          <div style={{ position: 'relative', zIndex: 1, display: 'flex', alignItems: 'center', gap: 16 }}>
            <button
              type="button"
              onClick={() => toggleBypass(!status.bypass_on)}
              style={{
                width: 88,
                height: 88,
                borderRadius: 12,
                background: status.bypass_on ? 'var(--power-on-bg)' : 'var(--accent)',
                color: status.bypass_on ? '#FFFFFF' : 'var(--accent-fg)',
                display: 'flex',
                flexDirection: 'column',
                alignItems: 'center',
                justifyContent: 'center',
                gap: 6,
                flexShrink: 0,
              }}
            >
              <Power size={22} strokeWidth={1.75} />
              <span style={{ fontSize: 11, fontWeight: status.bypass_on ? 500 : 600 }}>
                {status.bypass_on ? t('home.disable') : t('home.enable')}
              </span>
            </button>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
              <div style={{ fontSize: 22, fontWeight: 600, letterSpacing: '-0.55px' }}>
                {status.bypass_on ? t('home.statusWorking') : t('home.statusOff')}
              </div>
              <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                {status.bypass_on
                  ? t('home.servicesCount', { open: displayServices.length, total: displayServices.length })
                  : t('home.hintOff')}
              </div>
            </div>
          </div>
        </section>

        {/* Compact VPN Row with rectangular button */}
        <div
          style={{
            height: 54,
            padding: '0 10px 0 12px',
            borderRadius: 'var(--radius-md)',
            background: 'var(--bg-surface)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 9 }}>
            <span
              style={{
                width: 28,
                height: 28,
                borderRadius: 6,
                background: status.vpn_on ? 'var(--badge-vpn-bg)' : 'rgba(255,255,255,0.05)',
                color: status.vpn_on ? 'var(--badge-vpn-text)' : 'var(--text-tertiary)',
                display: 'inline-flex',
                alignItems: 'center',
                justifyContent: 'center',
              }}
            >
              <Shield size={14} strokeWidth={1.5} />
            </span>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
              <span style={{ fontSize: 12, fontWeight: 500 }}>
                {selectedServer ? `VPN · ${selectedServer.name.split('·')[0].trim()}` : t('home.vpnTitle')}
              </span>
              <span style={{ fontSize: 11, color: 'var(--text-tertiary)' }}>
                {status.vpn_configured
                  ? selectedServer?.ping_ms
                    ? `${t('badges.ms', { value: selectedServer.ping_ms })} · ${t('home.vpnModeBlocked')}`
                    : t('home.vpnModeBlocked')
                  : t('home.vpnNotConfigured')}
              </span>
            </div>
          </div>

          <button
            type="button"
            onClick={() => (status.vpn_configured ? toggleVpn(!status.vpn_on) : onOpenMain('vpn'))}
            style={{
              height: 32,
              padding: '0 12px',
              borderRadius: 'var(--radius-sm)',
              background: status.vpn_on ? 'var(--badge-vpn-bg)' : 'var(--bg-elevated)',
              color: status.vpn_on ? 'var(--badge-vpn-text)' : 'var(--text-primary)',
              fontSize: 12,
              fontWeight: 500,
            }}
          >
            {status.vpn_configured
              ? status.vpn_on
                ? t('home.vpnShortOff')
                : t('home.vpnShortOn')
              : t('vpn.addButton')}
          </button>
        </div>

        {/* Services 3x2 */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 7, paddingTop: 2 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11 }}>
            <span style={{ fontWeight: 500, color: 'var(--text-tertiary)' }}>{t('home.servicesHeading')}</span>
            <span style={{ color: 'var(--text-count)' }}>{displayServices.length}</span>
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, minmax(0, 1fr))', gap: 6 }}>
            {displayServices.map((svc) => {
              const rt = status.services[svc.id];
              const isVpnOnly = rt?.route === 'vpn' || rt?.state === 'need_vpn' || rt?.state === 'geo_block';
              const bg = !status.bypass_on
                ? 'var(--badge-idle-bg)'
                : isVpnOnly
                  ? 'var(--badge-vpn-bg)'
                  : 'var(--badge-ok-bg)';
              const fg = !status.bypass_on
                ? 'var(--badge-idle-text)'
                : isVpnOnly
                  ? 'var(--badge-vpn-text)'
                  : 'var(--badge-ok-text)';
              return (
                <div
                  key={svc.id}
                  style={{
                    height: 34,
                    padding: '0 8px',
                    borderRadius: 'var(--radius-sm)',
                    background: bg,
                    color: fg,
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    gap: 6,
                    fontSize: 11,
                    fontWeight: 500,
                  }}
                >
                  <ServiceIcon name={svc.icon} size={12} />
                  <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {svc.name[lang]}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Footer */}
      <footer
        style={{
          height: 44,
          padding: '0 16px',
          borderTop: '1px solid var(--border-subtle)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          fontSize: 12,
          flexShrink: 0,
        }}
      >
        <span style={{ color: 'var(--text-tertiary)' }}>
          {status.network.isp || t('home.unknownIsp')} · {countryName}
        </span>
        <button
          type="button"
          onClick={() => onOpenMain('scan')}
          style={{ color: 'var(--text-secondary)', fontWeight: 500 }}
        >
          {t('home.rescan')}
        </button>
      </footer>
    </div>
  );
};

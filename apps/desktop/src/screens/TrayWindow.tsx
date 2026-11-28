import React from 'react';
import { ArrowUpRight, Maximize2, Settings, Power, Pause, Shield, TriangleAlert, LoaderCircle, Wrench } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useAppStore } from '@/store/useAppStore';
import { BypassArt } from '@/components/ascii/Art';
import { ServiceIcon } from '@/components/ServiceIcon';
import {
  HERO_TITLE_KEY,
  VPN_ACTION_LABEL_KEY,
  getBypassErrorInfo,
  getEffectiveCountry,
  getHeroState,
  getPinnedServices,
  getTileStatus,
  getVpnErrorInfo,
  isBypassBinaryMissing,
  isBypassRunning,
  isVpnBinaryMissing,
  summarizeServices,
  type VpnErrorAction,
} from '@/lib/status';

interface TrayWindowProps {
  onOpenMain: (tab?: 'home' | 'settings' | 'vpn' | 'scan') => void;
}

const iconBtnStyle: React.CSSProperties = {
  width: 28,
  height: 28,
  borderRadius: 6,
  color: 'var(--text-tertiary)',
  display: 'flex',
  alignItems: 'center',
  justifyContent: 'center',
};

/** Tray mini-window (Screen 03). Shows exactly what the service reports, like Home. */
export const TrayWindow: React.FC<TrayWindowProps> = ({ onOpenMain }) => {
  const { t, i18n } = useTranslation();
  const lang = i18n.language.startsWith('ru') ? 'ru' : 'en';
  const status = useAppStore((s) => s.status);
  const catalog = useAppStore((s) => s.catalog);
  const serviceConnected = useAppStore((s) => s.serviceConnected);
  const hydrated = useAppStore((s) => s.hydrated);
  const bypassBusy = useAppStore((s) => Boolean(s.busy.bypass));
  const vpnBusy = useAppStore((s) => Boolean(s.busy.vpn));
  const subscriptionBusy = useAppStore((s) => Boolean(s.busy.subscription));
  const toggleBypass = useAppStore((s) => s.toggleBypass);
  const toggleVpn = useAppStore((s) => s.toggleVpn);
  const refreshSubscription = useAppStore((s) => s.refreshSubscription);

  const header = (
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
        <span style={{ fontSize: 13, fontWeight: 600, letterSpacing: '-0.2px' }}>{t('app.name')}</span>
      </div>

      <div style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
        <button type="button" aria-label={t('app.openWindow')} onClick={() => onOpenMain('home')} style={iconBtnStyle}>
          <Maximize2 size={14} strokeWidth={1.5} />
        </button>
        <button type="button" aria-label={t('nav.settings')} onClick={() => onOpenMain('settings')} style={iconBtnStyle}>
          <Settings size={14} strokeWidth={1.5} />
        </button>
      </div>
    </header>
  );

  const shell = (body: React.ReactNode, footer?: React.ReactNode) => (
    <div style={{ width: '100%', height: '100%', background: 'var(--bg-canvas)', display: 'flex', flexDirection: 'column' }}>
      {header}
      {body}
      {footer}
    </div>
  );

  // Service unreachable / not loaded yet / a full-page problem: a short line + open the app.
  const notice = (icon: React.ReactNode, title: string, desc?: string, tab: 'home' | 'scan' = 'home') =>
    shell(
      <div
        style={{
          flex: 1,
          padding: '0 24px',
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'center',
          justifyContent: 'center',
          textAlign: 'center',
          gap: 8,
        }}
      >
        <span style={{ color: 'var(--text-secondary)' }}>{icon}</span>
        <div style={{ fontSize: 15, fontWeight: 600 }}>{title}</div>
        {desc && <div style={{ fontSize: 12, lineHeight: 1.45, color: 'var(--text-tertiary)' }}>{desc}</div>}
        <button
          type="button"
          onClick={() => onOpenMain(tab)}
          style={{
            marginTop: 6,
            height: 32,
            padding: '0 14px',
            borderRadius: 'var(--radius-sm)',
            background: 'var(--bg-elevated)',
            color: 'var(--text-primary)',
            fontSize: 12,
            fontWeight: 500,
          }}
        >
          {t('app.openWindow')}
        </button>
      </div>,
    );

  if (serviceConnected === false)
    return notice(<Wrench size={20} strokeWidth={1.5} />, t('states.serviceDownTitle'), t('tray.serviceDownDesc'));
  if (!hydrated)
    return notice(<LoaderCircle size={20} strokeWidth={1.5} className="icon-spin" />, t('states.connectingTitle'));
  if (isBypassBinaryMissing(status))
    return notice(<TriangleAlert size={20} strokeWidth={1.5} />, t('states.avTitle'), t('tray.openToFix'));
  if (status.whitelist_mode) return notice(<TriangleAlert size={20} strokeWidth={1.5} />, t('states.whitelistTitle'));
  if (status.offline) return notice(<TriangleAlert size={20} strokeWidth={1.5} />, t('states.offlineTitle'));
  if (status.first_run)
    return notice(<Power size={20} strokeWidth={1.5} />, t('firstRun.title'), t('firstRun.subtitle'), 'scan');

  const country = getEffectiveCountry(status);
  const countryName = country ? t(`countries.${country}`, { defaultValue: country }) : null;
  const ispName = status.network.isp || t('home.unknownIsp');

  const pinned = getPinnedServices(status, catalog);
  const summary = summarizeServices(status, pinned);
  const hero = getHeroState(status, summary);
  const isGamePaused = hero === 'paused';
  const bypassRunning = isBypassRunning(status);
  const bypassErr = hero === 'error' && status.bypass_error ? getBypassErrorInfo(status.bypass_error) : null;

  let hint: string;
  if (hero === 'paused') hint = t('home.hintGamePause', { game: status.game_pause_active });
  else if (hero === 'off') hint = t('home.hintOff');
  else if (bypassErr) hint = t(bypassErr.textKey);
  else if (hero === 'checking') hint = t('home.hintChecking');
  else if (hero === 'needsCheck') hint = t('home.hintNeedsCheck');
  else if (hero === 'on') hint = t('home.hintNoPinned');
  else if (summary.viaVpn > 0) hint = t('home.hintWithVpn', { open: summary.open, total: summary.total, vpn: summary.viaVpn });
  else hint = t('home.hintDirect', { open: summary.open, total: summary.total });

  const vpnMissing = isVpnBinaryMissing(status);
  const vpnErr =
    status.vpn_on && status.vpn_error && !vpnMissing
      ? getVpnErrorInfo(status.vpn_error, { hasSubscription: Boolean(status.subscription) })
      : null;
  const runVpnAction = (action: VpnErrorAction) => {
    if (action === 'retry') void toggleVpn(true);
    else if (action === 'refreshSub') void refreshSubscription();
    else onOpenMain('vpn');
  };
  const selectedServer = status.vpn_servers.find((s) => s.selected) ?? null;
  const vpnActive = status.vpn_on && !vpnErr && !vpnMissing;

  let vpnLine: string;
  let vpnLineIsError = false;
  if (vpnMissing) {
    vpnLine = t('home.vpnUnavailableDesc');
    vpnLineIsError = true;
  } else if (vpnErr) {
    vpnLine = t(vpnErr.textKey);
    vpnLineIsError = true;
  } else if (!status.vpn_configured) vpnLine = t('home.vpnNotConfigured');
  else {
    const mode = status.settings.vpn_scope === 'all' ? t('home.vpnModeAll') : t('home.vpnModeBlocked');
    vpnLine = status.vpn_on && selectedServer?.ping_ms ? `${t('badges.ms', { value: selectedServer.ping_ms })} · ${mode}` : mode;
  }

  return shell(
    // Scrolls only if a long error sentence does not fit the fixed-size popup.
    <div
      className="scroll-area"
      style={{ flex: 1, padding: '14px 16px', display: 'flex', flexDirection: 'column', gap: 12, minHeight: 0 }}
    >
      {/* Obhod Hero Card */}
      <section
        style={{
          position: 'relative',
          minHeight: 156,
          flexShrink: 0,
          padding: 16,
          borderRadius: 'var(--radius-lg)',
          background: 'var(--bg-panel-hero)',
          display: 'flex',
          flexDirection: 'column',
          justifyContent: 'space-between',
          gap: 10,
          overflow: 'hidden',
        }}
      >
        <BypassArt on={bypassRunning && !isGamePaused} paused={isGamePaused} anchorX={0.2} anchorY={0.62} />

        <div style={{ position: 'relative', zIndex: 1, display: 'flex', justifyContent: 'space-between' }}>
          <span style={{ fontSize: 12, fontWeight: 500, color: 'var(--text-secondary)' }}>{t('home.bypassTitle')}</span>
          <span style={{ fontSize: 11, color: 'var(--text-tertiary)' }}>{t('home.ipUnchanged')}</span>
        </div>

        <div style={{ position: 'relative', zIndex: 1, display: 'flex', alignItems: 'center', gap: 16 }}>
          <button
            type="button"
            disabled={bypassBusy}
            onClick={() => toggleBypass(!status.bypass_on || isGamePaused)}
            style={{
              width: 88,
              height: 88,
              borderRadius: 12,
              background:
                isGamePaused || hero === 'error'
                  ? 'var(--bg-elevated)'
                  : status.bypass_on
                    ? 'var(--power-on-bg)'
                    : 'var(--accent)',
              color: isGamePaused
                ? 'var(--badge-vpn-text)'
                : hero === 'error'
                  ? 'var(--badge-err-text)'
                  : status.bypass_on
                    ? '#FFFFFF'
                    : 'var(--accent-fg)',
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'center',
              justifyContent: 'center',
              gap: 6,
              flexShrink: 0,
            }}
          >
            {isGamePaused ? <Pause size={22} strokeWidth={1.75} /> : <Power size={22} strokeWidth={1.75} />}
            <span style={{ fontSize: 11, fontWeight: status.bypass_on ? 500 : 600 }}>
              {isGamePaused ? t('home.resume') : status.bypass_on ? t('home.disable') : t('home.enable')}
            </span>
          </button>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 4, minWidth: 0 }}>
            <div
              style={{
                fontSize: 20,
                fontWeight: 600,
                letterSpacing: '-0.5px',
                lineHeight: 1.15,
                color: hero === 'error' ? 'var(--badge-err-text)' : isGamePaused ? 'var(--badge-vpn-text)' : 'var(--text-primary)',
              }}
            >
              {t(HERO_TITLE_KEY[hero])}
            </div>
            <div
              role={bypassErr ? 'alert' : undefined}
              style={{ fontSize: 12, lineHeight: 1.4, color: 'var(--text-secondary)' }}
            >
              {hint}
            </div>
          </div>
        </div>
      </section>

      {/* Compact VPN Row with rectangular button */}
      <div
        style={{
          minHeight: 54,
          flexShrink: 0,
          padding: '8px 10px 8px 12px',
          borderRadius: 'var(--radius-md)',
          background: 'var(--bg-surface)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 10,
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 9, minWidth: 0 }}>
          <span
            style={{
              width: 28,
              height: 28,
              borderRadius: 6,
              background: vpnActive ? 'var(--badge-vpn-bg)' : vpnLineIsError ? 'var(--badge-err-bg)' : 'rgba(255,255,255,0.05)',
              color: vpnActive ? 'var(--badge-vpn-text)' : vpnLineIsError ? 'var(--badge-err-text)' : 'var(--text-tertiary)',
              display: 'inline-flex',
              alignItems: 'center',
              justifyContent: 'center',
              flexShrink: 0,
            }}
          >
            {vpnLineIsError ? <TriangleAlert size={14} strokeWidth={1.5} /> : <Shield size={14} strokeWidth={1.5} />}
          </span>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 1, minWidth: 0 }}>
            <span style={{ fontSize: 12, fontWeight: 500 }}>
              {selectedServer && status.vpn_configured && !vpnMissing
                ? `VPN · ${selectedServer.name.split('·')[0].trim()}`
                : t('home.vpnTitle')}
            </span>
            <span
              role={vpnLineIsError ? 'alert' : undefined}
              style={{ fontSize: 11, lineHeight: 1.35, color: vpnLineIsError ? 'var(--badge-err-text)' : 'var(--text-tertiary)' }}
            >
              {vpnLine}
            </span>
            {vpnErr && (
              <button
                type="button"
                disabled={(vpnErr.action === 'retry' && vpnBusy) || (vpnErr.action === 'refreshSub' && subscriptionBusy)}
                onClick={() => runVpnAction(vpnErr.action)}
                style={{
                  alignSelf: 'flex-start',
                  marginTop: 3,
                  fontSize: 11,
                  fontWeight: 500,
                  color: 'var(--text-primary)',
                }}
              >
                {t(VPN_ACTION_LABEL_KEY[vpnErr.action])} →
              </button>
            )}
          </div>
        </div>

        <button
          type="button"
          disabled={vpnBusy}
          onClick={() => {
            if (status.vpn_on) void toggleVpn(false);
            else if (vpnMissing || !status.vpn_configured) onOpenMain('vpn');
            else void toggleVpn(true);
          }}
          style={{
            height: 32,
            padding: '0 12px',
            borderRadius: 'var(--radius-sm)',
            background: vpnActive ? 'var(--badge-vpn-bg)' : 'var(--bg-elevated)',
            color: vpnActive ? 'var(--badge-vpn-text)' : 'var(--text-primary)',
            fontSize: 12,
            fontWeight: 500,
            flexShrink: 0,
          }}
        >
          {status.vpn_on
            ? t('home.vpnShortOff')
            : vpnMissing
              ? t('services.details')
              : status.vpn_configured
                ? t('home.vpnShortOn')
                : t('vpn.addButton')}
        </button>
      </div>

      {/* Pinned services 3x2 — the service's pins and states */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 7, paddingTop: 2, flexShrink: 0 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11 }}>
          <span style={{ fontWeight: 500, color: 'var(--text-tertiary)' }}>{t('home.servicesHeading')}</span>
          <span style={{ color: 'var(--text-count)' }}>
            {status.bypass_on || status.vpn_on
              ? t('home.servicesCount', { open: summary.open, total: summary.total })
              : summary.total}
          </span>
        </div>
        {pinned.length === 0 ? (
          <div style={{ fontSize: 11, color: 'var(--text-tertiary)' }}>{t('home.noPinned')}</div>
        ) : (
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, minmax(0, 1fr))', gap: 6 }}>
            {pinned.map((svc) => {
              const tile = getTileStatus(status, status.services[svc.id]);
              const vpnTile = tile === 'vpn_works' || tile === 'needs_vpn';
              const bg =
                tile === 'works'
                  ? 'var(--badge-ok-bg)'
                  : vpnTile
                    ? 'var(--badge-vpn-bg)'
                    : tile === 'failed'
                      ? 'var(--badge-err-bg)'
                      : 'var(--badge-idle-bg)';
              const fg =
                tile === 'works'
                  ? 'var(--badge-ok-text)'
                  : vpnTile
                    ? 'var(--badge-vpn-text)'
                    : tile === 'failed'
                      ? 'var(--badge-err-text)'
                      : 'var(--badge-idle-text)';
              return (
                <div
                  key={svc.id}
                  title={tile === 'failed' ? `${svc.name[lang]} — ${t('badges.failed')}` : undefined}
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
                  <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{svc.name[lang]}</span>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>,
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
      <span style={{ color: 'var(--text-tertiary)' }}>{countryName ? `${ispName} · ${countryName}` : ispName}</span>
      <button type="button" onClick={() => onOpenMain('scan')} style={{ color: 'var(--text-secondary)', fontWeight: 500 }}>
        {t('home.rescan')}
      </button>
    </footer>,
  );
};

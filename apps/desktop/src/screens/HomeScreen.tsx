import React from 'react';
import {
  Power,
  Pause,
  Shield,
  Plus,
  Check,
  ArrowUpRight,
  RefreshCw,
  Wifi,
  X,
  Radar,
  Globe,
  LoaderCircle,
  TriangleAlert,
} from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useAppStore } from '@/store/useAppStore';
import { StatusBadge, type BadgeVariant } from '@/components/StatusBadge';
import { BypassArt, GlobeArt } from '@/components/ascii/Art';
import { ServiceIcon } from '@/components/ServiceIcon';
import { AntivirusState, OfflineState, WhitelistState } from '@/components/SystemStates';
import { centeredBoxStyle, stateIconBoxStyle, stateTitleStyle, stateDescStyle, primaryBtnStyle, inlineActionStyle } from '@/components/StatePanel';
import { formatRelativeTime } from '@/i18n';
import {
  BYPASS_ACTION_LABEL_KEY,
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
  type BypassErrorAction,
  type VpnErrorAction,
} from '@/lib/status';

export const HomeScreen: React.FC = () => {
  const { t, i18n } = useTranslation();
  const lang = i18n.language.startsWith('ru') ? 'ru' : 'en';
  const status = useAppStore((s) => s.status);
  const catalog = useAppStore((s) => s.catalog);
  const dismissedNewNetwork = useAppStore((s) => s.dismissedNewNetwork);
  const bypassBusy = useAppStore((s) => Boolean(s.busy.bypass));
  const vpnBusy = useAppStore((s) => Boolean(s.busy.vpn));
  const subscriptionBusy = useAppStore((s) => Boolean(s.busy.subscription));
  const scanStarting = useAppStore((s) => Boolean(s.busy.scan));
  const toggleBypass = useAppStore((s) => s.toggleBypass);
  const toggleVpn = useAppStore((s) => s.toggleVpn);
  const refreshSubscription = useAppStore((s) => s.refreshSubscription);
  const startScan = useAppStore((s) => s.startScan);
  const setActiveTab = useAppStore((s) => s.setActiveTab);
  const dismissNewNetwork = useAppStore((s) => s.dismissNewNetwork);

  // Special full-page system states (Section 8.3: screens 09, 12, 14, 15, 16)
  if (isBypassBinaryMissing(status)) return <AntivirusState />;
  if (status.offline) return <OfflineState />;
  if (status.whitelist_mode) return <WhitelistState />;

  const country = getEffectiveCountry(status);
  const countryName = country ? t(`countries.${country}`, { defaultValue: country }) : null;
  const ispName = status.network.isp || t('home.unknownIsp');

  if (status.first_run) {
    return (
      <div style={centeredBoxStyle}>
        <div style={{ ...stateIconBoxStyle, width: 64, height: 64, background: 'var(--bg-surface)', color: 'var(--text-primary)' }}>
          <Radar size={28} strokeWidth={1.5} />
        </div>
        <h1 style={{ ...stateTitleStyle, fontSize: 30, letterSpacing: '-0.75px' }}>{t('firstRun.title')}</h1>
        <p style={stateDescStyle}>{t('firstRun.subtitle')}</p>
        <div
          style={{
            width: 480,
            maxWidth: '100%',
            height: 46,
            padding: '0 14px',
            borderRadius: 'var(--radius-md)',
            background: 'var(--bg-surface)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            marginBottom: 20,
          }}
        >
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 10, fontSize: 13, fontWeight: 500 }}>
            <Globe size={15} strokeWidth={1.5} color="var(--text-secondary)" />
            <span>
              {countryName
                ? t('firstRun.detectedCountry', { country: countryName, isp: ispName })
                : t('firstRun.countryUnknown')}
            </span>
          </span>
          <button
            type="button"
            onClick={() => setActiveTab('settings')}
            style={{ fontSize: 12, fontWeight: 500, color: 'var(--text-secondary)' }}
          >
            {countryName ? t('firstRun.otherCountry') : t('firstRun.chooseCountry')}
          </button>
        </div>
        <button
          type="button"
          disabled={scanStarting}
          onClick={() => startScan('fast', 'fast')}
          style={{ ...primaryBtnStyle, height: 44, padding: '0 32px' }}
        >
          <Radar size={15} strokeWidth={1.6} />
          <span>{t('firstRun.startButton')}</span>
        </button>
        <p style={{ marginTop: 12, fontSize: 12, color: 'var(--text-tertiary)' }}>{t('firstRun.regionNote')}</p>
      </div>
    );
  }

  // Pinned services come from the service (Section 6.6); nothing is guessed here.
  const pinnedServices = getPinnedServices(status, catalog);
  const summary = summarizeServices(status, pinnedServices);
  const hero = getHeroState(status, summary);
  const isGamePaused = hero === 'paused';
  const bypassRunning = isBypassRunning(status);
  const bypassErr = hero === 'error' && status.bypass_error ? getBypassErrorInfo(status.bypass_error) : null;

  const vpnMissing = isVpnBinaryMissing(status);
  const vpnErr =
    status.vpn_on && status.vpn_error
      ? getVpnErrorInfo(status.vpn_error, { hasSubscription: Boolean(status.subscription) })
      : null;
  const selectedServer = status.vpn_servers.find((s) => s.selected) ?? null;

  const heroMode = isGamePaused ? 'panel-paused' : bypassRunning ? 'panel-on' : 'panel-off';

  let hint: string;
  if (hero === 'paused') hint = t('home.hintGamePause', { game: status.game_pause_active });
  else if (hero === 'off') hint = t('home.hintOff');
  else if (hero === 'error' && bypassErr) hint = t(bypassErr.textKey);
  else if (hero === 'checking') hint = t('home.hintChecking');
  else if (hero === 'needsCheck') hint = t('home.hintNeedsCheck');
  else if (hero === 'on') hint = t('home.hintNoPinned');
  else if (summary.viaVpn > 0) hint = t('home.hintWithVpn', { open: summary.open, total: summary.total, vpn: summary.viaVpn });
  else hint = t('home.hintDirect', { open: summary.open, total: summary.total });

  const runBypassAction = (action: BypassErrorAction) => {
    if (action === 'retry') void toggleBypass(true);
    else if (action === 'rescan') void startScan('fast', 'fast');
    else setActiveTab('settings');
  };
  const runVpnAction = (action: VpnErrorAction) => {
    if (action === 'retry') void toggleVpn(true);
    else if (action === 'refreshSub') void refreshSubscription();
    else setActiveTab('vpn');
  };

  const heroTitleColor =
    hero === 'paused'
      ? 'var(--badge-vpn-text)'
      : hero === 'error'
        ? 'var(--badge-err-text)'
        : hero === 'off'
          ? 'var(--text-muted-off)'
          : 'var(--text-primary)';

  let vpnBadgeVariant: BadgeVariant = 'idle';
  let vpnBadgeLabel = t('home.vpnNotSetBadge');
  if (vpnMissing) {
    vpnBadgeVariant = 'err';
    vpnBadgeLabel = t('home.vpnUnavailableBadge');
  } else if (vpnErr) {
    vpnBadgeVariant = 'err';
    vpnBadgeLabel = t('home.vpnErrorBadge');
  } else if (status.vpn_on) {
    vpnBadgeVariant = 'vpn';
    vpnBadgeLabel = t('home.vpnOnBadge');
  } else if (status.vpn_configured) {
    vpnBadgeLabel = t('home.vpnOffBadge');
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }}>
      <div
        className="scroll-area"
        style={{
          flex: 1,
          padding: '16px 40px 20px 40px',
          display: 'flex',
          flexDirection: 'column',
          gap: 20,
        }}
      >
        {/* Optional New Network Banner (Screen 10) */}
        {status.network.is_new_network && !dismissedNewNetwork && (
          <div
            style={{
              height: 44,
              padding: '0 10px 0 14px',
              borderRadius: 'var(--radius-md)',
              background: 'var(--bg-elevated)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              flexShrink: 0,
            }}
          >
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 10, fontSize: 13, fontWeight: 500 }}>
              <Wifi size={14} strokeWidth={1.5} />
              <span>
                {countryName ? t('home.newNetworkBanner', { country: countryName }) : t('home.newNetworkBannerPlain')}
              </span>
            </span>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <button
                type="button"
                disabled={scanStarting}
                onClick={() => startScan('fast', 'fast')}
                style={{
                  height: 28,
                  padding: '0 12px',
                  borderRadius: 'var(--radius-sm)',
                  background: 'var(--accent)',
                  color: 'var(--accent-fg)',
                  fontSize: 12,
                  fontWeight: 600,
                }}
              >
                {t('home.checkAction')}
              </button>
              <button
                type="button"
                aria-label={t('a11y.dismiss')}
                onClick={dismissNewNetwork}
                style={{ color: 'var(--text-tertiary)', padding: 4 }}
              >
                <X size={14} strokeWidth={1.5} />
              </button>
            </div>
          </div>
        )}

        {/* Top Asymmetric Rectangular Split: Left Obhod (Hero) + Right VPN */}
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'minmax(0, 1.96fr) minmax(216px, 1fr)',
            gap: 12,
            minHeight: 268,
            flexShrink: 0,
          }}
        >
          {/* Left Panel: Bypass Hero */}
          <section
            style={{
              position: 'relative',
              borderRadius: 'var(--radius-lg)',
              background: 'var(--bg-panel-hero)',
              padding: 24,
              display: 'flex',
              flexDirection: 'column',
              justifyContent: 'space-between',
              overflow: 'hidden',
            }}
          >
            <BypassArt on={heroMode === 'panel-on'} paused={heroMode === 'panel-paused'} anchorX={0.17} anchorY={0.54} />

            <div
              style={{
                position: 'relative',
                zIndex: 1,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
              }}
            >
              <span style={{ fontSize: 13, fontWeight: 500, color: 'var(--text-secondary)' }}>
                {t('home.bypassTitle')}
              </span>
              <span style={{ fontSize: 12, color: 'var(--text-tertiary)' }}>
                {t('home.ipUnchanged')}
              </span>
            </div>

            <div
              style={{
                position: 'relative',
                zIndex: 1,
                display: 'flex',
                alignItems: 'center',
                gap: 22,
              }}
            >
              <div style={{ position: 'relative', width: 124, height: 124, flexShrink: 0 }}>
                {/* Soft ambient glow behind square button (no rings/borders) */}
                <div
                  aria-hidden="true"
                  style={{
                    position: 'absolute',
                    inset: 6,
                    borderRadius: 16,
                    background: isGamePaused
                      ? 'rgba(210, 153, 34, 0.16)'
                      : hero === 'error'
                        ? 'var(--badge-err-bg)'
                        : status.bypass_on
                          ? 'var(--power-on-glow)'
                          : 'var(--power-off-glow)',
                    filter: 'blur(26px)',
                    pointerEvents: 'none',
                  }}
                />
                <button
                  type="button"
                  className={`press${heroMode === 'panel-on' ? ' breathe' : ''}`}
                  disabled={bypassBusy}
                  onClick={() => toggleBypass(!status.bypass_on || isGamePaused)}
                  style={{
                    position: 'relative',
                    width: 124,
                    height: 124,
                    borderRadius: 'var(--radius-square-btn)',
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
                    gap: 10,
                    transition: 'transform 120ms ease, background 180ms ease',
                  }}
                >
                  {isGamePaused ? (
                    <Pause size={28} strokeWidth={1.75} />
                  ) : (
                    <Power size={28} strokeWidth={1.75} />
                  )}
                  <span style={{ fontSize: 13, fontWeight: status.bypass_on ? 500 : 600 }}>
                    {isGamePaused
                      ? t('home.resume')
                      : status.bypass_on
                        ? t('home.disable')
                        : t('home.enable')}
                  </span>
                </button>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: 6, minWidth: 0 }}>
                <h1
                  style={{
                    margin: 0,
                    fontSize: 27,
                    fontWeight: 600,
                    letterSpacing: '-0.7px',
                    lineHeight: 1.12,
                    color: heroTitleColor,
                  }}
                >
                  {t(HERO_TITLE_KEY[hero])}
                </h1>
                <p
                  role={hero === 'error' ? 'alert' : undefined}
                  style={{
                    margin: 0,
                    fontSize: 12,
                    lineHeight: 1.45,
                    color: hero === 'error' ? 'var(--text-secondary)' : status.vpn_on ? 'var(--text-secondary)' : 'var(--text-tertiary)',
                  }}
                >
                  {hint}
                </p>
                {bypassErr && (
                  <div style={{ marginTop: 4 }}>
                    <button type="button" onClick={() => runBypassAction(bypassErr.action)} style={inlineActionStyle}>
                      <RefreshCw size={11} strokeWidth={1.6} />
                      <span>{t(BYPASS_ACTION_LABEL_KEY[bypassErr.action])}</span>
                    </button>
                  </div>
                )}
              </div>
            </div>

            <div style={{ height: 4 }} />
          </section>

          {/* Right Panel: Secondary VPN Companion */}
          <section
            style={{
              position: 'relative',
              overflow: 'hidden',
              isolation: 'isolate',
              borderRadius: 'var(--radius-lg)',
              background: status.vpn_on ? 'var(--bg-elevated-alt)' : 'var(--bg-surface)',
              padding: 20,
              display: 'flex',
              flexDirection: 'column',
              justifyContent: 'space-between',
            }}
          >
            <div
              aria-hidden="true"
              style={{
                position: 'absolute',
                right: -36,
                top: 28,
                width: 190,
                height: 150,
                zIndex: -1,
                opacity: status.vpn_on && !vpnErr ? 0.55 : 0.22,
                transition: 'opacity 600ms var(--ease-out)',
                pointerEvents: 'none',
              }}
            >
              <GlobeArt active={status.vpn_on && !vpnErr} radius={0.46} fontSize={7} />
            </div>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 7, fontSize: 13, fontWeight: 500 }}>
                <Shield
                  size={15}
                  strokeWidth={1.5}
                  color={status.vpn_on && !vpnErr ? 'var(--badge-vpn-text)' : 'var(--text-tertiary)'}
                />
                <span>{t('home.vpnTitle')}</span>
              </span>
              <StatusBadge variant={vpnBadgeVariant} label={vpnBadgeLabel} iconType="none" compact />
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
              <div
                style={{
                  fontSize: 18,
                  fontWeight: 600,
                  letterSpacing: '-0.35px',
                  color: status.vpn_configured && !vpnMissing ? 'var(--text-primary)' : 'var(--text-secondary)',
                }}
              >
                {vpnMissing
                  ? t('home.vpnUnavailable')
                  : !status.vpn_configured
                    ? t('home.vpnNotConfigured')
                    : selectedServer
                      ? selectedServer.name.split('·')[0].trim()
                      : t('vpn.autoFastest')}
              </div>
              <div
                style={{
                  fontSize: 12,
                  lineHeight: 1.45,
                  color: status.vpn_on ? 'var(--text-secondary)' : 'var(--text-tertiary)',
                }}
              >
                {vpnMissing ? (
                  t('home.vpnUnavailableDesc')
                ) : !status.vpn_configured ? (
                  t('home.vpnNotConfiguredDesc')
                ) : vpnErr ? (
                  <div role="alert" style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-start', gap: 6 }}>
                    <span style={{ display: 'inline-flex', gap: 6, color: 'var(--badge-err-text)' }}>
                      <TriangleAlert size={12} strokeWidth={1.7} style={{ flexShrink: 0, marginTop: 2 }} />
                      <span>{t(vpnErr.textKey)}</span>
                    </span>
                    <button
                      type="button"
                      disabled={(vpnErr.action === 'retry' && vpnBusy) || (vpnErr.action === 'refreshSub' && subscriptionBusy)}
                      onClick={() => runVpnAction(vpnErr.action)}
                      style={inlineActionStyle}
                    >
                      {t(VPN_ACTION_LABEL_KEY[vpnErr.action])}
                    </button>
                  </div>
                ) : (
                  <>
                    {selectedServer && (
                      <div>
                        {selectedServer.name}
                        {status.vpn_on && selectedServer.ping_ms
                          ? ` · ${t('badges.ms', { value: selectedServer.ping_ms })}`
                          : ''}
                      </div>
                    )}
                    <div>
                      {status.settings.vpn_scope === 'all'
                        ? t('home.vpnModeAll')
                        : t('home.vpnModeBlocked')}
                    </div>
                  </>
                )}
              </div>
            </div>

            <button
              type="button"
              disabled={vpnBusy}
              onClick={() => {
                if (status.vpn_on) void toggleVpn(false);
                else if (vpnMissing || !status.vpn_configured) setActiveTab('vpn');
                else void toggleVpn(true);
              }}
              style={{
                width: '100%',
                height: 44,
                borderRadius: 'var(--radius-md)',
                background: status.vpn_on && !vpnErr ? 'var(--badge-vpn-bg)' : 'var(--bg-elevated)',
                color: status.vpn_on && !vpnErr ? 'var(--badge-vpn-text)' : 'var(--text-primary)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                gap: 8,
                fontSize: 13,
                fontWeight: 500,
              }}
            >
              {!status.vpn_configured && !vpnMissing ? (
                <Plus size={14} strokeWidth={1.6} />
              ) : (
                <Shield size={14} strokeWidth={1.6} />
              )}
              <span>
                {vpnMissing && !status.vpn_on
                  ? t('services.details')
                  : !status.vpn_configured
                    ? t('home.vpnAddLink')
                    : status.vpn_on
                      ? t('home.vpnDisable')
                      : t('home.vpnEnable')}
              </span>
            </button>
          </section>
        </div>

        {/* Dedicated Scalable Services Section (3-column uniform grid) */}
        <section style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <span style={{ fontSize: 12, fontWeight: 500, color: 'var(--text-tertiary)' }}>
                {t('home.servicesHeading')}
              </span>
              <span style={{ fontSize: 12, color: 'var(--text-count)' }}>
                {status.bypass_on || status.vpn_on
                  ? t('home.servicesCount', { open: summary.open, total: summary.total })
                  : summary.total}
              </span>
            </div>
            <button
              type="button"
              onClick={() => setActiveTab('services')}
              style={{ fontSize: 12, color: 'var(--text-tertiary)' }}
            >
              {t('home.allServices')}
            </button>
          </div>

          {pinnedServices.length === 0 ? (
            <div
              style={{
                height: 42,
                padding: '0 14px',
                borderRadius: 'var(--radius-md)',
                background: 'var(--bg-surface)',
                color: 'var(--text-tertiary)',
                display: 'flex',
                alignItems: 'center',
                fontSize: 12,
              }}
            >
              {t('home.noPinned')}
            </div>
          ) : (
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(3, minmax(0, 1fr))',
                gap: 8,
              }}
            >
              {pinnedServices.map((svc) => {
                const rt = status.services[svc.id];
                const tile = getTileStatus(status, rt);
                const vpnTile = tile === 'vpn_works' || tile === 'needs_vpn';
                let bg = 'var(--badge-idle-bg)';
                let fg = 'var(--badge-idle-text)';
                if (tile === 'works') {
                  bg = 'var(--badge-ok-bg)';
                  fg = 'var(--badge-ok-text)';
                } else if (vpnTile) {
                  bg = 'var(--badge-vpn-bg)';
                  fg = 'var(--badge-vpn-text)';
                } else if (tile === 'failed') {
                  bg = 'var(--badge-err-bg)';
                  fg = 'var(--badge-err-text)';
                }

                return (
                  <button
                    key={svc.id}
                    type="button"
                    className="lift"
                    title={tile === 'failed' ? `${svc.name[lang]} — ${t('badges.failed')}` : undefined}
                    onClick={() => {
                      if (vpnTile) {
                        if (status.vpn_configured && !status.vpn_on) void toggleVpn(true);
                        else setActiveTab('vpn');
                      } else {
                        setActiveTab('services');
                      }
                    }}
                    style={{
                      height: 42,
                      padding: '0 14px',
                      borderRadius: 'var(--radius-md)',
                      background: bg,
                      color: fg,
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      textAlign: 'left',
                    }}
                  >
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 9, minWidth: 0 }}>
                      <ServiceIcon name={svc.icon} size={14} />
                      <span
                        style={{
                          fontSize: 13,
                          fontWeight: 500,
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap',
                        }}
                      >
                        {svc.name[lang]}
                      </span>
                    </span>

                    {tile === 'works' && <Check size={13} strokeWidth={1.75} aria-hidden="true" />}
                    {tile === 'checking' && (
                      <LoaderCircle size={13} strokeWidth={1.6} className="icon-spin" aria-label={t('badges.scanning')} />
                    )}
                    {tile === 'failed' && <X size={13} strokeWidth={1.75} aria-label={t('badges.failed')} />}
                    {tile === 'vpn_works' && (
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 3, fontSize: 11, fontWeight: 500 }}>
                        <Shield size={11} strokeWidth={1.6} />
                        <span>VPN</span>
                      </span>
                    )}
                    {tile === 'needs_vpn' && (
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 3, fontSize: 11, fontWeight: 500 }}>
                        <span>VPN</span>
                        <ArrowUpRight size={11} strokeWidth={1.6} />
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          )}
        </section>
      </div>

      {/* Quiet Footer */}
      <footer
        style={{
          height: 'var(--footer-height)',
          padding: '0 40px',
          borderTop: '1px solid var(--border-subtle)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexShrink: 0,
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12 }}>
          <span style={{ color: 'var(--text-secondary)' }}>
            {countryName ? `${ispName} · ${countryName}` : ispName}
          </span>
          <span style={{ color: 'var(--text-tertiary)' }}>·</span>
          <span style={{ color: 'var(--text-tertiary)' }}>
            {status.network.last_scan_at
              ? t('home.footerChecked', { ago: formatRelativeTime(status.network.last_scan_at, lang) })
              : t('home.footerNeverChecked')}
          </span>
        </div>

        <button
          type="button"
          disabled={scanStarting}
          onClick={() => startScan('fast', 'fast')}
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: 6,
            padding: '4px 8px',
            borderRadius: 'var(--radius-sm)',
            fontSize: 12,
            fontWeight: 500,
            color: 'var(--text-secondary)',
          }}
        >
          <RefreshCw size={12} strokeWidth={1.6} />
          <span>{t('home.rescan')}</span>
        </button>
      </footer>
    </div>
  );
};

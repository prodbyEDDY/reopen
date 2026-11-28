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
  ShieldAlert,
  WifiOff,
  Wrench,
  ShieldCheck,
} from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useAppStore } from '@/store/useAppStore';
import { StatusBadge } from '@/components/StatusBadge';
import { AsciiCanvas } from '@/components/AsciiCanvas';
import { ServiceIcon } from '@/components/ServiceIcon';
import { formatRelativeTime } from '@/i18n';

export const HomeScreen: React.FC = () => {
  const { t, i18n } = useTranslation();
  const lang = i18n.language.startsWith('ru') ? 'ru' : 'en';
  const {
    status,
    catalog,
    serviceConnected,
    dismissedNewNetwork,
    toggleBypass,
    toggleVpn,
    startScan,
    setActiveTab,
    dismissNewNetwork,
    repairService,
  } = useAppStore();

  // Special full-page system states (Section 8.3: screens 09, 12, 14, 15, 16)
  if (!serviceConnected) {
    return (
      <div style={centeredBoxStyle}>
        <div style={{ ...stateIconBoxStyle, background: 'var(--badge-err-bg)', color: 'var(--badge-err-text)' }}>
          <Wrench size={24} strokeWidth={1.5} />
        </div>
        <h1 style={stateTitleStyle}>{t('states.serviceDownTitle')}</h1>
        <p style={stateDescStyle}>{t('states.serviceDownDesc')}</p>
        <button type="button" onClick={() => repairService()} style={primaryBtnStyle}>
          <ShieldCheck size={15} strokeWidth={1.6} />
          <span>{t('states.repairButton')}</span>
        </button>
      </div>
    );
  }

  if (status.missing_binaries.length > 0) {
    return (
      <div style={centeredBoxStyle}>
        <div style={{ ...stateIconBoxStyle, background: 'var(--badge-err-bg)', color: 'var(--badge-err-text)' }}>
          <ShieldAlert size={24} strokeWidth={1.5} />
        </div>
        <h1 style={stateTitleStyle}>{t('states.avTitle')}</h1>
        <p style={stateDescStyle}>{t('states.avDesc')}</p>
        <div
          style={{
            width: 470,
            maxWidth: '100%',
            padding: 16,
            borderRadius: 'var(--radius-md)',
            background: 'var(--bg-surface)',
            display: 'flex',
            flexDirection: 'column',
            gap: 8,
            marginBottom: 18,
            textAlign: 'left',
            fontSize: 12,
          }}
        >
          <span>{t('states.avStep1')}</span>
          <span>{t('states.avStep2')}</span>
          <span>{t('states.avStep3')}</span>
        </div>
        <button type="button" onClick={() => startScan('fast', 'fast')} style={primaryBtnStyle}>
          <span>{t('states.avCheckFiles')}</span>
        </button>
      </div>
    );
  }

  if (status.offline) {
    return (
      <div style={centeredBoxStyle}>
        <div style={{ ...stateIconBoxStyle, background: 'var(--bg-surface)', color: 'var(--text-secondary)' }}>
          <WifiOff size={24} strokeWidth={1.5} />
        </div>
        <h1 style={stateTitleStyle}>{t('states.offlineTitle')}</h1>
        <p style={stateDescStyle}>{t('states.offlineDesc')}</p>
        <button type="button" onClick={() => startScan('fast', 'fast')} style={primaryBtnStyle}>
          <RefreshCw size={14} strokeWidth={1.6} />
          <span>{t('states.retry')}</span>
        </button>
      </div>
    );
  }

  if (status.whitelist_mode) {
    return (
      <div style={centeredBoxStyle}>
        <div style={{ ...stateIconBoxStyle, background: 'var(--badge-err-bg)', color: 'var(--badge-err-text)' }}>
          <ShieldAlert size={24} strokeWidth={1.5} />
        </div>
        <h1 style={stateTitleStyle}>{t('states.whitelistTitle')}</h1>
        <p style={stateDescStyle}>{t('states.whitelistDesc')}</p>
        <button type="button" onClick={() => startScan('fast', 'fast')} style={secondaryBtnStyle}>
          <RefreshCw size={14} strokeWidth={1.6} />
          <span>{t('states.retry')}</span>
        </button>
      </div>
    );
  }

  const effectiveCountry = status.settings.country_override || status.network.country_code || 'VN';
  const countryName = t(`countries.${effectiveCountry}`, { defaultValue: effectiveCountry });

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
            <span>{t('firstRun.detectedCountry', { country: countryName, isp: status.network.isp || t('home.unknownIsp') })}</span>
          </span>
          <button
            type="button"
            onClick={() => setActiveTab('settings')}
            style={{ fontSize: 12, fontWeight: 500, color: 'var(--text-secondary)' }}
          >
            {t('firstRun.otherCountry')}
          </button>
        </div>
        <button type="button" onClick={() => startScan('fast', 'fast')} style={{ ...primaryBtnStyle, height: 44, padding: '0 32px' }}>
          <Radar size={15} strokeWidth={1.6} />
          <span>{t('firstRun.startButton')}</span>
        </button>
        <p style={{ marginTop: 12, fontSize: 12, color: 'var(--text-tertiary)' }}>{t('firstRun.regionNote')}</p>
      </div>
    );
  }

  // Pinned 6 services for 3x2 grid sorted by country pinRank (Section 6.6)
  const pinnedServices = catalog
    .filter((s) => status.services[s.id]?.pinned)
    .sort((a, b) => (a.regions[effectiveCountry]?.pinRank ?? 99) - (b.regions[effectiveCountry]?.pinRank ?? 99))
    .slice(0, 6);
  const displayServices =
    pinnedServices.length > 0
      ? pinnedServices
      : catalog
          .filter((s) => s.regions[effectiveCountry])
          .sort((a, b) => (a.regions[effectiveCountry]?.pinRank ?? 99) - (b.regions[effectiveCountry]?.pinRank ?? 99))
          .slice(0, 6);

  const openViaVpn = displayServices.filter((s) => {
    const rt = status.services[s.id];
    return status.vpn_on && (rt?.route === 'vpn' || rt?.state === 'need_vpn' || rt?.state === 'geo_block');
  }).length;
  const openDirectBypass = displayServices.filter((s) => {
    const rt = status.services[s.id];
    const vpnOnly = rt?.route === 'vpn' || rt?.state === 'need_vpn' || rt?.state === 'geo_block';
    return status.bypass_on && !vpnOnly;
  }).length;
  const totalOpen = openDirectBypass + openViaVpn;

  const isGamePaused = Boolean(status.game_pause_active);
  const selectedServer = status.vpn_servers.find((s) => s.selected) ?? status.vpn_servers[0] ?? null;

  const heroMode = isGamePaused ? 'panel-paused' : status.bypass_on ? 'panel-on' : 'panel-off';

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
              <span>{t('home.newNetworkBanner', { country: countryName, isp: status.network.isp })}</span>
            </span>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <button
                type="button"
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
            <AsciiCanvas
              mode={heroMode}
              width={448}
              height={268}
              style={{ position: 'absolute', inset: 0, width: '100%', height: '100%' }}
            />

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
                      : status.bypass_on
                        ? 'var(--power-on-glow)'
                        : 'var(--power-off-glow)',
                    filter: 'blur(26px)',
                    pointerEvents: 'none',
                  }}
                />
                <button
                  type="button"
                  onClick={() => toggleBypass(!status.bypass_on || isGamePaused)}
                  style={{
                    position: 'relative',
                    width: 124,
                    height: 124,
                    borderRadius: 'var(--radius-square-btn)',
                    background: isGamePaused
                      ? 'var(--bg-elevated)'
                      : status.bypass_on
                        ? 'var(--power-on-bg)'
                        : 'var(--accent)',
                    color: isGamePaused
                      ? 'var(--badge-vpn-text)'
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
                    color: isGamePaused
                      ? 'var(--badge-vpn-text)'
                      : status.bypass_on
                        ? 'var(--text-primary)'
                        : 'var(--text-muted-off)',
                  }}
                >
                  {isGamePaused
                    ? t('home.statusGamePause')
                    : status.bypass_on
                      ? t('home.statusWorking')
                      : t('home.statusOff')}
                </h1>
                <p
                  style={{
                    margin: 0,
                    fontSize: 12,
                    lineHeight: 1.45,
                    color: status.vpn_on ? 'var(--text-secondary)' : 'var(--text-tertiary)',
                  }}
                >
                  {isGamePaused
                    ? t('home.hintGamePause', { game: status.game_pause_active })
                    : !status.bypass_on
                      ? t('home.hintOff')
                      : openViaVpn > 0
                        ? t('home.hintWithVpn', {
                            open: totalOpen,
                            total: displayServices.length,
                            vpn: openViaVpn,
                          })
                        : t('home.hintDirect', {
                            open: openDirectBypass,
                            total: displayServices.length,
                          })}
                </p>
              </div>
            </div>

            <div style={{ height: 4 }} />
          </section>

          {/* Right Panel: Secondary VPN Companion */}
          <section
            style={{
              borderRadius: 'var(--radius-lg)',
              background: status.vpn_on ? 'var(--bg-elevated-alt)' : 'var(--bg-surface)',
              padding: 20,
              display: 'flex',
              flexDirection: 'column',
              justifyContent: 'space-between',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 7, fontSize: 13, fontWeight: 500 }}>
                <Shield
                  size={15}
                  strokeWidth={1.5}
                  color={status.vpn_on ? 'var(--badge-vpn-text)' : 'var(--text-tertiary)'}
                />
                <span>{t('home.vpnTitle')}</span>
              </span>
              <StatusBadge
                variant={status.vpn_on ? 'vpn' : 'idle'}
                label={
                  status.vpn_on
                    ? t('home.vpnOnBadge')
                    : status.vpn_configured
                      ? t('home.vpnOffBadge')
                      : t('home.vpnNotSetBadge')
                }
                iconType="none"
                compact
              />
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
              <div
                style={{
                  fontSize: 18,
                  fontWeight: 600,
                  letterSpacing: '-0.35px',
                  color: status.vpn_configured ? 'var(--text-primary)' : 'var(--text-secondary)',
                }}
              >
                {status.vpn_configured && selectedServer
                  ? selectedServer.name.split('·')[0].trim()
                  : t('home.vpnNotConfigured')}
              </div>
              <div
                style={{
                  fontSize: 12,
                  lineHeight: 1.45,
                  color: status.vpn_on ? 'var(--text-secondary)' : 'var(--text-tertiary)',
                }}
              >
                {!status.vpn_configured ? (
                  t('home.vpnNotConfiguredDesc')
                ) : (
                  <>
                    <div>
                      {selectedServer?.name}
                      {status.vpn_on && selectedServer?.ping_ms
                        ? ` · ${t('badges.ms', { value: selectedServer.ping_ms })}`
                        : ''}
                    </div>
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
              onClick={() => (status.vpn_configured ? toggleVpn(!status.vpn_on) : setActiveTab('vpn'))}
              style={{
                width: '100%',
                height: 44,
                borderRadius: 'var(--radius-md)',
                background: status.vpn_on ? 'var(--badge-vpn-bg)' : 'var(--bg-elevated)',
                color: status.vpn_on ? 'var(--badge-vpn-text)' : 'var(--text-primary)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                gap: 8,
                fontSize: 13,
                fontWeight: 500,
              }}
            >
              {!status.vpn_configured ? (
                <Plus size={14} strokeWidth={1.6} />
              ) : (
                <Shield size={14} strokeWidth={1.6} />
              )}
              <span>
                {!status.vpn_configured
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
                {status.bypass_on
                  ? t('home.servicesCount', { open: totalOpen, total: displayServices.length })
                  : displayServices.length}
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

          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(3, minmax(0, 1fr))',
              gap: 8,
            }}
          >
            {displayServices.map((svc) => {
              const rt = status.services[svc.id];
              const isVpnOnly = rt?.route === 'vpn' || rt?.state === 'need_vpn' || rt?.state === 'geo_block';
              let bg = 'var(--badge-idle-bg)';
              let fg = 'var(--badge-idle-text)';
              if (status.bypass_on || status.vpn_on) {
                if (isVpnOnly) {
                  bg = 'var(--badge-vpn-bg)';
                  fg = 'var(--badge-vpn-text)';
                } else if (status.bypass_on) {
                  bg = 'var(--badge-ok-bg)';
                  fg = 'var(--badge-ok-text)';
                }
              }

              return (
                <button
                  key={svc.id}
                  type="button"
                  onClick={() => {
                    if (isVpnOnly) {
                      if (status.vpn_configured && !status.vpn_on) toggleVpn(true);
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

                  {(status.bypass_on || status.vpn_on) && !isVpnOnly && (
                    <Check size={13} strokeWidth={1.75} aria-hidden="true" />
                  )}

                  {(status.bypass_on || status.vpn_on) && isVpnOnly && (
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 3, fontSize: 11, fontWeight: 500 }}>
                      {status.vpn_on ? (
                        <>
                          <Shield size={11} strokeWidth={1.6} />
                          <span>VPN</span>
                        </>
                      ) : (
                        <>
                          <span>VPN</span>
                          <ArrowUpRight size={11} strokeWidth={1.6} />
                        </>
                      )}
                    </span>
                  )}
                </button>
              );
            })}
          </div>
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
            {status.network.isp || t('home.unknownIsp')} · {countryName}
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

const centeredBoxStyle: React.CSSProperties = {
  flex: 1,
  display: 'flex',
  flexDirection: 'column',
  alignItems: 'center',
  justifyContent: 'center',
  padding: '0 48px 24px 48px',
  textAlign: 'center',
};

const stateIconBoxStyle: React.CSSProperties = {
  width: 56,
  height: 56,
  borderRadius: 12,
  display: 'flex',
  alignItems: 'center',
  justifyContent: 'center',
  marginBottom: 18,
};

const stateTitleStyle: React.CSSProperties = {
  margin: '0 0 8px 0',
  fontSize: 25,
  fontWeight: 600,
  letterSpacing: '-0.6px',
  maxWidth: 480,
};

const stateDescStyle: React.CSSProperties = {
  margin: '0 0 22px 0',
  fontSize: 13,
  lineHeight: 1.5,
  color: 'var(--text-secondary)',
  maxWidth: 460,
};

const primaryBtnStyle: React.CSSProperties = {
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

const secondaryBtnStyle: React.CSSProperties = {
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

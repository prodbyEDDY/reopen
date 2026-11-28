import React from 'react';
import { Timer, Check, Power, Shield, RefreshCw, TriangleAlert, ArrowUpRight, Radar, X } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useAppStore } from '@/store/useAppStore';
import { StatusBadge } from '@/components/StatusBadge';
import { AsciiCanvas } from '@/components/AsciiCanvas';
import { ServiceIcon } from '@/components/ServiceIcon';
import { AntivirusState, OfflineState, WhitelistState } from '@/components/SystemStates';
import { StatePanel, centeredBoxStyle, primaryBtnStyle, secondaryBtnStyle } from '@/components/StatePanel';
import {
  badgeForState,
  getEffectiveCountry,
  getItemState,
  getServiceName,
  getUncheckedServiceIds,
  isBypassBinaryMissing,
  isVpnBinaryMissing,
} from '@/lib/status';
import type { CatalogService, ServiceState } from '@/types';

/** Scan targets in display order: catalog services by the country's pin rank, then custom domains. */
function orderScanIds(ids: string[], catalog: CatalogService[], country: string | null): string[] {
  const rank = (id: string) => {
    const svc = catalog.find((s) => s.id === id);
    if (!svc) return 10_000;
    return (country ? svc.regions[country]?.pinRank : undefined) ?? 1_000;
  };
  return [...ids].sort((a, b) => rank(a) - rank(b) || a.localeCompare(b));
}

export const ScanScreen: React.FC = () => {
  const { t, i18n } = useTranslation();
  const lang = i18n.language.startsWith('ru') ? 'ru' : 'en';
  const status = useAppStore((s) => s.status);
  const catalog = useAppStore((s) => s.catalog);
  const scan = useAppStore((s) => s.scan);
  const scanConflict = useAppStore((s) => s.scanConflict);
  const scanStarting = useAppStore((s) => Boolean(s.busy.scan));
  const bypassBusy = useAppStore((s) => Boolean(s.busy.bypass));
  const vpnBusy = useAppStore((s) => Boolean(s.busy.vpn));
  const startScan = useAppStore((s) => s.startScan);
  const cancelScan = useAppStore((s) => s.cancelScan);
  const toggleBypass = useAppStore((s) => s.toggleBypass);
  const toggleVpn = useAppStore((s) => s.toggleVpn);
  const setActiveTab = useAppStore((s) => s.setActiveTab);

  const country = getEffectiveCountry(status);
  const countryName = country ? t(`countries.${country}`, { defaultValue: country }) : null;
  const ispName = status.network.isp || t('home.unknownIsp');
  const networkLabel = countryName ? `${ispName} · ${countryName}` : ispName;
  const nameOf = (id: string) => getServiceName(id, catalog, lang);
  const iconOf = (id: string) => catalog.find((s) => s.id === id)?.icon ?? 'globe';

  const scanning = scan.active || scan.starting;

  if (!scanning && isBypassBinaryMissing(status)) return <AntivirusState />;

  // Conflict state (Screen 13): the service refused to start the scan.
  if (!scanning && scanConflict) {
    return (
      <StatePanel
        icon={<TriangleAlert size={24} strokeWidth={1.5} />}
        tone="vpn"
        title={t('states.conflictTitle')}
        description={status.conflicts.length > 0 ? t('states.conflictDesc') : t('states.conflictGone')}
      >
        {status.conflicts.length > 0 && (
          <div
            style={{
              width: 460,
              maxWidth: '100%',
              display: 'flex',
              flexDirection: 'column',
              gap: 2,
              borderRadius: 'var(--radius-md)',
              overflow: 'hidden',
              marginBottom: 20,
            }}
          >
            {status.conflicts.map((proc) => (
              <div
                key={`${proc.process_name}:${proc.reason_code}`}
                style={{
                  height: 48,
                  padding: '0 14px',
                  background: 'var(--bg-surface)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  textAlign: 'left',
                }}
              >
                <div>
                  <div style={{ fontSize: 13, fontWeight: 500 }}>{proc.display_name}</div>
                  <div style={{ fontSize: 11, fontFamily: 'var(--font-mono)', color: 'var(--text-tertiary)' }}>
                    {proc.process_name}
                  </div>
                </div>
                <StatusBadge variant="vpn" label={t('badges.active')} iconType="none" />
              </div>
            ))}
          </div>
        )}
        <div style={{ display: 'flex', gap: 10 }}>
          <button
            type="button"
            disabled={scanStarting}
            onClick={() => startScan(scanConflict.scope, scanConflict.depth, scanConflict.serviceId, false)}
            style={primaryBtnStyle}
          >
            {t('states.conflictRecheck')}
          </button>
          <button
            type="button"
            disabled={scanStarting}
            onClick={() => startScan(scanConflict.scope, scanConflict.depth, scanConflict.serviceId, true)}
            style={{ ...secondaryBtnStyle, color: 'var(--text-secondary)' }}
          >
            {t('states.conflictIgnore')}
          </button>
        </div>
      </StatePanel>
    );
  }

  // Screen 04 — Active Scanning with Full-Height Green ASCII Progress Fill
  if (scanning) {
    const ids = orderScanIds(Object.keys(scan.serviceStates), catalog, country);
    const current = scan.currentServiceId ? nameOf(scan.currentServiceId) : null;
    let phrase: string;
    if (!current) phrase = scan.done === 0 ? t('scan.preparingPhrase') : t('scan.checkingGenericPhrase');
    else if (scan.foundWorkingCount > 0)
      phrase = t('scan.checkingFoundPhrase', { service: current, count: scan.foundWorkingCount });
    else phrase = t('scan.checkingPhrase', { service: current });

    let eta: string;
    if (scan.etaSeconds === null || scan.total === 0) eta = t('scan.etaUnknown');
    else if (scan.etaSeconds <= 0) eta = t('scan.etaAlmostDone');
    else if (scan.etaSeconds < 60) eta = t('scan.etaSeconds', { sec: scan.etaSeconds });
    else eta = t('scan.etaMinutes', { min: Math.round(scan.etaSeconds / 60) });

    return (
      <div style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }}>
        <div className="scroll-area" style={{ flex: 1, padding: '12px 40px 20px 40px', display: 'flex', flexDirection: 'column', gap: 20 }}>
          {/* Progress Hero */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div style={{ display: 'flex', alignItems: 'flex-end', justifyContent: 'space-between' }}>
              <div style={{ display: 'flex', alignItems: 'flex-end', gap: 12 }}>
                <span style={{ fontSize: 38, fontWeight: 600, letterSpacing: '-1px', lineHeight: 1 }}>
                  {scan.percent}%
                </span>
                {scan.total > 0 && (
                  <span style={{ fontSize: 13, color: 'var(--text-tertiary)', paddingBottom: 4 }}>
                    {t('scan.progressCount', { done: scan.done, total: scan.total })}
                  </span>
                )}
              </div>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 13, color: 'var(--text-secondary)', paddingBottom: 4 }}>
                <Timer size={13} strokeWidth={1.5} color="var(--text-tertiary)" />
                <span>{eta}</span>
              </span>
            </div>

            <div role="status" style={{ fontSize: 15, fontWeight: 500, letterSpacing: '-0.15px', color: '#D8DCE2' }}>
              {phrase}
            </div>

            {/* Full-Height Green Fill + Inverted ASCII Progress Band */}
            <div
              style={{
                width: '100%',
                height: 76,
                borderRadius: 'var(--radius-md)',
                background: 'var(--bg-surface)',
                overflow: 'hidden',
              }}
            >
              <AsciiCanvas
                mode="scan"
                width={688}
                height={76}
                progress={scan.percent / 100}
                style={{ width: '100%', height: '100%' }}
              />
            </div>
          </div>

          {/* Services Progress Rows (borderless, right status badges) — exactly what the service checks */}
          {ids.length > 0 && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 2, borderRadius: 'var(--radius-md)', overflow: 'hidden' }}>
              {ids.map((id) => {
                const st = scan.serviceStates[id] ?? 'waiting';
                const isCurrent = id === scan.currentServiceId || st === 'scanning';
                const badge = st === 'ok' ? { variant: 'ok' as const, labelKey: 'badges.ok' } : badgeForState(st);
                return (
                  <div
                    key={id}
                    style={{
                      minHeight: 46,
                      padding: '0 16px',
                      background: isCurrent ? 'var(--bg-elevated)' : 'var(--bg-surface)',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      flexShrink: 0,
                    }}
                  >
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 12, minWidth: 0 }}>
                      <ServiceIcon name={iconOf(id)} size={15} />
                      <span
                        style={{
                          fontSize: 13,
                          fontWeight: isCurrent ? 500 : 400,
                          color: isCurrent ? 'var(--text-primary)' : '#D4D7DD',
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap',
                        }}
                      >
                        {nameOf(id)}
                      </span>
                    </span>
                    <StatusBadge variant={badge.variant} label={t(badge.labelKey)} />
                  </div>
                );
              })}
            </div>
          )}
        </div>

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
          <span style={{ fontSize: 12, color: 'var(--text-tertiary)' }}>{networkLabel}</span>
          <button
            type="button"
            disabled={scan.cancelling || !scan.active}
            onClick={() => cancelScan()}
            style={{
              height: 30,
              padding: '0 12px',
              borderRadius: 'var(--radius-sm)',
              background: 'var(--bg-elevated)',
              color: 'var(--text-secondary)',
              fontSize: 12,
              fontWeight: 500,
            }}
          >
            {scan.cancelling ? t('scan.cancelling') : t('scan.cancel')}
          </button>
        </footer>
      </div>
    );
  }

  if (status.offline) return <OfflineState />;
  if (status.whitelist_mode) return <WhitelistState />;

  // Screen 05 — Completed Scan Results (560px aligned column), numbers from scanCompleted
  if (scan.completed) {
    const ids = orderScanIds(Object.keys(scan.serviceStates), catalog, country);
    const stateOf = (id: string): ServiceState => scan.serviceStates[id] ?? getItemState(status, id) ?? 'waiting';
    const failedIds = ids.filter((id) => stateOf(id) === 'failed');
    const vpnOnlyNames = scan.vpnOnlyIds.map(nameOf).join(', ');
    const nothingChecked = scan.total === 0;
    const bypassActive = status.bypass_on && !status.game_pause_active;
    // Turned-on services of this country the service has never checked (a fast scan covers only
    // part of them). Offered, never started automatically.
    const uncheckedCount = status.scanning ? 0 : getUncheckedServiceIds(status, catalog).length;
    const bigBtn: React.CSSProperties = { height: 42, padding: '0 36px', fontSize: 14 };

    return (
      <div style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }}>
        <div
          className="scroll-area"
          style={{
            flex: 1,
            display: 'flex',
            flexDirection: 'column',
            alignItems: 'center',
            padding: '12px 40px 20px 40px',
          }}
        >
          <div style={{ width: 560, maxWidth: '100%', margin: 'auto 0', display: 'flex', flexDirection: 'column', alignItems: 'center' }}>
            {/* Settled Green ASCII Strip */}
            <div
              style={{
                width: '100%',
                height: 50,
                borderRadius: 'var(--radius-md)',
                background: 'var(--badge-ok-bg)',
                overflow: 'hidden',
                marginBottom: 14,
              }}
            >
              <AsciiCanvas mode="settled" width={560} height={50} style={{ width: '100%', height: '100%' }} />
            </div>

            <div
              style={{
                width: 44,
                height: 44,
                borderRadius: 'var(--radius-lg)',
                background: 'var(--badge-ok-bg)',
                color: 'var(--badge-ok-text)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                marginBottom: 14,
              }}
            >
              <Check size={20} strokeWidth={1.75} />
            </div>

            <h1 style={{ margin: '0 0 6px 0', fontSize: 32, fontWeight: 600, letterSpacing: '-0.85px', textAlign: 'center' }}>
              {nothingChecked
                ? t('scan.doneNothingTitle')
                : t('scan.doneTitle', { ok: scan.foundWorkingCount, total: scan.total })}
            </h1>
            <p style={{ margin: '0 0 20px 0', fontSize: 12, color: 'var(--text-secondary)', textAlign: 'center' }}>
              {nothingChecked ? t('scan.doneNothingDesc') : t('scan.doneSubtitle', { isp: ispName })}
            </p>

            <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'center', gap: 10, marginBottom: 24 }}>
              {nothingChecked ? (
                <button type="button" onClick={() => setActiveTab('services')} style={primaryBtnStyle}>
                  <span>{t('home.allServices')}</span>
                </button>
              ) : bypassActive ? (
                <button type="button" onClick={() => setActiveTab('home')} style={{ ...primaryBtnStyle, ...bigBtn }}>
                  <span>{t('scan.goHome')}</span>
                </button>
              ) : (
                <button
                  type="button"
                  disabled={bypassBusy}
                  onClick={async () => {
                    if (await toggleBypass(true)) setActiveTab('home');
                  }}
                  style={{ ...primaryBtnStyle, ...bigBtn }}
                >
                  <Power size={16} strokeWidth={1.75} />
                  <span>{t('scan.enable')}</span>
                </button>
              )}
              {uncheckedCount > 0 && (
                <button
                  type="button"
                  disabled={scanStarting}
                  onClick={() => startScan('full', 'fast')}
                  style={{ ...secondaryBtnStyle, height: nothingChecked ? 40 : 42, color: 'var(--text-secondary)' }}
                >
                  <Radar size={15} strokeWidth={1.6} />
                  <span>{t('scan.checkRemaining', { count: uncheckedCount })}</span>
                </button>
              )}
            </div>

            {/* 560px Services Grid */}
            {ids.length > 0 && (
              <div style={{ width: '100%', display: 'flex', flexDirection: 'column', gap: 8 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12 }}>
                  <span style={{ color: 'var(--text-tertiary)', fontWeight: 500 }}>
                    {t('home.servicesHeading')}{' '}
                    <span style={{ color: 'var(--text-count)' }}>
                      {t('home.servicesCount', { open: scan.foundWorkingCount, total: scan.total })}
                    </span>
                  </span>
                  {scan.foundWorkingCount > 0 && (
                    <span style={{ color: 'var(--text-tertiary)' }}>{t('scan.doneReadyCaption')}</span>
                  )}
                </div>

                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, minmax(0, 1fr))', gap: 6 }}>
                  {ids.map((id) => {
                    const st = stateOf(id);
                    const works = st === 'ok' || st === 'direct';
                    const vpn = st === 'need_vpn' || st === 'geo_block';
                    const failed = st === 'failed';
                    const bg = works
                      ? 'var(--badge-ok-bg)'
                      : vpn
                        ? 'var(--badge-vpn-bg)'
                        : failed
                          ? 'var(--badge-err-bg)'
                          : 'var(--badge-idle-bg)';
                    const fg = works
                      ? 'var(--badge-ok-text)'
                      : vpn
                        ? 'var(--badge-vpn-text)'
                        : failed
                          ? 'var(--badge-err-text)'
                          : 'var(--badge-idle-text)';
                    return (
                      <div
                        key={id}
                        title={failed ? `${nameOf(id)} — ${t('badges.failed')}` : undefined}
                        style={{
                          height: 36,
                          padding: '0 12px',
                          borderRadius: 'var(--radius-sm)',
                          background: bg,
                          color: fg,
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          gap: 6,
                          fontSize: 12,
                          fontWeight: 500,
                        }}
                      >
                        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
                          <ServiceIcon name={iconOf(id)} size={13} />
                          <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{nameOf(id)}</span>
                        </span>
                        {vpn ? (
                          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 2, fontSize: 11 }}>
                            VPN <ArrowUpRight size={11} strokeWidth={1.6} />
                          </span>
                        ) : failed ? (
                          <X size={12} strokeWidth={1.75} aria-label={t('badges.failed')} />
                        ) : works ? (
                          <Check size={12} strokeWidth={1.75} aria-hidden="true" />
                        ) : null}
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {/* Aligned 560px Actionable Yellow VPN Banner */}
            {scan.vpnOnlyIds.length > 0 && (
              <div
                style={{
                  width: '100%',
                  minHeight: 48,
                  marginTop: 10,
                  padding: '8px 12px 8px 14px',
                  borderRadius: 'var(--radius-md)',
                  background: 'var(--badge-vpn-bg)',
                  color: 'var(--badge-vpn-text)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 12,
                }}
              >
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: 10, fontSize: 13, fontWeight: 500 }}>
                  <Shield size={16} strokeWidth={1.5} style={{ flexShrink: 0 }} />
                  <span>{t('scan.vpnNeededBanner', { services: vpnOnlyNames })}</span>
                </span>
                {!status.vpn_on && (
                  <button
                    type="button"
                    disabled={vpnBusy}
                    onClick={() => {
                      if (status.vpn_configured && !isVpnBinaryMissing(status)) void toggleVpn(true);
                      else setActiveTab('vpn');
                    }}
                    style={{
                      height: 30,
                      padding: '0 12px',
                      borderRadius: 'var(--radius-sm)',
                      background: 'var(--bg-elevated)',
                      color: 'var(--text-primary)',
                      fontSize: 12,
                      fontWeight: 500,
                      flexShrink: 0,
                    }}
                  >
                    {status.vpn_configured && !isVpnBinaryMissing(status) ? t('home.vpnEnable') : t('scan.setupVpn')}
                  </button>
                )}
              </div>
            )}

            {/* Some services still do not open: offer the deeper check (Section 5.1) */}
            {failedIds.length > 0 && (
              <div
                style={{
                  width: '100%',
                  minHeight: 48,
                  marginTop: 10,
                  padding: '8px 12px 8px 14px',
                  borderRadius: 'var(--radius-md)',
                  background: 'var(--badge-err-bg)',
                  color: 'var(--badge-err-text)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 12,
                }}
              >
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: 10, fontSize: 13, fontWeight: 500 }}>
                  <TriangleAlert size={16} strokeWidth={1.5} style={{ flexShrink: 0 }} />
                  <span>{t('scan.failedBanner', { services: failedIds.map(nameOf).join(', ') })}</span>
                </span>
                <button
                  type="button"
                  disabled={scanStarting}
                  onClick={() =>
                    failedIds.length === 1 ? startScan('single', 'deep', domainAwareId(failedIds[0], catalog)) : startScan('full', 'deep')
                  }
                  style={{
                    height: 30,
                    padding: '0 12px',
                    borderRadius: 'var(--radius-sm)',
                    background: 'var(--bg-elevated)',
                    color: 'var(--text-primary)',
                    fontSize: 12,
                    fontWeight: 500,
                    flexShrink: 0,
                  }}
                >
                  {t('scan.startDeepScan')}
                </button>
              </div>
            )}
          </div>
        </div>

        <footer
          style={{
            height: 'var(--footer-height)',
            padding: '0 40px',
            borderTop: '1px solid var(--border-subtle)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            fontSize: 12,
            flexShrink: 0,
          }}
        >
          <span style={{ color: 'var(--text-tertiary)' }}>
            {scan.durationSeconds > 0
              ? t('scan.durationFooter', { sec: scan.durationSeconds, isp: networkLabel })
              : networkLabel}
          </span>
          <button
            type="button"
            disabled={scanStarting}
            onClick={() => startScan('fast', 'fast')}
            style={{ display: 'inline-flex', alignItems: 'center', gap: 6, color: 'var(--text-secondary)', fontWeight: 500 }}
          >
            <RefreshCw size={12} strokeWidth={1.6} />
            <span>{t('scan.scanAgain')}</span>
          </button>
        </footer>
      </div>
    );
  }

  // Idle Scan Launcher
  return (
    <div style={centeredBoxStyle}>
      <div
        style={{
          width: 60,
          height: 60,
          borderRadius: 12,
          background: 'var(--bg-surface)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          marginBottom: 18,
        }}
      >
        <Radar size={26} strokeWidth={1.5} />
      </div>
      <h1 style={{ margin: '0 0 8px 0', fontSize: 28, fontWeight: 600, letterSpacing: '-0.7px' }}>
        {t('scan.idleTitle')}
      </h1>
      <p style={{ margin: '0 0 24px 0', fontSize: 13, color: 'var(--text-secondary)', maxWidth: 440, lineHeight: 1.5 }}>
        {t('scan.idleSubtitle')}
      </p>
      <div style={{ display: 'flex', gap: 10 }}>
        <button
          type="button"
          disabled={scanStarting}
          onClick={() => startScan('fast', 'fast')}
          style={{ ...primaryBtnStyle, height: 42, padding: '0 24px' }}
        >
          {t('scan.startFastScan')}
        </button>
        <button
          type="button"
          disabled={scanStarting}
          onClick={() => startScan('full', 'deep')}
          style={{ ...secondaryBtnStyle, height: 42, padding: '0 18px', color: 'var(--text-secondary)' }}
        >
          {t('scan.startDeepScan')}
        </button>
      </div>
    </div>
  );
};

/** Scan targets for custom domains are bare domains; single-scan requests need `domain:<d>`. */
function domainAwareId(id: string, catalog: CatalogService[]): string {
  return catalog.some((s) => s.id === id) || id.startsWith('domain:') ? id : `domain:${id}`;
}

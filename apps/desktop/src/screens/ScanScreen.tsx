import React from 'react';
import { Timer, Check, Power, Shield, RefreshCw, TriangleAlert, ArrowUpRight, Radar } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useAppStore } from '@/store/useAppStore';
import { StatusBadge, BadgeVariant } from '@/components/StatusBadge';
import { AsciiCanvas } from '@/components/AsciiCanvas';
import { ServiceIcon } from '@/components/ServiceIcon';

export const ScanScreen: React.FC = () => {
  const { t, i18n } = useTranslation();
  const lang = i18n.language.startsWith('ru') ? 'ru' : 'en';
  const { status, catalog, scan, startScan, cancelScan, toggleBypass, setActiveTab } = useAppStore();

  const effectiveCountry = status.settings.country_override || status.network.country_code || 'VN';
  const countryName = t(`countries.${effectiveCountry}`, { defaultValue: effectiveCountry });
  const ispLabel = `${status.network.isp || t('home.unknownIsp')} · ${countryName}`;

  // Conflict state (Screen 13)
  if (status.conflicts.length > 0 && !scan.active) {
    return (
      <div
        style={{
          flex: 1,
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'center',
          justifyContent: 'center',
          padding: '0 48px 24px 48px',
          textAlign: 'center',
        }}
      >
        <div
          style={{
            width: 56,
            height: 56,
            borderRadius: 12,
            background: 'var(--badge-vpn-bg)',
            color: 'var(--badge-vpn-text)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            marginBottom: 18,
          }}
        >
          <TriangleAlert size={24} strokeWidth={1.5} />
        </div>
        <h1 style={{ margin: '0 0 8px 0', fontSize: 24, fontWeight: 600, letterSpacing: '-0.55px' }}>
          {t('states.conflictTitle')}
        </h1>
        <p style={{ margin: '0 0 20px 0', fontSize: 13, color: 'var(--text-secondary)', maxWidth: 440, lineHeight: 1.45 }}>
          {t('states.conflictDesc')}
        </p>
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
              key={proc.process_name}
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
        <div style={{ display: 'flex', gap: 10 }}>
          <button
            type="button"
            onClick={() => startScan('fast', 'fast', undefined, false)}
            style={{
              height: 40,
              padding: '0 20px',
              borderRadius: 'var(--radius-md)',
              background: 'var(--accent)',
              color: 'var(--accent-fg)',
              fontSize: 13,
              fontWeight: 600,
            }}
          >
            {t('states.conflictRecheck')}
          </button>
          <button
            type="button"
            onClick={() => startScan('fast', 'fast', undefined, true)}
            style={{
              height: 40,
              padding: '0 16px',
              borderRadius: 'var(--radius-md)',
              background: 'var(--bg-elevated)',
              color: 'var(--text-secondary)',
              fontSize: 13,
              fontWeight: 500,
            }}
          >
            {t('states.conflictIgnore')}
          </button>
        </div>
      </div>
    );
  }

  const scanServices = catalog
    .filter((s) => status.services[s.id]?.pinned || s.regions[effectiveCountry]?.pinRank !== undefined)
    .sort((a, b) => (a.regions[effectiveCountry]?.pinRank ?? 99) - (b.regions[effectiveCountry]?.pinRank ?? 99))
    .slice(0, 6);

  // Screen 04 — Active Scanning with Full-Height Green ASCII Progress Fill
  if (scan.active || status.scanning) {
    const currentSvc = catalog.find((s) => s.id === scan.currentServiceId);
    const currentName = currentSvc ? currentSvc.name[lang] : scanServices[0]?.name[lang] ?? '…';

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
                <span style={{ fontSize: 13, color: 'var(--text-tertiary)', paddingBottom: 4 }}>
                  {t('scan.progressCount', { done: scan.done, total: scan.total || scanServices.length })}
                </span>
              </div>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 13, color: 'var(--text-secondary)', paddingBottom: 4 }}>
                <Timer size={13} strokeWidth={1.5} color="var(--text-tertiary)" />
                <span>
                  {scan.etaSeconds >= 45
                    ? t('scan.etaMinute')
                    : t('scan.etaSeconds', { sec: Math.max(5, scan.etaSeconds) })}
                </span>
              </span>
            </div>

            <div style={{ fontSize: 15, fontWeight: 500, letterSpacing: '-0.15px', color: '#D8DCE2' }}>
              {scan.foundWorkingCount > 0
                ? t('scan.checkingFoundPhrase', { service: currentName, count: scan.foundWorkingCount })
                : t('scan.checkingPhrase', { service: currentName })}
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

          {/* Services Progress Rows (borderless, right status badges) */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 2, borderRadius: 'var(--radius-md)', overflow: 'hidden' }}>
            {scanServices.map((svc) => {
              const st = scan.serviceStates[svc.id] ?? 'waiting';
              const isCurrent = svc.id === scan.currentServiceId || st === 'scanning';
              let variant: BadgeVariant = 'idle';
              let label = t('badges.waiting');
              if (st === 'ok' || st === 'direct') {
                variant = 'ok';
                label = t('badges.ok');
              } else if (st === 'scanning') {
                variant = 'scan';
                label = t('badges.scanning');
              } else if (st === 'need_vpn' || st === 'geo_block') {
                variant = 'vpn';
                label = t('badges.needVpn');
              } else if (st === 'failed') {
                variant = 'err';
                label = t('badges.failed');
              }
              return (
                <div
                  key={svc.id}
                  style={{
                    height: 46,
                    padding: '0 16px',
                    background: isCurrent ? 'var(--bg-elevated)' : 'var(--bg-surface)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                  }}
                >
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 12 }}>
                    <ServiceIcon name={svc.icon} size={15} />
                    <span
                      style={{
                        fontSize: 13,
                        fontWeight: isCurrent ? 500 : 400,
                        color: isCurrent ? 'var(--text-primary)' : '#D4D7DD',
                      }}
                    >
                      {svc.name[lang]}
                    </span>
                  </span>
                  <StatusBadge variant={variant} label={label} />
                </div>
              );
            })}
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
          }}
        >
          <span style={{ fontSize: 12, color: 'var(--text-tertiary)' }}>{ispLabel}</span>
          <button
            type="button"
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
            {t('scan.cancel')}
          </button>
        </footer>
      </div>
    );
  }

  // Screen 05 — Completed Scan Results (560px aligned column)
  if (scan.completed) {
    const vpnOnlyNames = scan.vpnOnlyIds
      .map((id) => catalog.find((s) => s.id === id)?.name[lang] ?? id)
      .join(', ');
    const workingCount = Math.max(0, scanServices.length - scan.vpnOnlyIds.length);

    return (
      <div style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }}>
        <div
          className="scroll-area"
          style={{
            flex: 1,
            display: 'flex',
            flexDirection: 'column',
            alignItems: 'center',
            justifyContent: 'center',
            padding: '12px 40px 20px 40px',
          }}
        >
          <div style={{ width: 560, maxWidth: '100%', display: 'flex', flexDirection: 'column', alignItems: 'center' }}>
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

            <h1 style={{ margin: '0 0 6px 0', fontSize: 32, fontWeight: 600, letterSpacing: '-0.85px' }}>
              {t('scan.doneTitle', { ok: workingCount, total: scanServices.length })}
            </h1>
            <p style={{ margin: '0 0 20px 0', fontSize: 12, color: 'var(--text-secondary)' }}>
              {t('scan.doneSubtitle', { isp: status.network.isp || t('home.unknownIsp') })}
            </p>

            <button
              type="button"
              onClick={async () => {
                await toggleBypass(true);
                setActiveTab('home');
              }}
              style={{
                height: 42,
                padding: '0 36px',
                borderRadius: 'var(--radius-md)',
                background: 'var(--accent)',
                color: 'var(--accent-fg)',
                display: 'inline-flex',
                alignItems: 'center',
                gap: 8,
                fontSize: 14,
                fontWeight: 600,
                marginBottom: 24,
              }}
            >
              <Power size={16} strokeWidth={1.75} />
              <span>{t('scan.enable')}</span>
            </button>

            {/* 560px Services 3x2 Grid */}
            <div style={{ width: '100%', display: 'flex', flexDirection: 'column', gap: 8 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12 }}>
                <span style={{ color: 'var(--text-tertiary)', fontWeight: 500 }}>
                  {t('home.servicesHeading')}{' '}
                  <span style={{ color: 'var(--text-count)' }}>
                    {t('home.servicesCount', { open: workingCount, total: scanServices.length })}
                  </span>
                </span>
                <span style={{ color: 'var(--text-tertiary)' }}>{t('scan.doneReadyCaption')}</span>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, minmax(0, 1fr))', gap: 6 }}>
                {scanServices.map((svc) => {
                  const isVpn = scan.vpnOnlyIds.includes(svc.id);
                  return (
                    <div
                      key={svc.id}
                      style={{
                        height: 36,
                        padding: '0 12px',
                        borderRadius: 'var(--radius-sm)',
                        background: isVpn ? 'var(--badge-vpn-bg)' : 'var(--badge-ok-bg)',
                        color: isVpn ? 'var(--badge-vpn-text)' : 'var(--badge-ok-text)',
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        fontSize: 12,
                        fontWeight: 500,
                      }}
                    >
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                        <ServiceIcon name={svc.icon} size={13} />
                        <span>{svc.name[lang]}</span>
                      </span>
                      {isVpn ? (
                        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 2, fontSize: 11 }}>
                          VPN <ArrowUpRight size={11} strokeWidth={1.6} />
                        </span>
                      ) : (
                        <Check size={12} strokeWidth={1.75} />
                      )}
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Aligned 560px Actionable Yellow VPN Banner */}
            {scan.vpnOnlyIds.length > 0 && (
              <div
                style={{
                  width: '100%',
                  height: 48,
                  marginTop: 10,
                  padding: '0 12px 0 14px',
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
                  <Shield size={16} strokeWidth={1.5} />
                  <span>{t('scan.vpnNeededBanner', { services: vpnOnlyNames })}</span>
                </span>
                <button
                  type="button"
                  onClick={() => setActiveTab('vpn')}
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
                  {t('scan.setupVpn')}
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
          }}
        >
          <span style={{ color: 'var(--text-tertiary)' }}>
            {t('scan.durationFooter', { sec: scan.durationSeconds || 52, isp: ispLabel })}
          </span>
          <button
            type="button"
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
    <div
      style={{
        flex: 1,
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        justifyContent: 'center',
        padding: '0 48px 24px 48px',
        textAlign: 'center',
      }}
    >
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
          onClick={() => startScan('fast', 'fast')}
          style={{
            height: 42,
            padding: '0 24px',
            borderRadius: 'var(--radius-md)',
            background: 'var(--accent)',
            color: 'var(--accent-fg)',
            fontSize: 13,
            fontWeight: 600,
          }}
        >
          {t('scan.startFastScan')}
        </button>
        <button
          type="button"
          onClick={() => startScan('full', 'deep')}
          style={{
            height: 42,
            padding: '0 18px',
            borderRadius: 'var(--radius-md)',
            background: 'var(--bg-elevated)',
            color: 'var(--text-secondary)',
            fontSize: 13,
            fontWeight: 500,
          }}
        >
          {t('scan.startDeepScan')}
        </button>
      </div>
    </div>
  );
};

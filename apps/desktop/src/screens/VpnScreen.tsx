import React, { useState } from 'react';
import { Link2, RefreshCw, Check, TriangleAlert, Timer } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useAppStore } from '@/store/useAppStore';
import { StatusBadge, BadgeVariant } from '@/components/StatusBadge';
import { ToggleSwitch } from '@/components/ToggleSwitch';
import { AsciiCanvas } from '@/components/AsciiCanvas';

export const VpnScreen: React.FC = () => {
  const { t } = useTranslation();
  const {
    status,
    vpnImportError,
    clipboardSuggestion,
    importVpn,
    refreshSubscription,
    selectServer,
    setVpnScope,
    updateSettings,
    setClipboardSuggestion,
  } = useAppStore();

  const [inputVal, setInputVal] = useState('');

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!inputVal.trim()) return;
    await importVpn(inputVal);
    setInputVal('');
  };

  const renderInputBlock = (maxWidth?: number) => (
    <div style={{ width: '100%', maxWidth, display: 'flex', flexDirection: 'column', gap: 8 }}>
      {clipboardSuggestion && (
        <div
          style={{
            padding: '8px 12px',
            borderRadius: 'var(--radius-md)',
            background: 'var(--bg-elevated)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            fontSize: 12,
          }}
        >
          <span style={{ color: 'var(--text-secondary)' }}>{t('vpn.clipboardBanner')}</span>
          <div style={{ display: 'flex', gap: 8 }}>
            <button
              type="button"
              onClick={() => importVpn(clipboardSuggestion)}
              style={{
                padding: '4px 10px',
                borderRadius: 'var(--radius-sm)',
                background: 'var(--accent)',
                color: 'var(--accent-fg)',
                fontWeight: 600,
              }}
            >
              {t('vpn.clipboardImport')}
            </button>
            <button
              type="button"
              onClick={() => setClipboardSuggestion(null)}
              style={{ color: 'var(--text-tertiary)' }}
            >
              {t('a11y.dismiss')}
            </button>
          </div>
        </div>
      )}

      <form onSubmit={handleSubmit} style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
        <div
          style={{
            flex: 1,
            height: 44,
            padding: '0 14px',
            borderRadius: 'var(--radius-md)',
            background: 'var(--bg-input)',
            border: `1px solid ${vpnImportError ? 'var(--badge-err-text)' : 'var(--border-default)'}`,
            display: 'flex',
            alignItems: 'center',
            gap: 10,
          }}
        >
          <Link2 size={15} strokeWidth={1.5} color="var(--text-tertiary)" />
          <input
            type="text"
            value={inputVal}
            onChange={(e) => setInputVal(e.target.value)}
            placeholder={t('vpn.inputPlaceholder')}
            aria-label={t('vpn.inputPlaceholder')}
            style={{
              flex: 1,
              background: 'transparent',
              border: 'none',
              outline: 'none',
              fontSize: 13,
              color: 'var(--text-primary)',
            }}
          />
        </div>
        <button
          type="submit"
          style={{
            height: 44,
            padding: '0 22px',
            borderRadius: 'var(--radius-md)',
            background: 'var(--accent)',
            color: 'var(--accent-fg)',
            fontSize: 13,
            fontWeight: 600,
            flexShrink: 0,
          }}
        >
          {t('vpn.addButton')}
        </button>
      </form>

      <div style={{ fontSize: 12, color: 'var(--text-tertiary)' }}>{t('vpn.protocolsHint')}</div>

      {vpnImportError && (
        <div
          role="alert"
          style={{
            padding: '10px 12px',
            borderRadius: 'var(--radius-md)',
            background: 'var(--badge-err-bg)',
            color: 'var(--badge-err-text)',
            display: 'flex',
            alignItems: 'center',
            gap: 10,
            fontSize: 12,
            fontWeight: 500,
          }}
        >
          <TriangleAlert size={15} strokeWidth={1.6} />
          <span>
            {vpnImportError === 'VPN_HAPP_ENCRYPTED'
              ? t('vpn.errHapp')
              : vpnImportError === 'VPN_PROTOCOL_BLOCKED'
                ? t('vpn.errProtocolBlocked')
                : t('vpn.errInvalidLink')}
          </span>
        </div>
      )}
    </div>
  );

  // Screen 08b — Empty State with Monochrome ASCII Shield
  if (!status.vpn_configured && status.vpn_servers.length === 0) {
    return (
      <div
        style={{
          flex: 1,
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'center',
          justifyContent: 'center',
          padding: '0 48px 28px 48px',
        }}
      >
        <div style={{ marginBottom: 16 }}>
          <AsciiCanvas mode="shield" width={240} height={206} />
        </div>
        <h1
          style={{
            margin: '0 0 8px 0',
            fontSize: 20,
            fontWeight: 600,
            letterSpacing: '-0.4px',
            lineHeight: 1.3,
            textAlign: 'center',
            maxWidth: 450,
          }}
        >
          {t('vpn.emptyHeadline')}
        </h1>
        <p style={{ margin: '0 0 26px 0', fontSize: 13, color: 'var(--text-tertiary)', textAlign: 'center' }}>
          {t('vpn.emptySub')}
        </p>
        {renderInputBlock(560)}
      </div>
    );
  }

  // Screen 08 — Configured VPN Servers + Routing
  const sub = status.subscription;
  const remainingGb =
    sub?.remaining_bytes !== undefined && sub?.remaining_bytes !== null
      ? (sub.remaining_bytes / (1024 ** 3)).toFixed(1)
      : null;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }}>
      <div style={{ padding: '8px 40px 14px 40px', display: 'flex', alignItems: 'flex-end', gap: 10 }}>
        <h1 style={{ margin: 0, fontSize: 22, fontWeight: 600, letterSpacing: '-0.45px' }}>{t('vpn.title')}</h1>
        <span style={{ fontSize: 12, color: 'var(--text-tertiary)', paddingBottom: 2 }}>{t('vpn.subtitle')}</span>
      </div>

      <div className="scroll-area" style={{ flex: 1, padding: '0 40px 24px 40px', display: 'flex', flexDirection: 'column', gap: 22 }}>
        {renderInputBlock()}

        {/* Servers Section */}
        <section style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <span style={{ fontSize: 13, fontWeight: 500, color: 'var(--text-secondary)' }}>
                {t('vpn.serversTitle')}
              </span>
              <span style={{ fontSize: 12, color: 'var(--text-tertiary)' }}>
                {t('vpn.serversCount', { count: status.vpn_servers.length })}
              </span>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
              <button
                type="button"
                onClick={() => refreshSubscription()}
                style={{
                  height: 28,
                  padding: '0 10px',
                  borderRadius: 'var(--radius-sm)',
                  background: 'rgba(255,255,255,0.05)',
                  color: 'var(--text-secondary)',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 6,
                  fontSize: 12,
                  fontWeight: 500,
                }}
              >
                <RefreshCw size={12} strokeWidth={1.6} />
                <span>{t('vpn.refreshSub')}</span>
              </button>

              <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{t('vpn.autoFastest')}</span>
                <ToggleSwitch
                  checked={status.settings.vpn_auto_fastest}
                  onChange={(v) => {
                    updateSettings({ vpn_auto_fastest: v });
                    if (v) selectServer('auto');
                  }}
                  ariaLabel={t('vpn.autoFastest')}
                />
              </div>
            </div>
          </div>

          {sub?.expired && (
            <div
              style={{
                height: 42,
                padding: '0 12px',
                borderRadius: 'var(--radius-md)',
                background: 'var(--badge-vpn-bg)',
                color: 'var(--badge-vpn-text)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                fontSize: 12,
                fontWeight: 500,
              }}
            >
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                <Timer size={14} strokeWidth={1.6} />
                <span>{t('vpn.subExpired', { remaining: remainingGb ?? '0' })}</span>
              </span>
              <button type="button" onClick={() => refreshSubscription()} style={{ fontWeight: 600 }}>
                {t('vpn.refreshAction')}
              </button>
            </div>
          )}

          {sub && !sub.expired && remainingGb && sub.expire_at && (
            <div style={{ fontSize: 12, color: 'var(--text-tertiary)' }}>
              {sub.title} ·{' '}
              {t('vpn.quotaInfo', {
                remaining: remainingGb,
                until: new Date(sub.expire_at).toLocaleDateString(),
              })}
            </div>
          )}

          <div style={{ display: 'flex', flexDirection: 'column', gap: 2, borderRadius: 'var(--radius-md)', overflow: 'hidden' }}>
            {status.vpn_servers.map((srv) => {
              const ping = srv.ping_ms ?? null;
              let pingVariant: BadgeVariant = 'idle';
              if (ping !== null) {
                pingVariant = ping < 80 ? 'ok' : ping < 200 ? 'vpn' : 'err';
              }
              return (
                <button
                  key={srv.id}
                  type="button"
                  onClick={() => selectServer(srv.id)}
                  style={{
                    width: '100%',
                    height: 46,
                    padding: '0 14px',
                    background: srv.selected ? 'var(--accent-active-bg)' : 'var(--bg-surface)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    textAlign: 'left',
                  }}
                >
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 12 }}>
                    <span
                      style={{
                        width: 30,
                        height: 24,
                        borderRadius: 5,
                        background: srv.selected ? 'rgba(255,255,255,0.11)' : 'var(--bg-elevated)',
                        color: srv.selected ? 'var(--text-primary)' : 'var(--text-secondary)',
                        fontFamily: 'var(--font-mono)',
                        fontSize: 11,
                        fontWeight: 600,
                        display: 'inline-flex',
                        alignItems: 'center',
                        justifyContent: 'center',
                      }}
                    >
                      {srv.country_code}
                    </span>
                    <span style={{ fontSize: 13, fontWeight: srv.selected ? 500 : 400, color: srv.selected ? 'var(--text-primary)' : '#D4D7DD' }}>
                      {srv.name}
                    </span>
                  </span>

                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 10 }}>
                    {srv.selected && <Check size={14} strokeWidth={1.75} color="var(--text-primary)" />}
                    <StatusBadge
                      variant={pingVariant}
                      label={ping !== null ? t('badges.ms', { value: ping }) : '—'}
                      iconType="none"
                    />
                  </span>
                </button>
              );
            })}
          </div>
        </section>

        {/* Traffic Scope Segmented Control */}
        <section style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          <span style={{ fontSize: 12, fontWeight: 500, color: 'var(--text-tertiary)' }}>
            {t('vpn.routingTitle')}
          </span>

          <div
            style={{
              display: 'grid',
              gridTemplateColumns: '1fr 1fr',
              gap: 4,
              padding: 4,
              borderRadius: 'var(--radius-md)',
              background: 'var(--bg-surface)',
            }}
          >
            {(
              [
                ['blocked', 'vpn.modeBlocked', 'vpn.modeBlockedDesc'],
                ['all', 'vpn.modeAll', 'vpn.modeAllDesc'],
              ] as const
            ).map(([val, titleKey, subKey]) => {
              const active = status.settings.vpn_scope === val;
              return (
                <button
                  key={val}
                  type="button"
                  onClick={() => setVpnScope(val, status.settings.vpn_ru_direct)}
                  style={{
                    padding: '11px 14px',
                    borderRadius: 'var(--radius-sm)',
                    background: active ? 'var(--bg-elevated)' : 'transparent',
                    textAlign: 'left',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 3,
                  }}
                >
                  <span style={{ fontSize: 13, fontWeight: 500, color: active ? 'var(--text-primary)' : 'var(--text-secondary)' }}>
                    {t(titleKey)}
                  </span>
                  <span style={{ fontSize: 12, color: active ? 'var(--text-secondary)' : 'var(--text-tertiary)' }}>
                    {t(subKey)}
                  </span>
                </button>
              );
            })}
          </div>

          {status.settings.vpn_scope === 'all' && (
            <div
              style={{
                padding: '10px 14px',
                borderRadius: 'var(--radius-md)',
                background: 'var(--bg-surface)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
              }}
            >
              <span style={{ fontSize: 13, fontWeight: 500 }}>{t('vpn.ruDirectToggle')}</span>
              <ToggleSwitch
                checked={status.settings.vpn_ru_direct}
                onChange={(v) => setVpnScope('all', v)}
                ariaLabel={t('vpn.ruDirectToggle')}
              />
            </div>
          )}
        </section>
      </div>
    </div>
  );
};

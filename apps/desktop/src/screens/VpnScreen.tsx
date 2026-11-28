import React, { useEffect, useState } from 'react';
import { Link2, RefreshCw, Check, TriangleAlert, Timer, ShieldAlert } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useAppStore } from '@/store/useAppStore';
import { StatusBadge, BadgeVariant } from '@/components/StatusBadge';
import { ToggleSwitch } from '@/components/ToggleSwitch';
import { GlobeArt } from '@/components/ascii/Art';
import { inlineActionStyle } from '@/components/StatePanel';
import { describeVpnLinkHost } from '@/lib/deepLink';
import { VPN_ACTION_LABEL_KEY, getVpnErrorInfo, isVpnBinaryMissing } from '@/lib/status';
import type { IpcErrorCode } from '@/ipc';

/** Import errors → what happened and what to do (Section 7.2). */
function importErrorKey(code: IpcErrorCode): string {
  switch (code) {
    case 'vpn_happ_encrypted':
      return 'vpn.errHapp';
    case 'vpn_protocol_blocked':
      return 'vpn.errProtocolBlocked';
    case 'vpn_parse_error':
    case 'invalid_argument':
      return 'vpn.errInvalidLink';
    default:
      return `errors.${code}`;
  }
}

const GB = 1024 ** 3;

export const VpnScreen: React.FC = () => {
  const { t, i18n } = useTranslation();
  const status = useAppStore((s) => s.status);
  const vpnImportError = useAppStore((s) => s.vpnImportError);
  const clipboardSuggestion = useAppStore((s) => s.clipboardSuggestion);
  const deepLinkImport = useAppStore((s) => s.deepLinkImport);
  const busy = useAppStore((s) => s.busy);
  const importVpn = useAppStore((s) => s.importVpn);
  const clearVpnImportError = useAppStore((s) => s.clearVpnImportError);
  const cancelDeepLink = useAppStore((s) => s.cancelDeepLink);
  const refreshSubscription = useAppStore((s) => s.refreshSubscription);
  const selectServer = useAppStore((s) => s.selectServer);
  const setVpnScope = useAppStore((s) => s.setVpnScope);
  const updateSettings = useAppStore((s) => s.updateSettings);
  const toggleVpn = useAppStore((s) => s.toggleVpn);
  const setClipboardSuggestion = useAppStore((s) => s.setClipboardSuggestion);

  const [inputVal, setInputVal] = useState('');
  const importing = Boolean(busy.import);

  // reopen://import?url=… prefills the field; nothing is imported until the user confirms.
  useEffect(() => {
    if (deepLinkImport) setInputVal(deepLinkImport);
  }, [deepLinkImport]);

  const vpnMissing = isVpnBinaryMissing(status);
  const vpnErr =
    status.vpn_on && status.vpn_error && !vpnMissing
      ? getVpnErrorInfo(status.vpn_error, { hasSubscription: Boolean(status.subscription) })
      : null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!inputVal.trim()) return;
    // Keep the text if the service could not import it, so the user can fix it.
    if (await importVpn(inputVal)) setInputVal('');
  };

  const deepLinkHost = deepLinkImport ? describeVpnLinkHost(deepLinkImport) : null;

  const renderInputBlock = (maxWidth?: number) => (
    <div style={{ width: '100%', maxWidth, display: 'flex', flexDirection: 'column', gap: 8 }}>
      {deepLinkImport && (
        <div
          role="dialog"
          aria-label={t('vpn.deepLinkTitle')}
          style={{
            padding: '10px 12px',
            borderRadius: 'var(--radius-md)',
            background: 'var(--bg-elevated)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 12,
            fontSize: 12,
          }}
        >
          <span style={{ color: 'var(--text-secondary)' }}>
            {deepLinkHost ? t('vpn.deepLinkConfirmHost', { host: deepLinkHost }) : t('vpn.deepLinkConfirm')}
          </span>
          <div style={{ display: 'flex', gap: 8, flexShrink: 0 }}>
            <button
              type="button"
              disabled={importing}
              onClick={async () => {
                if (await importVpn(deepLinkImport)) setInputVal('');
              }}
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
              onClick={() => {
                cancelDeepLink();
                setInputVal('');
              }}
              style={{ color: 'var(--text-tertiary)' }}
            >
              {t('scan.cancel')}
            </button>
          </div>
        </div>
      )}

      {clipboardSuggestion && !deepLinkImport && (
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
              disabled={importing}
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
            onChange={(e) => {
              setInputVal(e.target.value);
              if (vpnImportError) clearVpnImportError();
            }}
            placeholder={t('vpn.inputPlaceholder')}
            aria-label={t('vpn.inputPlaceholder')}
            aria-invalid={Boolean(vpnImportError)}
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
          disabled={importing}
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
          {importing ? t('vpn.importing') : t('vpn.addButton')}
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
          <TriangleAlert size={15} strokeWidth={1.6} style={{ flexShrink: 0 }} />
          <span>{t(importErrorKey(vpnImportError))}</span>
        </div>
      )}
    </div>
  );

  // The VPN core (sing-box) is missing: only VPN is unavailable, the rest of the app works.
  const missingNotice = vpnMissing && (
    <div
      role="alert"
      style={{
        width: '100%',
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
      <ShieldAlert size={15} strokeWidth={1.6} style={{ flexShrink: 0 }} />
      <span>{t('vpn.coreMissing')}</span>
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
          <div style={{ position: 'relative', width: 240, height: 206 }}>
            <GlobeArt active={false} radius={0.46} fontSize={8} />
          </div>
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
        {missingNotice && <div style={{ width: '100%', maxWidth: 560, marginBottom: 8 }}>{missingNotice}</div>}
        {renderInputBlock(560)}
      </div>
    );
  }

  // Screen 08 — Configured VPN Servers + Routing
  const sub = status.subscription;
  const remainingGb =
    sub?.remaining_bytes !== undefined && sub?.remaining_bytes !== null ? (sub.remaining_bytes / GB).toFixed(1) : null;
  const outOfTraffic = Boolean(sub && sub.remaining_bytes === 0 && (sub.total_bytes ?? 0) > 0);
  const expireDate = sub?.expire_at ? new Date(sub.expire_at).toLocaleDateString(i18n.language) : null;
  const serverBusy = Boolean(busy.server);
  const scopeBusy = Boolean(busy.vpnScope);

  let quotaLine: string | null = null;
  if (sub && !sub.expired && !outOfTraffic) {
    if (remainingGb && expireDate) quotaLine = t('vpn.quotaInfo', { remaining: remainingGb, until: expireDate });
    else if (remainingGb) quotaLine = t('vpn.quotaRemaining', { remaining: remainingGb });
    else if (expireDate) quotaLine = t('vpn.quotaUntil', { until: expireDate });
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }}>
      <div style={{ padding: '8px 40px 14px 40px', display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
        <div style={{ display: 'flex', alignItems: 'flex-end', gap: 10 }}>
          <h1 style={{ margin: 0, fontSize: 22, fontWeight: 600, letterSpacing: '-0.45px' }}>{t('vpn.title')}</h1>
          <span style={{ fontSize: 12, color: 'var(--text-tertiary)', paddingBottom: 2 }}>{t('vpn.subtitle')}</span>
        </div>
        {status.vpn_configured && (!vpnMissing || status.vpn_on) && (
          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
            <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
              {status.vpn_on ? t('home.vpnOnBadge') : t('home.vpnOffBadge')}
            </span>
            <ToggleSwitch
              checked={status.vpn_on}
              disabled={Boolean(busy.vpn)}
              onChange={(v) => toggleVpn(v)}
              ariaLabel={t('home.vpnTitle')}
            />
          </div>
        )}
      </div>

      <div className="scroll-area" style={{ flex: 1, padding: '0 40px 24px 40px', display: 'flex', flexDirection: 'column', gap: 22 }}>
        {missingNotice}

        {vpnErr && (
          <div
            role="alert"
            style={{
              padding: '10px 12px',
              borderRadius: 'var(--radius-md)',
              background: 'var(--badge-err-bg)',
              color: 'var(--badge-err-text)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 10,
              fontSize: 12,
              fontWeight: 500,
            }}
          >
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 10 }}>
              <TriangleAlert size={15} strokeWidth={1.6} style={{ flexShrink: 0 }} />
              <span>{t(vpnErr.textKey)}</span>
            </span>
            {vpnErr.action === 'retry' && (
              <button type="button" disabled={Boolean(busy.vpn)} onClick={() => toggleVpn(true)} style={inlineActionStyle}>
                {t(VPN_ACTION_LABEL_KEY.retry)}
              </button>
            )}
            {vpnErr.action === 'refreshSub' && (
              <button
                type="button"
                disabled={Boolean(busy.subscription)}
                onClick={() => refreshSubscription()}
                style={inlineActionStyle}
              >
                <RefreshCw size={11} strokeWidth={1.6} className={busy.subscription ? 'icon-spin' : undefined} />
                <span>{t(VPN_ACTION_LABEL_KEY.refreshSub)}</span>
              </button>
            )}
            {/* 'openVpn' needs no button here: the link field and server list are on this screen. */}
          </div>
        )}

        {renderInputBlock()}

        {/* Servers Section */}
        <section style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <span style={{ fontSize: 13, fontWeight: 500, color: 'var(--text-secondary)' }}>
                {t('vpn.serversTitle')}
              </span>
              <span style={{ fontSize: 12, color: 'var(--text-tertiary)' }}>
                {sub
                  ? t('vpn.serversCount', { count: status.vpn_servers.length })
                  : t('vpn.serversCountPlain', { count: status.vpn_servers.length })}
              </span>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
              {sub && (
                <button
                  type="button"
                  disabled={Boolean(busy.subscription)}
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
                  <RefreshCw size={12} strokeWidth={1.6} className={busy.subscription ? 'icon-spin' : undefined} />
                  <span>{t('vpn.refreshSub')}</span>
                </button>
              )}

              <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{t('vpn.autoFastest')}</span>
                <ToggleSwitch
                  checked={status.settings.vpn_auto_fastest}
                  disabled={serverBusy}
                  onChange={(v) => {
                    if (v) void selectServer('auto');
                    else void updateSettings({ vpn_auto_fastest: false });
                  }}
                  ariaLabel={t('vpn.autoFastest')}
                />
              </div>
            </div>
          </div>

          {sub && (sub.expired || outOfTraffic) && (
            <div
              role="alert"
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
                <span>{sub.expired ? t('vpn.subExpired') : t('vpn.subNoTraffic')}</span>
              </span>
              <button
                type="button"
                disabled={Boolean(busy.subscription)}
                onClick={() => refreshSubscription()}
                style={{ fontWeight: 600 }}
              >
                {t('vpn.refreshAction')}
              </button>
            </div>
          )}

          {quotaLine && sub && (
            <div style={{ fontSize: 12, color: 'var(--text-tertiary)' }}>
              {sub.title} · {quotaLine}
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
                  aria-pressed={srv.selected}
                  disabled={serverBusy}
                  onClick={() => {
                    if (!srv.selected || status.settings.vpn_auto_fastest) void selectServer(srv.id);
                  }}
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
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 12, minWidth: 0 }}>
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
                        flexShrink: 0,
                      }}
                    >
                      {srv.country_code || '··'}
                    </span>
                    <span
                      style={{
                        fontSize: 13,
                        fontWeight: srv.selected ? 500 : 400,
                        color: srv.selected ? 'var(--text-primary)' : '#D4D7DD',
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                      }}
                    >
                      {srv.name}
                    </span>
                  </span>

                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 10, flexShrink: 0 }}>
                    {srv.selected && <Check size={14} strokeWidth={1.75} color="var(--text-primary)" aria-hidden="true" />}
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
            role="radiogroup"
            aria-label={t('vpn.routingTitle')}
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
                  role="radio"
                  aria-checked={active}
                  disabled={scopeBusy}
                  onClick={() => {
                    if (!active) void setVpnScope(val, status.settings.vpn_ru_direct);
                  }}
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
                disabled={scopeBusy}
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

import React, { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { formatRelativeTime } from '@/i18n';
import { useAppStore, DnsMode, type ExportResult, type UpdateStatus } from '@/store/useAppStore';
import { ToggleSwitch } from '@/components/ToggleSwitch';

type Say = { key: string; params?: Record<string, string | number>; bad?: boolean };

/** One line about updates: what is happening now, else what is known. */
function describeUpdate(update: UpdateStatus | null, lang: 'ru' | 'en'): Say | null {
  if (!update) return null;
  if (update.checking) return { key: 'update.checking' };
  if (update.percent !== null) return { key: 'update.downloading', params: { percent: update.percent } };
  if (update.error === 'check_failed') return { key: 'errors.update_check_failed', bad: true };
  if (update.version) {
    if (update.error === 'download_failed') return { key: 'errors.update_download_failed', bad: true };
    return { key: update.ready ? 'update.availableReady' : 'update.availableLong', params: { version: update.version } };
  }
  if (update.last_check === null) return null;
  const ago = formatRelativeTime(new Date(update.last_check * 1000).toISOString(), lang);
  return { key: 'update.upToDate', params: { version: update.current, ago } };
}

export const SettingsScreen: React.FC = () => {
  const { t, i18n } = useTranslation();
  const status = useAppStore((st) => st.status);
  const busy = useAppStore((st) => st.busy);
  const update = useAppStore((st) => st.update);
  const checkForUpdate = useAppStore((st) => st.checkForUpdate);
  const installUpdate = useAppStore((st) => st.installUpdate);
  const updateSettings = useAppStore((st) => st.updateSettings);
  const exportDiagnostics = useAppStore((st) => st.exportDiagnostics);
  const revealExportedFile = useAppStore((st) => st.revealExportedFile);
  const resetAll = useAppStore((st) => st.resetAll);
  const [confirmingReset, setConfirmingReset] = useState(false);
  const [keepVpn, setKeepVpn] = useState(true);
  const [exportResult, setExportResult] = useState<ExportResult | null>(null);
  const [showLicenses, setShowLicenses] = useState(false);

  // Detected network country only; empty until the service has detected it.
  const detected = status.network.country_code.trim().toUpperCase();
  const detectedCountryName = detected ? t(`countries.${detected}`, { defaultValue: detected }) : null;

  const s = status.settings;
  const exporting = Boolean(busy.export);
  const updateText = describeUpdate(update, i18n.language.startsWith('ru') ? 'ru' : 'en');
  const updateBusy = Boolean(update && (update.checking || update.installing || update.percent !== null));

  return (
    <div style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }}>
      <div style={{ padding: '8px 40px 14px 40px' }}>
        <h1 style={{ margin: 0, fontSize: 22, fontWeight: 600, letterSpacing: '-0.45px' }}>
          {t('settings.title')}
        </h1>
      </div>

      <div
        className="scroll-area"
        style={{
          flex: 1,
          padding: '0 40px 22px 40px',
          display: 'flex',
          flexDirection: 'column',
          gap: 18,
        }}
      >
        {/* Group 1: Startup & checks */}
        <SettingsGroup title={t('settings.groupLaunch')}>
          <SettingToggleRow
            title={t('settings.autostart')}
            desc={t('settings.autostartDesc')}
            checked={s.autostart}
            onChange={(v) => updateSettings({ autostart: v })}
          />
          <SettingToggleRow
            title={t('settings.autoCheck')}
            desc={t('settings.autoCheckDesc')}
            checked={s.auto_check}
            onChange={(v) => updateSettings({ auto_check: v })}
          />
          <SettingToggleRow
            title={t('settings.gameMode')}
            desc={t('settings.gameModeDesc')}
            checked={s.game_mode}
            onChange={(v) => updateSettings({ game_mode: v })}
          />
        </SettingsGroup>

        {/* Group 2: Network & community */}
        <SettingsGroup title={t('settings.groupNetwork')}>
          <div style={rowStyle}>
            <div style={copyStyle}>
              <span style={titleStyle}>{t('settings.safeDns')}</span>
              <span style={descStyle}>{t('settings.safeDnsDesc')}</span>
            </div>
            <div style={segWrapStyle}>
              {(
                [
                  ['auto', 'settings.dnsAuto'],
                  ['always', 'settings.dnsAlways'],
                  ['off', 'settings.dnsOff'],
                ] as [DnsMode, string][]
              ).map(([mode, key]) => (
                <button
                  key={mode}
                  type="button"
                  onClick={() => updateSettings({ dns_mode: mode })}
                  style={segBtnStyle(s.dns_mode === mode)}
                >
                  {t(key)}
                </button>
              ))}
            </div>
          </div>

        </SettingsGroup>

        {/* Group 3: General (Language + Country + Updates) */}
        <SettingsGroup title={t('settings.groupGeneral')}>
          <div style={rowStyle}>
            <div style={copyStyle}>
              <span style={titleStyle}>{t('settings.language')}</span>
            </div>
            <div style={segWrapStyle}>
              {(
                [
                  ['auto', t('settings.langAuto')],
                  ['ru', 'Русский'],
                  ['en', 'English'],
                ] as const
              ).map(([val, lbl]) => (
                <button
                  key={val}
                  type="button"
                  onClick={() => updateSettings({ language: val })}
                  style={segBtnStyle(s.language === val)}
                >
                  {lbl}
                </button>
              ))}
            </div>
          </div>

          <div style={rowStyle}>
            <div style={copyStyle}>
              <span style={titleStyle}>{t('settings.country')}</span>
              <span style={descStyle}>{t('settings.countryDesc')}</span>
            </div>
            <select
              aria-label={t('settings.country')}
              value={s.country_override ?? 'auto'}
              onChange={(e) =>
                updateSettings({ country_override: e.target.value === 'auto' ? null : e.target.value })
              }
              style={{
                height: 30,
                padding: '0 10px',
                borderRadius: 'var(--radius-sm)',
                background: 'var(--bg-elevated)',
                border: '1px solid var(--border-default)',
                fontSize: 12,
                color: 'var(--text-primary)',
              }}
            >
              <option value="auto">
                {detectedCountryName
                  ? t('settings.countryAuto', { country: detectedCountryName })
                  : t('settings.countryAutoUnknown')}
              </option>
              <option value="RU">{t('countries.RU')}</option>
              <option value="VN">{t('countries.VN')}</option>
            </select>
          </div>

          <div style={rowStyle}>
            <div style={copyStyle}>
              <span style={titleStyle}>{t('settings.updates')}</span>
              <span style={descStyle}>
                {t(s.update_mode === 'auto' ? 'settings.updatesDescAuto' : 'settings.updatesDescNotify')}
              </span>
            </div>
            <div style={segWrapStyle}>
              {(
                [
                  ['auto', 'settings.updatesAuto'],
                  ['notify', 'settings.updatesNotify'],
                ] as const
              ).map(([val, key]) => (
                <button
                  key={val}
                  type="button"
                  onClick={() => updateSettings({ update_mode: val })}
                  style={segBtnStyle(s.update_mode === val)}
                >
                  {t(key)}
                </button>
              ))}
            </div>
          </div>

          <div style={rowStyle}>
            <div style={copyStyle}>
              <span style={titleStyle}>{t('update.version', { version: update?.current ?? status.app_version })}</span>
              {updateText && (
                <span
                  role={updateText.bad ? 'alert' : 'status'}
                  style={{ ...descStyle, color: updateText.bad ? 'var(--badge-err-text)' : descStyle.color }}
                >
                  {t(updateText.key, updateText.params)}
                </span>
              )}
            </div>
            <button
              type="button"
              disabled={updateBusy || !update}
              aria-busy={updateBusy}
              onClick={() => void (update?.version ? installUpdate() : checkForUpdate())}
              style={{
                height: 30,
                padding: '0 12px',
                borderRadius: 'var(--radius-sm)',
                background: update?.version ? 'var(--accent)' : 'var(--bg-elevated)',
                color: update?.version ? 'var(--accent-fg)' : 'var(--text-primary)',
                fontSize: 12,
                fontWeight: update?.version ? 600 : 500,
                flexShrink: 0,
              }}
            >
              {t(update?.version ? 'update.install' : 'update.check')}
            </button>
          </div>
        </SettingsGroup>

        {/* Group 4: Support */}
        <SettingsGroup title={t('settings.groupSupport')}>
          <div style={rowStyle}>
            <div style={copyStyle}>
              <span style={titleStyle}>{t('settings.exportDiag')}</span>
              {exportResult && 'path' in exportResult ? (
                <span role="status" style={{ ...descStyle, color: 'var(--text-secondary)', wordBreak: 'break-all' }}>
                  {t('settings.exportSaved', { path: exportResult.path })}
                </span>
              ) : exportResult && 'error' in exportResult ? (
                <span role="alert" style={{ ...descStyle, color: 'var(--badge-err-text)' }}>
                  {exportResult.error === 'service_unavailable'
                    ? t('errors.service_unavailable')
                    : t('settings.exportFailed')}
                </span>
              ) : (
                <span style={descStyle}>{t('settings.exportDiagDesc')}</span>
              )}
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexShrink: 0 }}>
              {exportResult && 'path' in exportResult && (
                <button
                  type="button"
                  onClick={() => revealExportedFile(exportResult.path)}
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
                  {t('settings.showInFolder')}
                </button>
              )}
              <button
                type="button"
                disabled={exporting}
                onClick={async () => {
                  setExportResult(null);
                  setExportResult(await exportDiagnostics());
                }}
                style={{
                  height: 30,
                  padding: '0 12px',
                  borderRadius: 'var(--radius-sm)',
                  background: 'var(--bg-elevated)',
                  color: 'var(--text-primary)',
                  fontSize: 12,
                  fontWeight: 500,
                }}
              >
                {exporting ? t('settings.exporting') : t('settings.exportButton')}
              </button>
            </div>
          </div>

          <div style={{ ...rowStyle, flexDirection: 'column', alignItems: 'stretch', gap: 10 }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 16 }}>
              <div style={copyStyle}>
                <span style={titleStyle}>{t('settings.licenses')}</span>
                <span style={descStyle}>GPL-3.0-only · THIRD_PARTY_NOTICES</span>
              </div>
              <button
                type="button"
                onClick={() => setShowLicenses((v) => !v)}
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
                {showLicenses ? t('services.hide') : t('services.details')}
              </button>
            </div>
            {showLicenses && (
              <div
                style={{
                  padding: '10px 12px',
                  borderRadius: 'var(--radius-sm)',
                  background: 'var(--bg-drawer)',
                  fontFamily: 'var(--font-mono)',
                  fontSize: 11,
                  lineHeight: 1.6,
                  color: 'var(--text-secondary)',
                }}
              >
                <div>Reopen — GPL-3.0-only</div>
                <div>zapret2 / winws2 — MIT License (© bol-van)</div>
                <div>WinDivert 2.2 — LGPL-3.0 / GPL-2.0 (© Basil)</div>
                <div>Cygwin runtime — LGPL-3.0-or-later + Linking Exception</div>
                <div>sing-box 1.14.6 — GPL-3.0-or-later (independent core, non-affiliated)</div>
                <div>Wintun 0.14.1 — WireGuard LLC Prebuilt Binaries License</div>
                <div>Tauri 2 (MIT/Apache-2.0) · React (MIT) · Lucide (ISC) · Inter & JetBrains Mono (OFL-1.1)</div>
              </div>
            )}
          </div>
        </SettingsGroup>

        {/* Separate Danger Reset Zone (tinted red 8%, no border) */}
        <div
          style={{
            marginTop: 6,
            padding: '14px 16px',
            borderRadius: 'var(--radius-md)',
            background: 'var(--danger-zone-bg)',
            display: 'flex',
            flexDirection: 'column',
            gap: 10,
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 20 }}>
            <div style={copyStyle}>
              <span style={{ ...titleStyle, color: '#D8DCE2' }}>{t('settings.resetTitle')}</span>
              <span style={descStyle}>{t('settings.resetDesc')}</span>
            </div>

            {!confirmingReset ? (
              <button
                type="button"
                onClick={() => setConfirmingReset(true)}
                style={{
                  height: 32,
                  padding: '0 14px',
                  borderRadius: 'var(--radius-sm)',
                  background: 'var(--danger-btn-bg)',
                  color: 'var(--badge-err-text)',
                  fontSize: 12,
                  fontWeight: 500,
                  flexShrink: 0,
                }}
              >
                {t('settings.resetButton')}
              </button>
            ) : (
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexShrink: 0 }}>
                <button
                  type="button"
                  disabled={Boolean(busy.reset)}
                  onClick={async () => {
                    if (await resetAll(keepVpn)) setConfirmingReset(false);
                  }}
                  style={{
                    height: 32,
                    padding: '0 14px',
                    borderRadius: 'var(--radius-sm)',
                    background: 'var(--danger-btn-bg)',
                    color: 'var(--badge-err-text)',
                    fontSize: 12,
                    fontWeight: 600,
                  }}
                >
                  {t('settings.resetConfirm')}
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmingReset(false)}
                  style={{ fontSize: 12, color: 'var(--text-secondary)', padding: '0 6px' }}
                >
                  {t('scan.cancel')}
                </button>
              </div>
            )}
          </div>

          {confirmingReset && (
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 12, color: 'var(--text-secondary)' }}>
              <input
                type="checkbox"
                checked={keepVpn}
                onChange={(e) => setKeepVpn(e.target.checked)}
              />
              <span>{t('settings.resetKeepVpn')}</span>
            </label>
          )}
        </div>
      </div>

      {/* Footer Version Line */}
      <footer
        style={{
          height: 44,
          padding: '0 40px',
          borderTop: '1px solid var(--border-subtle)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          fontSize: 12,
          color: 'var(--text-tertiary)',
          flexShrink: 0,
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <span>{t('app.version', { version: update?.current ?? status.app_version })}</span>
          <span
            aria-hidden="true"
            style={{
              fontFamily: 'var(--font-mono)',
              fontSize: 10,
              letterSpacing: '1.5px',
              color: 'rgba(247,248,248,0.08)',
            }}
          >
            . : - = - : .
          </span>
        </div>
        {status.catalog_version && <span>{t('app.catalogVersion', { version: status.catalog_version })}</span>}
      </footer>
    </div>
  );
};

const SettingsGroup: React.FC<{ title: string; children: React.ReactNode }> = ({ title, children }) => (
  <section style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
    <span style={{ fontSize: 12, fontWeight: 500, color: 'var(--text-tertiary)' }}>{title}</span>
    <div style={{ display: 'flex', flexDirection: 'column', gap: 2, borderRadius: 'var(--radius-md)', overflow: 'hidden' }}>
      {children}
    </div>
  </section>
);

const SettingToggleRow: React.FC<{
  title: string;
  desc: string;
  checked: boolean;
  onChange: (v: boolean) => void;
}> = ({ title, desc, checked, onChange }) => (
  <div style={rowStyle}>
    <div style={copyStyle}>
      <span style={titleStyle}>{title}</span>
      <span style={descStyle}>{desc}</span>
    </div>
    <ToggleSwitch checked={checked} onChange={onChange} ariaLabel={title} />
  </div>
);

const rowStyle: React.CSSProperties = {
  padding: '13px 16px',
  background: 'var(--bg-surface)',
  display: 'flex',
  alignItems: 'center',
  justifyContent: 'space-between',
  gap: 24,
};

const copyStyle: React.CSSProperties = {
  display: 'flex',
  flexDirection: 'column',
  gap: 3,
  minWidth: 0,
};

const titleStyle: React.CSSProperties = {
  fontSize: 13,
  fontWeight: 500,
  color: 'var(--text-primary)',
};

const descStyle: React.CSSProperties = {
  fontSize: 12,
  color: 'var(--text-tertiary)',
};

const segWrapStyle: React.CSSProperties = {
  display: 'inline-flex',
  gap: 2,
  padding: 2,
  borderRadius: 'var(--radius-sm)',
  background: '#16171A',
  flexShrink: 0,
};

const segBtnStyle = (active: boolean): React.CSSProperties => ({
  padding: '4px 10px',
  borderRadius: 4,
  background: active ? 'var(--accent)' : 'transparent',
  color: active ? 'var(--accent-fg)' : 'var(--text-secondary)',
  fontSize: 12,
  fontWeight: active ? 600 : 400,
});

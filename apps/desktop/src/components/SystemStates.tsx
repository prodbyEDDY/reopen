import React from 'react';
import { LoaderCircle, RefreshCw, ShieldAlert, ShieldCheck, WifiOff, Wrench, TriangleAlert } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useAppStore, type RepairError } from '@/store/useAppStore';
import { StatePanel, primaryBtnStyle, secondaryBtnStyle } from './StatePanel';

/** Before the first real status arrives: neutral, no data shown. */
export const ConnectingState: React.FC = () => {
  const { t } = useTranslation();
  const hydrateFailed = useAppStore((s) => s.hydrateFailed);
  const hydrateFromService = useAppStore((s) => s.hydrateFromService);

  if (hydrateFailed) {
    return (
      <StatePanel
        icon={<TriangleAlert size={24} strokeWidth={1.5} />}
        tone="err"
        title={t('states.loadFailedTitle')}
        description={t('states.loadFailedDesc')}
      >
        <button type="button" onClick={() => hydrateFromService()} style={secondaryBtnStyle}>
          <RefreshCw size={14} strokeWidth={1.6} />
          <span>{t('states.retryLoad')}</span>
        </button>
      </StatePanel>
    );
  }

  return (
    <StatePanel
      icon={<LoaderCircle size={24} strokeWidth={1.5} className="icon-spin" aria-hidden="true" />}
      title={t('states.connectingTitle')}
    />
  );
};

const REPAIR_ERROR_KEY: Record<RepairError, string> = {
  repair_cancelled: 'states.repairCancelled',
  repair_failed: 'states.repairFailed',
  service_binary_missing: 'states.repairMissing',
};

export const ServiceDownState: React.FC = () => {
  const { t } = useTranslation();
  const repairError = useAppStore((s) => s.repairError);
  const repairing = useAppStore((s) => Boolean(s.busy.repair));
  const repairService = useAppStore((s) => s.repairService);

  return (
    <StatePanel
      icon={<Wrench size={24} strokeWidth={1.5} />}
      tone="err"
      title={t('states.serviceDownTitle')}
      description={t('states.serviceDownDesc')}
    >
      <button
        type="button"
        disabled={repairing}
        aria-busy={repairing}
        onClick={() => void repairService()}
        style={primaryBtnStyle}
      >
        {repairing ? (
          <LoaderCircle size={15} strokeWidth={1.6} className="icon-spin" aria-hidden="true" />
        ) : (
          <ShieldCheck size={15} strokeWidth={1.6} />
        )}
        <span>{repairing ? t('states.repairing') : t('states.repairButton')}</span>
      </button>
      {repairError && !repairing && (
        <p role="alert" style={{ margin: '14px 0 0 0', fontSize: 12, color: 'var(--badge-err-text)', maxWidth: 420 }}>
          {t(REPAIR_ERROR_KEY[repairError])}
        </p>
      )}
    </StatePanel>
  );
};

/** Bypass files are gone (antivirus quarantine). Short steps, never "turn protection off". */
export const AntivirusState: React.FC = () => {
  const { t } = useTranslation();
  const recheckFiles = useAppStore((s) => s.recheckFiles);
  const [busy, setBusy] = React.useState(false);
  return (
    <StatePanel
      icon={<ShieldAlert size={24} strokeWidth={1.5} />}
      tone="err"
      title={t('states.avTitle')}
      description={t('states.avDesc')}
    >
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
      <button
        type="button"
        disabled={busy}
        onClick={async () => {
          setBusy(true);
          try {
            await recheckFiles();
          } finally {
            setBusy(false);
          }
        }}
        style={primaryBtnStyle}
      >
        <RefreshCw size={14} strokeWidth={1.6} />
        <span>{t('states.avCheckFiles')}</span>
      </button>
    </StatePanel>
  );
};

export const OfflineState: React.FC = () => {
  const { t } = useTranslation();
  const startScan = useAppStore((s) => s.startScan);
  const starting = useAppStore((s) => Boolean(s.busy.scan));
  return (
    <StatePanel icon={<WifiOff size={24} strokeWidth={1.5} />} title={t('states.offlineTitle')} description={t('states.offlineDesc')}>
      <button type="button" disabled={starting} onClick={() => startScan('fast', 'fast')} style={primaryBtnStyle}>
        <RefreshCw size={14} strokeWidth={1.6} />
        <span>{t('states.retry')}</span>
      </button>
    </StatePanel>
  );
};

export const WhitelistState: React.FC = () => {
  const { t } = useTranslation();
  const startScan = useAppStore((s) => s.startScan);
  const starting = useAppStore((s) => Boolean(s.busy.scan));
  return (
    <StatePanel
      icon={<ShieldAlert size={24} strokeWidth={1.5} />}
      tone="err"
      title={t('states.whitelistTitle')}
      description={t('states.whitelistDesc')}
    >
      <button type="button" disabled={starting} onClick={() => startScan('fast', 'fast')} style={secondaryBtnStyle}>
        <RefreshCw size={14} strokeWidth={1.6} />
        <span>{t('states.retry')}</span>
      </button>
    </StatePanel>
  );
};

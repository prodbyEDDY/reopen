import React, { useEffect } from 'react';
import { Check, Info, TriangleAlert, X } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useAppStore, type Toast } from '@/store/useAppStore';
import { getServiceName } from '@/lib/status';
import { inlineActionStyle } from './StatePanel';

const TONE_COLOR: Record<Toast['tone'], string> = {
  ok: 'var(--badge-ok-text)',
  info: 'var(--text-secondary)',
  warn: 'var(--badge-vpn-text)',
  err: 'var(--badge-err-text)',
};

const ToastItem: React.FC<{ toast: Toast }> = ({ toast }) => {
  const { t, i18n } = useTranslation();
  const lang = i18n.language.startsWith('ru') ? 'ru' : 'en';
  const catalog = useAppStore((s) => s.catalog);
  const dismissToast = useAppStore((s) => s.dismissToast);
  const runToastAction = useAppStore((s) => s.runToastAction);

  useEffect(() => {
    if (toast.sticky) return;
    const timer = setTimeout(() => dismissToast(toast.id), toast.tone === 'err' ? 9000 : 6000);
    return () => clearTimeout(timer);
  }, [toast.id, toast.sticky, toast.tone, dismissToast]);

  const params: Record<string, string | number> = { ...(toast.params ?? {}) };
  if (toast.serviceId) params.service = getServiceName(toast.serviceId, catalog, lang);
  const Icon = toast.tone === 'ok' ? Check : toast.tone === 'info' ? Info : TriangleAlert;

  return (
    <div
      role={toast.tone === 'err' ? 'alert' : 'status'}
      style={{
        width: '100%',
        padding: '10px 10px 10px 12px',
        borderRadius: 'var(--radius-md)',
        background: 'var(--bg-elevated)',
        border: '1px solid var(--border-default)',
        display: 'flex',
        alignItems: 'center',
        gap: 10,
        fontSize: 12,
        lineHeight: 1.4,
        boxShadow: '0 8px 24px rgba(0, 0, 0, 0.35)',
      }}
    >
      <Icon size={14} strokeWidth={1.7} color={TONE_COLOR[toast.tone]} style={{ flexShrink: 0 }} aria-hidden="true" />
      <span style={{ flex: 1, color: 'var(--text-primary)' }}>{t(toast.textKey, params)}</span>
      {toast.action && (
        <button type="button" onClick={() => runToastAction(toast.id)} style={inlineActionStyle}>
          {t(toast.action.labelKey)}
        </button>
      )}
      <button
        type="button"
        aria-label={t('a11y.dismiss')}
        onClick={() => dismissToast(toast.id)}
        style={{ color: 'var(--text-tertiary)', padding: 4, flexShrink: 0 }}
      >
        <X size={13} strokeWidth={1.5} />
      </button>
    </div>
  );
};

/** Unobtrusive in-app notifications (bottom-right, above the footer). */
export const Toasts: React.FC = () => {
  const toasts = useAppStore((s) => s.toasts);
  if (toasts.length === 0) return null;
  return (
    <div
      aria-live="polite"
      style={{
        position: 'absolute',
        right: 24,
        bottom: 'calc(var(--footer-height) + 12px)',
        width: 360,
        maxWidth: 'calc(100% - 48px)',
        display: 'flex',
        flexDirection: 'column',
        gap: 8,
        zIndex: 20,
      }}
    >
      {toasts.map((toast) => (
        <ToastItem key={toast.id} toast={toast} />
      ))}
    </div>
  );
};

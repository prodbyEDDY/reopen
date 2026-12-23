import React, { useEffect, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import i18n from '@/i18n';
import { Sidebar, NavTab } from '@/components/Sidebar';
import { TitleBar } from '@/components/TitleBar';
import { Toasts } from '@/components/Toasts';
import { ConnectingState, ServiceDownState } from '@/components/SystemStates';
import { HomeScreen } from '@/screens/HomeScreen';
import { ScanScreen } from '@/screens/ScanScreen';
import { ServicesScreen } from '@/screens/ServicesScreen';
import { VpnScreen } from '@/screens/VpnScreen';
import { SettingsScreen } from '@/screens/SettingsScreen';
import { HelpScreen } from '@/screens/HelpScreen';
import { TrayWindow } from '@/screens/TrayWindow';
import { useAppStore, type UpdateStatus } from '@/store/useAppStore';
import type { ServiceEventPayload } from '@/types';
import { ipc, ipcListen } from '@/ipc';
import { getOverallStatus, getServiceName, isVpnBinaryMissing } from '@/lib/status';

function isTrayWindow(): boolean {
  return typeof window !== 'undefined' && new URLSearchParams(window.location.search).get('window') === 'tray';
}

/** Quiet Windows notification for background results (Section 5.7). Main window only. */
function notifyOs(evt: ServiceEventPayload): void {
  if (evt.event !== 'notification') return;
  const { code, service_id } = evt.data;
  if (!service_id || (code !== 'service_recovered' && code !== 'service_broken')) return;
  const lang = i18n.language.startsWith('ru') ? 'ru' : 'en';
  const service = getServiceName(service_id, useAppStore.getState().catalog, lang);
  const body = i18n.t(code === 'service_recovered' ? 'notify.osServiceRecovered' : 'notify.osServiceBroken', { service });
  void ipc('show_os_notification', { title: i18n.t('notify.title'), body }).catch(() => undefined);
}

/** Once per release, and only while the window is closed: the button in it says the same. */
function notifyUpdateFound(version: string): void {
  void ipc('show_os_notification', {
    title: i18n.t('notify.title'),
    body: i18n.t('update.osFound', { version }),
  }).catch(() => undefined);
}

export const App: React.FC = () => {
  const { t } = useTranslation();
  const activeTab = useAppStore((s) => s.activeTab);
  const serviceConnected = useAppStore((s) => s.serviceConnected);
  const hydrated = useAppStore((s) => s.hydrated);
  const status = useAppStore((s) => s.status);
  const scanActive = useAppStore((s) => s.scan.active);
  const update = useAppStore((s) => s.update);
  const installUpdate = useAppStore((s) => s.installUpdate);
  const setActiveTab = useAppStore((s) => s.setActiveTab);
  const toggleBypass = useAppStore((s) => s.toggleBypass);

  const isTrayMode = isTrayWindow();

  // First real status from the service (no placeholder data is ever shown).
  useEffect(() => {
    void useAppStore.getState().hydrateFromService();
  }, []);

  // The app and its service are installed together. Different versions mean that the installer
  // could not replace the service (or it was not restarted): repairing puts that right.
  const appVersion = update?.current;
  const serviceVersion = serviceConnected ? status.app_version : '';
  useEffect(() => {
    if (isTrayMode || !appVersion || !serviceVersion) return;
    const textKey = 'update.serviceOutdated';
    if (appVersion === serviceVersion) {
      useAppStore.setState((s) => ({ toasts: s.toasts.filter((toast) => toast.textKey !== textKey) }));
      return;
    }
    useAppStore.getState().pushToast({
      tone: 'warn',
      textKey,
      params: { app: appVersion, service: serviceVersion },
      sticky: true,
      action: { labelKey: 'states.repairButton', run: { kind: 'repair' } },
    });
  }, [isTrayMode, appVersion, serviceVersion]);

  // Events bridged from ReopenService's named pipe by src-tauri (zero UI polling).
  useEffect(() => {
    let active = true;
    const unlisteners: Array<() => void> = [];
    const add = async <T,>(event: string, handler: (payload: T) => void) => {
      const un = await ipcListen<T>(event, handler);
      if (active) unlisteners.push(un);
      else un();
    };
    const store = useAppStore.getState;

    void add<ServiceEventPayload>('reopen:service-event', (evt) => {
      store().handleServiceEvent(evt);
      if (!isTrayMode) notifyOs(evt);
    });
    void add<{ connected: boolean }>('reopen:service-connection', (payload) => {
      store().handleConnection(Boolean(payload?.connected));
    });

    if (!isTrayMode) {
      const takeDeepLink = async () => {
        try {
          const link = await ipc<string | null>('take_pending_deep_link');
          if (link) store().handleDeepLink(link);
        } catch {
          // no pending link
        }
      };
      void takeDeepLink();
      void add('reopen:deep-link', () => void takeDeepLink());
      // src-tauri checks for updates by itself and reports every change.
      void store().loadUpdate();
      void add<UpdateStatus>('reopen:update-state', (state) => store().setUpdate(state));
      void add<string>('reopen:update-found', notifyUpdateFound);
      void add<NavTab>('reopen:navigate', (tab) => store().setActiveTab(tab));
      void add('reopen:tray-toggle-bypass', () => {
        const st = store().status;
        void store().toggleBypass(!st.bypass_on || Boolean(st.game_pause_active));
      });
      void add('reopen:tray-toggle-vpn', () => {
        const st = store().status;
        if (!st.vpn_on && (!st.vpn_configured || isVpnBinaryMissing(st))) {
          store().setActiveTab('vpn');
          void ipc('show_main_window', { tab: 'vpn' }).catch(() => undefined);
          return;
        }
        void store().toggleVpn(!st.vpn_on);
      });
    }

    return () => {
      active = false;
      unlisteners.forEach((fn) => fn());
    };
  }, [isTrayMode]);

  const overall = getOverallStatus(status, { connected: serviceConnected, hydrated, scanActive });
  // Status dot on the tray icon = the sidebar's variant. Nothing is drawn while connecting, so the
  // icon goes straight from plain to the first real state.
  const trayIndicator = hydrated || serviceConnected === false ? overall.variant : null;

  // Localized tray menu + tooltip (Section 9: tray texts come from locales too) + icon state.
  useEffect(() => {
    if (isTrayMode) return;
    void ipc('update_tray', {
      texts: {
        open: t('app.openWindow'),
        toggleBypass: status.bypass_on && !status.game_pause_active ? t('tray.bypassOff') : t('tray.bypassOn'),
        toggleVpn: status.vpn_on ? t('home.vpnDisable') : t('home.vpnEnable'),
        quit: t('app.quit'),
        tooltip: t('tray.tooltip', { status: t(overall.labelKey) }),
      },
      indicator: trayIndicator,
    }).catch(() => undefined);
  }, [isTrayMode, t, overall.labelKey, trayIndicator, status.bypass_on, status.vpn_on, status.game_pause_active]);

  const ready = hydrated && serviceConnected === true;

  // Global keyboard shortcuts (Section 8.5): Ctrl+1..5 tabs, Ctrl+Enter main button
  useEffect(() => {
    if (isTrayMode) return;
    const tabs: NavTab[] = ['home', 'scan', 'services', 'vpn', 'settings'];
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'F1') {
        e.preventDefault();
        setActiveTab('help');
        return;
      }
      if (!e.ctrlKey || e.altKey || e.metaKey) return;
      const idx = Number(e.key) - 1;
      if (idx >= 0 && idx < tabs.length) {
        e.preventDefault();
        setActiveTab(tabs[idx]);
      } else if (e.key === 'Enter' && activeTab === 'home' && ready) {
        e.preventDefault();
        void toggleBypass(!status.bypass_on || Boolean(status.game_pause_active));
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isTrayMode, activeTab, ready, status.bypass_on, status.game_pause_active, setActiveTab, toggleBypass]);

  // A VPN link that was just copied is offered on the VPN screen, each link once (Section 7.2).
  const offeredLink = useRef<string | null>(null);
  useEffect(() => {
    if (isTrayMode || activeTab !== 'vpn') return;
    const look = async () => {
      const link = await ipc<string | null>('clipboard_vpn_link').catch(() => null);
      if (!link || link === offeredLink.current) return;
      offeredLink.current = link;
      useAppStore.getState().setClipboardSuggestion(link);
    };
    void look();
    window.addEventListener('focus', look);
    return () => window.removeEventListener('focus', look);
  }, [isTrayMode, activeTab]);

  if (isTrayMode) {
    return (
      <TrayWindow
        onOpenMain={async (tab) => {
          if (tab) setActiveTab(tab);
          try {
            await ipc('show_main_window', { tab: tab ?? 'home' });
          } catch {
            // Browser preview fallback
          }
        }}
      />
    );
  }

  let content: React.ReactNode;
  if (serviceConnected === false) content = <ServiceDownState />;
  else if (!hydrated) content = <ConnectingState />;
  else if (activeTab === 'home') content = <HomeScreen />;
  else if (activeTab === 'scan') content = <ScanScreen />;
  else if (activeTab === 'services') content = <ServicesScreen />;
  else if (activeTab === 'vpn') content = <VpnScreen />;
  else if (activeTab === 'help')
    content = (
      <HelpScreen
        onRescan={() => void useAppStore.getState().startScan('fast', 'fast')}
        onExportDiagnostics={async () => {
          const res = await useAppStore.getState().exportDiagnostics();
          if ('path' in res) await useAppStore.getState().revealExportedFile(res.path);
        }}
      />
    );
  else content = <SettingsScreen />;

  return (
    <div
      style={{
        width: '100%',
        height: '100%',
        display: 'flex',
        background: 'var(--bg-canvas)',
        overflow: 'hidden',
      }}
    >
      <Sidebar
        activeTab={activeTab}
        onSelect={setActiveTab}
        statusVariant={overall.variant}
        statusLabel={t(overall.labelKey)}
        statusIcon={overall.icon}
        update={update}
        onInstallUpdate={() => void installUpdate()}
      />
      <main
        style={{
          position: 'relative',
          flex: 1,
          minWidth: 0,
          height: '100%',
          display: 'flex',
          flexDirection: 'column',
        }}
      >
        <TitleBar />
        <div
          key={ready ? activeTab : 'state'}
          className="screen-enter"
          style={{ flex: 1, minHeight: 0, display: 'flex', flexDirection: 'column' }}
        >
          {content}
        </div>
        <Toasts />
      </main>
    </div>
  );
};

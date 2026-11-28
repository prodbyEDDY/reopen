import React, { useEffect } from 'react';
import { useTranslation } from 'react-i18next';
import { Sidebar, NavTab } from '@/components/Sidebar';
import { TitleBar } from '@/components/TitleBar';
import { HomeScreen } from '@/screens/HomeScreen';
import { ScanScreen } from '@/screens/ScanScreen';
import { ServicesScreen } from '@/screens/ServicesScreen';
import { VpnScreen } from '@/screens/VpnScreen';
import { SettingsScreen } from '@/screens/SettingsScreen';
import { TrayWindow } from '@/screens/TrayWindow';
import { useAppStore, type ServiceEventPayload } from '@/store/useAppStore';
import type { BadgeVariant } from '@/components/StatusBadge';

const VPN_CLIPBOARD_RE = /^(vless|vmess|trojan|ss|hysteria2|hy2|tuic|wireguard|happ):\/\//i;

export const App: React.FC = () => {
  const { t } = useTranslation();
  const {
    activeTab,
    serviceConnected,
    status,
    scan,
    updateAvailable,
    setActiveTab,
    hydrateFromService,
    toggleBypass,
    toggleVpn,
    setClipboardSuggestion,
    handleServiceEvent,
  } = useAppStore();

  const isTrayMode =
    typeof window !== 'undefined' &&
    new URLSearchParams(window.location.search).get('window') === 'tray';

  useEffect(() => {
    hydrateFromService();
  }, [hydrateFromService]);

  // Subscribe to Tauri events bridged from ReopenService named pipe (zero UI polling)
  useEffect(() => {
    let active = true;
    const unlisteners: Array<() => void> = [];
    (async () => {
      try {
        const { listen } = await import('@tauri-apps/api/event');
        if (!active) return;
        unlisteners.push(
          await listen<ServiceEventPayload>('reopen:service-event', (e) => {
            handleServiceEvent(e.payload);
          })
        );
        unlisteners.push(
          await listen<NavTab>('reopen:navigate', (e) => {
            setActiveTab(e.payload);
          })
        );
        unlisteners.push(
          await listen('reopen:tray-toggle-bypass', () => {
            const st = useAppStore.getState().status;
            toggleBypass(!st.bypass_on);
          })
        );
        unlisteners.push(
          await listen('reopen:tray-toggle-vpn', () => {
            const st = useAppStore.getState().status;
            toggleVpn(!st.vpn_on);
          })
        );
      } catch {
        // Non-Tauri browser preview
      }
    })();
    return () => {
      active = false;
      unlisteners.forEach((fn) => fn());
    };
  }, [handleServiceEvent, setActiveTab, toggleBypass, toggleVpn]);

  // Global keyboard shortcuts (Section 8.5): Ctrl+1..5 tabs, Ctrl+Enter main button
  useEffect(() => {
    if (isTrayMode) return;
    const tabs: NavTab[] = ['home', 'scan', 'services', 'vpn', 'settings'];
    const onKeyDown = (e: KeyboardEvent) => {
      if (!e.ctrlKey || e.altKey || e.metaKey) return;
      const idx = Number(e.key) - 1;
      if (idx >= 0 && idx < tabs.length) {
        e.preventDefault();
        setActiveTab(tabs[idx]);
      } else if (e.key === 'Enter' && activeTab === 'home') {
        e.preventDefault();
        toggleBypass(!status.bypass_on);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isTrayMode, activeTab, status.bypass_on, setActiveTab, toggleBypass]);

  // Auto-detect VPN URI in clipboard on window focus (Section 7.2)
  useEffect(() => {
    if (isTrayMode) return;
    const onFocus = async () => {
      try {
        const text = await navigator.clipboard?.readText?.();
        if (text && VPN_CLIPBOARD_RE.test(text.trim())) {
          setClipboardSuggestion(text.trim());
        }
      } catch {
        // Clipboard permission denied or unavailable — silently ignore
      }
    };
    window.addEventListener('focus', onFocus);
    return () => window.removeEventListener('focus', onFocus);
  }, [isTrayMode, setClipboardSuggestion]);

  if (isTrayMode) {
    return (
      <TrayWindow
        onOpenMain={async (tab) => {
          if (tab) setActiveTab(tab);
          try {
            const { invoke } = await import('@tauri-apps/api/core');
            await invoke('show_main_window', { tab: tab ?? 'home' });
          } catch {
            // Browser preview fallback
          }
        }}
      />
    );
  }

  let statusVariant: BadgeVariant = 'idle';
  let statusLabel = t('sidebarStatus.off');
  let statusIcon: 'auto' | 'shield' | 'spinner' | 'game' | 'none' = 'none';

  if (!serviceConnected) {
    statusVariant = 'err';
    statusLabel = t('sidebarStatus.serviceDown');
  } else if (status.offline) {
    statusVariant = 'idle';
    statusLabel = t('sidebarStatus.offline');
  } else if (status.whitelist_mode) {
    statusVariant = 'err';
    statusLabel = t('sidebarStatus.whitelist');
  } else if (status.game_pause_active) {
    statusVariant = 'vpn';
    statusLabel = t('sidebarStatus.gamePause');
    statusIcon = 'game';
  } else if (scan.active || status.scanning) {
    statusVariant = 'scan';
    statusLabel = t('sidebarStatus.scanning');
    statusIcon = 'spinner';
  } else if (status.bypass_on && status.vpn_on) {
    statusVariant = 'ok';
    statusLabel = t('sidebarStatus.bothOn');
  } else if (status.bypass_on) {
    statusVariant = 'ok';
    statusLabel = t('sidebarStatus.bypassOn');
  } else if (status.vpn_on) {
    statusVariant = 'vpn';
    statusLabel = t('sidebarStatus.vpnOnly');
    statusIcon = 'shield';
  } else if (status.first_run) {
    statusVariant = 'idle';
    statusLabel = t('sidebarStatus.firstRun');
  }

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
        statusVariant={statusVariant}
        statusLabel={statusLabel}
        statusIcon={statusIcon}
        updateVersion={updateAvailable}
      />
      <main style={{ flex: 1, minWidth: 0, height: '100%', display: 'flex', flexDirection: 'column' }}>
        <TitleBar />
        {activeTab === 'home' && <HomeScreen />}
        {activeTab === 'scan' && <ScanScreen />}
        {activeTab === 'services' && <ServicesScreen />}
        {activeTab === 'vpn' && <VpnScreen />}
        {activeTab === 'settings' && <SettingsScreen />}
      </main>
    </div>
  );
};

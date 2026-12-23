import { create } from 'zustand';
import i18n, { resolveInitialLanguage } from '@/i18n';
import type { NavTab } from '@/components/Sidebar';
import { ipc, toIpcError, type IpcError, type IpcErrorCode } from '@/ipc';
import { parseImportDeepLink } from '@/lib/deepLink';
import { isBypassBinaryMissing, isVpnBinaryMissing } from '@/lib/status';
import type {
  AppSettings,
  CatalogService,
  ScanDepth,
  ScanScope,
  ServiceEventPayload,
  ServiceRoute,
  ServiceState,
  SystemStatus,
  VpnScope,
} from '@/types';

export type {
  AppSettings,
  CatalogService,
  ConflictProcess,
  CustomDomainEntry,
  DnsMode,
  ServiceEventPayload,
  ServiceRoute,
  ServiceRuntimeStatus,
  ServiceState,
  SubscriptionInfo,
  SystemStatus,
  VpnScope,
  VpnServerSummary,
} from '@/types';

export interface ScanProgressState {
  /** A scan is running in the service (mirrors status.scanning + progress events). */
  active: boolean;
  /** startScan request sent, waiting for the service to accept it. */
  starting: boolean;
  /** cancelScan sent, waiting for the service to stop. */
  cancelling: boolean;
  completed: boolean;
  percent: number;
  done: number;
  total: number;
  /** null until the service reports an estimate. */
  etaSeconds: number | null;
  currentServiceId: string | null;
  foundWorkingCount: number;
  durationSeconds: number;
  serviceStates: Record<string, ServiceState>;
  vpnOnlyIds: string[];
}

export type ToastTone = 'ok' | 'info' | 'warn' | 'err';

export type ToastAction =
  | { kind: 'scanService'; serviceId: string }
  | { kind: 'scanFast' }
  | { kind: 'repair' }
  | { kind: 'installUpdate' }
  | { kind: 'openTab'; tab: NavTab };

export interface Toast {
  id: number;
  tone: ToastTone;
  textKey: string;
  params?: Record<string, string | number>;
  /** Resolved to the localized service name (`{{service}}`) when rendered. */
  serviceId?: string;
  action?: { labelKey: string; run: ToastAction };
  /** Stays until dismissed. */
  sticky?: boolean;
}

export type ExportResult = { path: string } | { error: IpcErrorCode };

/** Mirrors `updates::UpdateStatus` in src-tauri: the only source for everything about updates. */
export interface UpdateStatus {
  /** Version of this app. */
  current: string;
  /** The newer version, null when up to date (or nothing is known yet). */
  version: string | null;
  /** Its installer is downloaded and verified: a click installs at once. */
  ready: boolean;
  checking: boolean;
  /** Download progress while a download is running. */
  percent: number | null;
  installing: boolean;
  /** When GitHub last answered (unix seconds). */
  last_check: number | null;
  error: 'check_failed' | 'download_failed' | 'install_failed' | 'install_cancelled' | null;
}

/** Why the elevated repair did not bring the service back (shown on the Service-down screen). */
export type RepairError = 'repair_cancelled' | 'repair_failed' | 'service_binary_missing';

/** A scan the user asked for (kept to retry it from the conflicts screen). */
export interface ScanRequest {
  scope: ScanScope;
  depth: ScanDepth;
  serviceId?: string;
}

export interface AppStore {
  activeTab: NavTab;
  /** null = not known yet (connecting), false = service unreachable. */
  serviceConnected: boolean | null;
  /** A real SystemStatus has been received at least once. */
  hydrated: boolean;
  /** The service answered but its status could not be read. */
  hydrateFailed: boolean;
  status: SystemStatus;
  catalog: CatalogService[];
  scan: ScanProgressState;
  /** startScan was rejected with conflict_detected; the conflicts screen offers to retry it. */
  scanConflict: ScanRequest | null;
  vpnImportError: IpcErrorCode | null;
  /** Link from `reopen://import?url=…` waiting for the user's confirmation. */
  deepLinkImport: string | null;
  clipboardSuggestion: string | null;
  /** null until src-tauri has answered. */
  update: UpdateStatus | null;
  dismissedNewNetwork: boolean;
  /** Error code for the "add site" input. */
  lastError: IpcErrorCode | null;
  busy: Record<string, boolean>;
  repairError: RepairError | null;
  toasts: Toast[];

  setActiveTab: (tab: NavTab) => void;
  setCatalog: (services: CatalogService[]) => void;
  hydrateFromService: () => Promise<void>;
  handleConnection: (connected: boolean) => void;
  toggleBypass: (on: boolean) => Promise<boolean>;
  toggleVpn: (on: boolean) => Promise<boolean>;
  startScan: (scope: ScanScope, depth: ScanDepth, serviceId?: string, ignoreConflicts?: boolean) => Promise<boolean>;
  cancelScan: () => Promise<void>;
  dismissScanConflict: () => void;
  setServiceRoute: (serviceId: string, route: ServiceRoute) => Promise<boolean>;
  setServiceEnabled: (serviceId: string, enabled: boolean) => Promise<boolean>;
  setServicePinned: (serviceId: string, pinned: boolean) => Promise<boolean>;
  addCustomDomain: (domain: string) => Promise<boolean>;
  removeCustomDomain: (domain: string) => Promise<boolean>;
  clearDomainError: () => void;
  importVpn: (linkOrUrl: string) => Promise<boolean>;
  clearVpnImportError: () => void;
  refreshSubscription: () => Promise<boolean>;
  selectServer: (id: string) => Promise<boolean>;
  setVpnScope: (scope: VpnScope, ruDirect: boolean) => Promise<boolean>;
  updateSettings: (patch: Partial<AppSettings>) => Promise<boolean>;
  exportDiagnostics: () => Promise<ExportResult>;
  revealExportedFile: (path: string) => Promise<void>;
  resetAll: (keepVpn: boolean) => Promise<boolean>;
  dismissNewNetwork: () => void;
  setClipboardSuggestion: (val: string | null) => void;
  handleDeepLink: (raw: string) => void;
  cancelDeepLink: () => void;
  repairService: () => Promise<void>;
  setUpdate: (update: UpdateStatus) => void;
  loadUpdate: () => Promise<void>;
  checkForUpdate: () => Promise<void>;
  installUpdate: () => Promise<void>;
  recheckFiles: () => Promise<void>;
  handleServiceEvent: (evt: ServiceEventPayload) => void;
  pushToast: (toast: Omit<Toast, 'id'>) => void;
  dismissToast: (id: number) => void;
  runToastAction: (id: number) => void;
}

/** Neutral placeholder; never rendered as data (screens wait for `hydrated`). */
export const EMPTY_STATUS: SystemStatus = {
  bypass_on: false,
  vpn_on: false,
  vpn_configured: false,
  scanning: false,
  first_run: false,
  offline: false,
  whitelist_mode: false,
  game_pause_active: null,
  missing_binaries: [],
  conflicts: [],
  network: {
    profile_id: '',
    country_code: '',
    isp: '',
    asn: null,
    last_scan_at: null,
    is_new_network: false,
  },
  services: {},
  custom_domains: [],
  vpn_servers: [],
  subscription: null,
  settings: {
    autostart: false,
    auto_check: false,
    game_mode: false,
    dns_mode: 'auto',
    telemetry_opt_in: false,
    language: 'auto',
    country_override: null,
    update_mode: 'auto',
    vpn_scope: 'blocked',
    vpn_ru_direct: true,
    vpn_auto_fastest: true,
  },
  app_version: '',
  catalog_version: '',
  bypass_error: null,
  vpn_error: null,
};

export const INITIAL_SCAN: ScanProgressState = {
  active: false,
  starting: false,
  cancelling: false,
  completed: false,
  percent: 0,
  done: 0,
  total: 0,
  etaSeconds: null,
  currentServiceId: null,
  foundWorkingCount: 0,
  durationSeconds: 0,
  serviceStates: {},
  vpnOnlyIds: [],
};

/** After a command fails with SERVICE_UNAVAILABLE, re-check once (not a polling loop). */
const RECONNECT_CHECK_MS = 2_000;
/** After a successful repair the service needs a moment to open its pipe: bounded re-checks. */
const REPAIR_RECHECK_ATTEMPTS = 10;
const REPAIR_RECHECK_MS = 1_000;
const MAX_TOASTS = 4;

// Incremented for every statusChanged event. A command response is applied only if no event
// arrived while it was in flight — otherwise the event stream already carries newer state.
let statusEventSeq = 0;
let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
let toastSeq = 0;
let settingsQueue: Promise<unknown> = Promise.resolve();

function mirrorScan(scan: ScanProgressState, scanning: boolean): ScanProgressState {
  if (scanning) {
    if (scan.active) return scan;
    if (scan.starting) return { ...scan, active: true };
    // Started elsewhere (auto-check, tray, another window): drop stale numbers.
    return { ...INITIAL_SCAN, active: true };
  }
  // The service stopped scanning. Without scanCompleted this was an abort (offline, whitelist,
  // cancel): leave the scanning state instead of waiting forever.
  if (scan.active || scan.cancelling) return { ...scan, active: false, cancelling: false };
  return scan;
}

export const useAppStore = create<AppStore>((set, get) => {
  const applyStatus = (st: SystemStatus) => {
    const lang = resolveInitialLanguage(st.settings.language);
    if (i18n.language !== lang) void i18n.changeLanguage(lang);
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    set((s) => ({
      status: st,
      hydrated: true,
      hydrateFailed: false,
      serviceConnected: true,
      repairError: null,
      scan: mirrorScan(s.scan, st.scanning),
    }));
  };

  const markDisconnected = (scheduleCheck: boolean) => {
    set({ serviceConnected: false });
    if (scheduleCheck && !reconnectTimer) {
      reconnectTimer = setTimeout(() => {
        reconnectTimer = null;
        void get().hydrateFromService();
      }, RECONNECT_CHECK_MS);
    }
  };

  const callStatus = async (
    cmd: string,
    args?: Record<string, unknown>,
    opts: { checkAgain?: boolean } = {},
  ): Promise<SystemStatus> => {
    const seq = statusEventSeq;
    try {
      const st = await ipc<SystemStatus>(cmd, args);
      if (statusEventSeq === seq) applyStatus(st);
      else if (get().serviceConnected !== true) set({ serviceConnected: true });
      return st;
    } catch (raw) {
      const err = toIpcError(raw);
      if (err.code === 'service_unavailable') markDisconnected(opts.checkAgain !== false);
      throw err;
    }
  };

  const pushToast = (toast: Omit<Toast, 'id'>) => {
    set((s) => {
      const rest = s.toasts.filter((x) => !(x.textKey === toast.textKey && x.serviceId === toast.serviceId));
      const next = [...rest, { ...toast, id: ++toastSeq }];
      return { toasts: next.slice(-MAX_TOASTS) };
    });
  };

  /** Shows a short error toast; a missing service is shown as a full screen instead. */
  const reportError = (err: IpcError) => {
    if (err.code === 'service_unavailable') return;
    pushToast({ tone: 'err', textKey: `errors.${err.code}` });
  };

  const runBusy = async <T>(key: string, fallback: T, fn: () => Promise<T>): Promise<T> => {
    if (get().busy[key]) return fallback;
    set((s) => ({ busy: { ...s.busy, [key]: true } }));
    try {
      return await fn();
    } finally {
      set((s) => {
        const busy = { ...s.busy };
        delete busy[key];
        return { busy };
      });
    }
  };

  /** Plain mutating command: apply the returned status or show the error. Never fakes success. */
  const mutate = (busyKey: string, cmd: string, args?: Record<string, unknown>) =>
    runBusy(busyKey, false, async () => {
      try {
        await callStatus(cmd, args);
        return true;
      } catch (raw) {
        reportError(toIpcError(raw));
        return false;
      }
    });

  return {
    activeTab: 'home',
    serviceConnected: null,
    hydrated: false,
    hydrateFailed: false,
    status: EMPTY_STATUS,
    catalog: [],
    scan: INITIAL_SCAN,
    scanConflict: null,
    vpnImportError: null,
    deepLinkImport: null,
    clipboardSuggestion: null,
    update: null,
    dismissedNewNetwork: false,
    lastError: null,
    busy: {},
    repairError: null,
    toasts: [],

    setActiveTab: (tab) => set({ activeTab: tab }),

    // The bundled catalog only provides names, icons and categories for display.
    setCatalog: (services) => set({ catalog: services }),

    hydrateFromService: async () => {
      try {
        await callStatus('ipc_get_status', undefined, { checkAgain: false });
      } catch (raw) {
        if (toIpcError(raw).code !== 'service_unavailable') set({ hydrateFailed: true, serviceConnected: true });
      }
    },

    handleConnection: (connected) => {
      if (connected) {
        void get().hydrateFromService();
      } else {
        set({ serviceConnected: false });
      }
    },

    toggleBypass: (on) =>
      runBusy('bypass', false, async () => {
        try {
          await callStatus('ipc_set_bypass', { on });
          return true;
        } catch (raw) {
          const err = toIpcError(raw);
          reportError(err);
          if (err.code === 'binary_integrity_failed') void get().hydrateFromService();
          return false;
        }
      }),

    toggleVpn: async (on) => {
      // Not configured, or the VPN core is missing: the VPN screen explains what to do.
      if (on && (!get().status.vpn_configured || isVpnBinaryMissing(get().status))) {
        set({ activeTab: 'vpn' });
        return false;
      }
      return runBusy('vpn', false, async () => {
        try {
          await callStatus('ipc_set_vpn', { on });
          return true;
        } catch (raw) {
          const err = toIpcError(raw);
          if (on && err.code === 'vpn_parse_error') {
            set({ activeTab: 'vpn' });
            pushToast({ tone: 'warn', textKey: 'vpn.needLinkFirst' });
          } else {
            reportError(err);
          }
          return false;
        }
      });
    },

    startScan: async (scope, depth, serviceId, ignoreConflicts = false) => {
      if (get().busy.scan) return false;
      if (get().status.scanning) {
        // One scan at a time; just show the running one.
        set({ activeTab: 'scan' });
        return false;
      }
      const prevScan = get().scan;
      set((s) => ({
        activeTab: 'scan',
        busy: { ...s.busy, scan: true },
        scan: { ...INITIAL_SCAN, starting: true },
      }));
      try {
        await callStatus('ipc_start_scan', {
          scope,
          depth,
          serviceId: serviceId ?? null,
          ignoreConflicts,
        });
        set((s) => ({ scanConflict: null, scan: { ...s.scan, starting: false } }));
        return true;
      } catch (raw) {
        const err = toIpcError(raw);
        set((s) => ({ scan: { ...prevScan, starting: false, active: s.status.scanning } }));
        if (err.code === 'conflict_detected') {
          // The list of conflicting programs comes from status.conflicts.
          set({ scanConflict: { scope, depth, serviceId } });
          void get().hydrateFromService();
        } else {
          reportError(err);
          if (err.code === 'binary_integrity_failed') void get().hydrateFromService();
        }
        return false;
      } finally {
        set((s) => {
          const busy = { ...s.busy };
          delete busy.scan;
          return { busy };
        });
      }
    },

    cancelScan: async () => {
      const { scan, status } = get();
      if (!scan.active && !status.scanning) return;
      set((s) => ({ scan: { ...s.scan, cancelling: true } }));
      try {
        await callStatus('ipc_cancel_scan');
      } catch (raw) {
        set((s) => ({ scan: { ...s.scan, cancelling: false } }));
        reportError(toIpcError(raw));
      }
    },

    dismissScanConflict: () => set({ scanConflict: null }),

    setServiceRoute: (serviceId, route) =>
      mutate(`service:${serviceId}`, 'ipc_set_service_route', { serviceId, route }),

    setServiceEnabled: (serviceId, enabled) =>
      mutate(`service:${serviceId}`, 'ipc_set_service_enabled', { serviceId, enabled }),

    setServicePinned: (serviceId, pinned) =>
      mutate(`pin:${serviceId}`, 'ipc_set_service_pinned', { serviceId, pinned }),

    addCustomDomain: async (domain) => {
      const value = domain.trim();
      if (!value) return false;
      set({ lastError: null });
      return runBusy('domain', false, async () => {
        try {
          await callStatus('ipc_add_custom_domain', { domain: value });
          return true;
        } catch (raw) {
          const err = toIpcError(raw);
          if (err.code === 'invalid_domain' || err.code === 'invalid_argument') set({ lastError: err.code });
          else reportError(err);
          return false;
        }
      });
    },

    removeCustomDomain: (domain) =>
      mutate(`service:domain:${domain}`, 'ipc_remove_custom_domain', { domain }),

    clearDomainError: () => set({ lastError: null }),

    importVpn: async (linkOrUrl) => {
      const value = linkOrUrl.trim();
      if (!value) return false;
      set({ vpnImportError: null });
      return runBusy('import', false, async () => {
        try {
          await callStatus('ipc_import_vpn', { linkOrUrl: value });
          set({ clipboardSuggestion: null, deepLinkImport: null });
          return true;
        } catch (raw) {
          const err = toIpcError(raw);
          if (err.code !== 'service_unavailable') set({ vpnImportError: err.code });
          return false;
        }
      });
    },

    clearVpnImportError: () => set({ vpnImportError: null }),

    refreshSubscription: async () => {
      const sub = get().status.subscription;
      if (!sub) return false;
      return runBusy('subscription', false, async () => {
        try {
          await callStatus('ipc_refresh_subscription', { id: sub.id });
          return true;
        } catch (raw) {
          const err = toIpcError(raw);
          if (err.code === 'vpn_parse_error') pushToast({ tone: 'err', textKey: 'vpn.errRefresh' });
          else reportError(err);
          return false;
        }
      });
    },

    selectServer: (id) => mutate('server', 'ipc_select_server', { id }),

    setVpnScope: (scope, ruDirect) => mutate('vpnScope', 'ipc_set_vpn_scope', { scope, ruDirect }),

    // Settings are sent as a whole object; queue updates so quick consecutive changes are
    // each built on top of the service's answer to the previous one.
    updateSettings: (patch) => {
      const run = async () => {
        const next: AppSettings = { ...get().status.settings, ...patch };
        try {
          await callStatus('ipc_set_settings', { settings: next });
          return true;
        } catch (raw) {
          reportError(toIpcError(raw));
          return false;
        }
      };
      const p = settingsQueue.then(run, run);
      settingsQueue = p;
      return p;
    },

    exportDiagnostics: () =>
      runBusy<ExportResult>('export', { error: 'internal' }, async () => {
        try {
          const path = await ipc<string>('ipc_export_diagnostics');
          return { path };
        } catch (raw) {
          const err = toIpcError(raw);
          if (err.code === 'service_unavailable') markDisconnected(true);
          return { error: err.code };
        }
      }),

    revealExportedFile: async (path) => {
      try {
        await ipc('reveal_exported_file', { path });
      } catch (raw) {
        reportError(toIpcError(raw));
      }
    },

    resetAll: async (keepVpn) => {
      const ok = await mutate('reset', 'ipc_reset_all', { keepVpn });
      if (ok) {
        set({
          scan: INITIAL_SCAN,
          scanConflict: null,
          dismissedNewNetwork: false,
          vpnImportError: null,
          deepLinkImport: null,
        });
      }
      return ok;
    },

    dismissNewNetwork: () => set({ dismissedNewNetwork: true }),
    setClipboardSuggestion: (val) => set({ clipboardSuggestion: val }),

    handleDeepLink: (raw) => {
      const url = parseImportDeepLink(raw);
      if (!url) {
        pushToast({ tone: 'err', textKey: 'vpn.deepLinkInvalid' });
        return;
      }
      // Never import silently: the VPN screen asks for confirmation first.
      set({ deepLinkImport: url, activeTab: 'vpn', vpnImportError: null });
    },

    cancelDeepLink: () => set({ deepLinkImport: null }),

    // Runs `reopen-service.exe --repair` through the UAC prompt (src-tauri), then reads the real
    // status again. Success is only what the service itself reports afterwards.
    repairService: () =>
      runBusy<void>('repair', undefined, async () => {
        set({ repairError: null });
        try {
          await ipc('repair_service_elevated');
        } catch (raw) {
          const { code } = toIpcError(raw);
          set({
            repairError:
              code === 'repair_cancelled' || code === 'service_binary_missing' ? code : 'repair_failed',
          });
          // The service may still be reachable (e.g. it came back on its own).
          await get().hydrateFromService();
          return;
        }
        for (let attempt = 0; attempt < REPAIR_RECHECK_ATTEMPTS; attempt += 1) {
          await get().hydrateFromService();
          if (get().serviceConnected === true) return;
          await new Promise((resolve) => setTimeout(resolve, REPAIR_RECHECK_MS));
        }
        if (get().serviceConnected !== true) set({ repairError: 'repair_failed' });
      }),

    setUpdate: (update) => set({ update }),

    // On start: what is known about updates, and how the installation before this start ended.
    loadUpdate: async () => {
      try {
        const known = await ipc<UpdateStatus | null>('update_status');
        if (known) get().setUpdate(known);
        const done = await ipc<{ version: string; ok: boolean } | null>('update_take_result');
        if (done?.ok) {
          pushToast({ tone: 'ok', textKey: 'update.installed', params: { version: done.version } });
        } else if (done) {
          pushToast({
            tone: 'err',
            textKey: 'update.notInstalled',
            params: { version: done.version },
            sticky: true,
            action: { labelKey: 'update.tryAgain', run: { kind: 'installUpdate' } },
          });
        }
      } catch {
        // The app works without its updater; the settings show that nothing is known.
      }
    },

    checkForUpdate: () =>
      runBusy<void>('updateCheck', undefined, async () => {
        try {
          get().setUpdate(await ipc<UpdateStatus>('update_check'));
        } catch {
          // The reason is in `update.error` and shown next to the button.
        }
      }),

    // Downloads the installer first if that has not happened yet. On success the installer opens
    // and this process ends, so everything after the call is about a failure.
    installUpdate: () =>
      runBusy<void>('updateInstall', undefined, async () => {
        try {
          await ipc('update_install');
        } catch (raw) {
          const { code } = toIpcError(raw);
          pushToast({ tone: code === 'update_install_cancelled' ? 'info' : 'err', textKey: `errors.${code}` });
        }
      }),

    recheckFiles: async () => {
      await get().hydrateFromService();
      const { serviceConnected, status } = get();
      if (serviceConnected && isBypassBinaryMissing(status)) {
        pushToast({ tone: 'warn', textKey: 'states.avStillMissing' });
      }
    },

    handleServiceEvent: (evt) => {
      switch (evt.event) {
        case 'statusChanged':
          statusEventSeq += 1;
          applyStatus(evt.data);
          break;
        case 'scanProgress':
          set((s) => ({
            scan: {
              ...s.scan,
              active: true,
              starting: false,
              completed: false,
              percent: evt.data.percent,
              done: evt.data.done,
              total: evt.data.total,
              etaSeconds: evt.data.eta_seconds,
              currentServiceId: evt.data.current_service_id,
              foundWorkingCount: evt.data.found_working_count,
              serviceStates: evt.data.service_states,
            },
          }));
          break;
        case 'scanCompleted':
          set((s) => ({
            scan: {
              ...s.scan,
              active: false,
              starting: false,
              cancelling: false,
              completed: true,
              percent: 100,
              done: evt.data.total_count,
              total: evt.data.total_count,
              etaSeconds: 0,
              currentServiceId: null,
              foundWorkingCount: evt.data.working_count,
              vpnOnlyIds: evt.data.vpn_only_ids,
              durationSeconds: evt.data.duration_seconds,
            },
          }));
          break;
        case 'notification': {
          const serviceId = evt.data.service_id ?? undefined;
          switch (evt.data.code) {
            case 'game_mode_paused':
              pushToast(
                serviceId
                  ? { tone: 'warn', textKey: 'notify.gameModePaused', params: { game: serviceId } }
                  : { tone: 'warn', textKey: 'notify.gameModePausedGeneric' },
              );
              break;
            case 'auto_repick':
              // Followed by service_recovered or service_broken.
              if (serviceId) pushToast({ tone: 'info', textKey: 'notify.autoRepick', serviceId });
              break;
            case 'service_recovered':
              if (serviceId) pushToast({ tone: 'ok', textKey: 'notify.serviceRecovered', serviceId });
              break;
            case 'service_broken':
              if (serviceId)
                pushToast({
                  tone: 'err',
                  textKey: 'notify.serviceBroken',
                  serviceId,
                  sticky: true,
                  action: { labelKey: 'notify.checkAction', run: { kind: 'scanService', serviceId } },
                });
              break;
            case 'new_network':
              // A new network brings the Home banner back; the toast covers the other tabs.
              set({ dismissedNewNetwork: false });
              if (get().activeTab === 'home' && get().status.network.is_new_network) break;
              pushToast({
                tone: 'info',
                textKey: 'notify.newNetwork',
                action: { labelKey: 'home.checkAction', run: { kind: 'scanFast' } },
              });
              break;
            case 'scan_offline':
            case 'scan_whitelist':
              // The service aborted the scan before it started (no scanCompleted follows):
              // leave the scanning state and re-read the status that now says offline/whitelist.
              set((s) => ({ scan: { ...s.scan, active: false, starting: false, cancelling: false, completed: false } }));
              pushToast(
                evt.data.code === 'scan_offline'
                  ? { tone: 'warn', textKey: 'notify.scanOffline' }
                  : { tone: 'err', textKey: 'notify.scanWhitelist' },
              );
              void get().hydrateFromService();
              break;
            default:
              break;
          }
          break;
        }
        default:
          break;
      }
    },

    pushToast,

    dismissToast: (id) => set((s) => ({ toasts: s.toasts.filter((x) => x.id !== id) })),

    runToastAction: (id) => {
      const toast = get().toasts.find((x) => x.id === id);
      get().dismissToast(id);
      const run = toast?.action?.run;
      if (!run) return;
      if (run.kind === 'scanService') void get().startScan('single', 'deep', run.serviceId);
      else if (run.kind === 'scanFast') void get().startScan('fast', 'fast');
      else if (run.kind === 'repair') void get().repairService();
      else if (run.kind === 'installUpdate') void get().installUpdate();
      else set({ activeTab: run.tab });
    },
  };
});

/** Test helper: back to the initial, not-yet-connected state. */
export function resetAppStore(): void {
  if (reconnectTimer) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
  statusEventSeq = 0;
  settingsQueue = Promise.resolve();
  useAppStore.setState({
    activeTab: 'home',
    serviceConnected: null,
    hydrated: false,
    hydrateFailed: false,
    status: EMPTY_STATUS,
    scan: INITIAL_SCAN,
    scanConflict: null,
    vpnImportError: null,
    deepLinkImport: null,
    clipboardSuggestion: null,
    update: null,
    dismissedNewNetwork: false,
    lastError: null,
    busy: {},
    repairError: null,
    toasts: [],
  });
}

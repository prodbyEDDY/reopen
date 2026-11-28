import { create } from 'zustand';
import i18n, { resolveInitialLanguage } from '@/i18n';
import type { NavTab } from '@/components/Sidebar';

export type ServiceRoute = 'bypass' | 'vpn' | 'direct';
export type DnsMode = 'auto' | 'always' | 'off';
export type VpnScope = 'blocked' | 'all';
export type ServiceState =
  | 'ok'
  | 'scanning'
  | 'need_vpn'
  | 'geo_block'
  | 'failed'
  | 'waiting'
  | 'direct'
  | 'disabled';

export interface CatalogService {
  id: string;
  name: { ru: string; en: string };
  icon: string;
  category:
    | 'social'
    | 'messengers'
    | 'video'
    | 'music'
    | 'games'
    | 'ai'
    | 'work'
    | 'dev'
    | 'news'
    | 'other';
  regions: Partial<
    Record<
      string,
      {
        block: string;
        since: string;
        source: string;
        pinRank?: number;
      }
    >
  >;
  infraGroup: string;
  domains: string[];
  testEndpoints: string[];
  protocols: string[];
  throttleKbps?: number;
}

export interface ServiceRuntimeStatus {
  id: string;
  state: ServiceState;
  route: ServiceRoute;
  enabled: boolean;
  pinned: boolean;
  strategy_id?: string | null;
  last_checked?: string | null;
}

export interface CustomDomainEntry {
  domain: string;
  route: ServiceRoute;
  enabled: boolean;
  state: ServiceState;
  strategy_id?: string | null;
}

export interface VpnServerSummary {
  id: string;
  name: string;
  country_code: string;
  host: string;
  protocol: string;
  ping_ms?: number | null;
  selected: boolean;
}

export interface SubscriptionInfo {
  id: string;
  title: string;
  remaining_bytes?: number | null;
  total_bytes?: number | null;
  expire_at?: string | null;
  expired: boolean;
}

export interface ConflictProcess {
  display_name: string;
  process_name: string;
  reason_code: string;
}

export interface AppSettings {
  autostart: boolean;
  auto_check: boolean;
  game_mode: boolean;
  dns_mode: DnsMode;
  telemetry_opt_in: boolean;
  language: 'auto' | 'ru' | 'en';
  country_override: string | null;
  update_mode: 'auto' | 'notify';
  vpn_scope: VpnScope;
  vpn_ru_direct: boolean;
  vpn_auto_fastest: boolean;
}

export interface ScanProgressState {
  active: boolean;
  completed: boolean;
  percent: number;
  done: number;
  total: number;
  etaSeconds: number;
  currentServiceId: string | null;
  foundWorkingCount: number;
  durationSeconds: number;
  serviceStates: Record<string, ServiceState>;
  vpnOnlyIds: string[];
}

export interface SystemStatus {
  bypass_on: boolean;
  vpn_on: boolean;
  vpn_configured: boolean;
  scanning: boolean;
  first_run: boolean;
  offline: boolean;
  whitelist_mode: boolean;
  game_pause_active: string | null;
  missing_binaries: string[];
  conflicts: ConflictProcess[];
  network: {
    profile_id: string;
    country_code: string;
    isp: string;
    asn?: number | null;
    last_scan_at?: string | null;
    is_new_network: boolean;
  };
  services: Record<string, ServiceRuntimeStatus>;
  custom_domains: CustomDomainEntry[];
  vpn_servers: VpnServerSummary[];
  subscription: SubscriptionInfo | null;
  settings: AppSettings;
  app_version: string;
  catalog_version: string;
}

async function tauriInvoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T | null> {
  try {
    const { invoke } = await import('@tauri-apps/api/core');
    return await invoke<T>(cmd, args);
  } catch {
    return null;
  }
}

export interface AppStore {
  activeTab: NavTab;
  serviceConnected: boolean;
  status: SystemStatus;
  catalog: CatalogService[];
  scan: ScanProgressState;
  vpnImportError: string | null;
  clipboardSuggestion: string | null;
  updateAvailable: string | null;
  dismissedNewNetwork: boolean;
  lastError: string | null;

  setActiveTab: (tab: NavTab) => void;
  setCatalog: (services: CatalogService[]) => void;
  hydrateFromService: () => Promise<void>;
  toggleBypass: (on: boolean) => Promise<void>;
  toggleVpn: (on: boolean) => Promise<void>;
  startScan: (scope: 'fast' | 'full' | 'single', depth: 'fast' | 'deep', serviceId?: string, ignoreConflicts?: boolean) => Promise<void>;
  cancelScan: () => Promise<void>;
  setServiceRoute: (serviceId: string, route: ServiceRoute) => Promise<void>;
  setServiceEnabled: (serviceId: string, enabled: boolean) => Promise<void>;
  setServicePinned: (serviceId: string, pinned: boolean) => Promise<void>;
  addCustomDomain: (domain: string) => Promise<void>;
  removeCustomDomain: (domain: string) => Promise<void>;
  importVpn: (linkOrUrl: string) => Promise<void>;
  refreshSubscription: () => Promise<void>;
  selectServer: (id: string) => Promise<void>;
  setVpnScope: (scope: VpnScope, ruDirect: boolean) => Promise<void>;
  updateSettings: (patch: Partial<AppSettings>) => Promise<void>;
  exportDiagnostics: () => Promise<string | null>;
  resetAll: (keepVpn: boolean) => Promise<void>;
  dismissNewNetwork: () => void;
  setClipboardSuggestion: (val: string | null) => void;
  repairService: () => Promise<void>;
  handleServiceEvent: (evt: ServiceEventPayload) => void;
}

export type ServiceEventPayload =
  | { event: 'statusChanged'; data: SystemStatus }
  | {
      event: 'scanProgress';
      data: {
        percent: number;
        done: number;
        total: number;
        eta_seconds: number;
        current_service_id: string | null;
        found_working_count: number;
        service_states: Record<string, ServiceState>;
      };
    }
  | {
      event: 'scanCompleted';
      data: {
        working_count: number;
        total_count: number;
        vpn_only_ids: string[];
        duration_seconds: number;
      };
    }
  | { event: 'logLine'; data: { level: string; timestamp: string; message: string } }
  | { event: 'notification'; data: { code: string; service_id?: string | null } };

const DEFAULT_STATUS: SystemStatus = {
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
    profile_id: 'default',
    country_code: 'VN',
    isp: 'VNPT',
    asn: 45899,
    last_scan_at: new Date(Date.now() - 12 * 60 * 1000).toISOString(),
    is_new_network: false,
  },
  services: {},
  custom_domains: [],
  vpn_servers: [],
  subscription: null,
  settings: {
    autostart: true,
    auto_check: true,
    game_mode: true,
    dns_mode: 'auto',
    telemetry_opt_in: false,
    language: 'auto',
    country_override: null,
    update_mode: 'auto',
    vpn_scope: 'blocked',
    vpn_ru_direct: true,
    vpn_auto_fastest: true,
  },
  app_version: '0.1.0',
  catalog_version: '2026-11-28',
};

export const useAppStore = create<AppStore>((set, get) => ({
  activeTab: 'home',
  serviceConnected: true,
  status: DEFAULT_STATUS,
  catalog: [],
  scan: {
    active: false,
    completed: false,
    percent: 0,
    done: 0,
    total: 0,
    etaSeconds: 60,
    currentServiceId: null,
    foundWorkingCount: 0,
    durationSeconds: 0,
    serviceStates: {},
    vpnOnlyIds: [],
  },
  vpnImportError: null,
  clipboardSuggestion: null,
  updateAvailable: null,
  dismissedNewNetwork: false,
  lastError: null,

  setActiveTab: (tab) => set({ activeTab: tab }),

  setCatalog: (services) => {
    const current = get().status;
    const country = current.settings.country_override || current.network.country_code || 'VN';
    const nextMap: Record<string, ServiceRuntimeStatus> = { ...current.services };
    for (const svc of services) {
      if (!nextMap[svc.id]) {
        const reg = svc.regions[country];
        const isVpnOnly = reg ? reg.block === 'ip_block' || reg.block === 'geo_block' : false;
        const pinned = reg?.pinRank !== undefined && reg.pinRank <= 6;
        nextMap[svc.id] = {
          id: svc.id,
          state: isVpnOnly ? (reg?.block === 'geo_block' ? 'geo_block' : 'need_vpn') : 'waiting',
          route: isVpnOnly ? 'vpn' : 'bypass',
          enabled: pinned && !isVpnOnly,
          pinned,
          strategy_id: null,
          last_checked: null,
        };
      }
    }
    set({
      catalog: services,
      status: { ...current, services: nextMap },
    });
  },

  hydrateFromService: async () => {
    const res = await tauriInvoke<SystemStatus>('ipc_get_status');
    if (res) {
      const lang = resolveInitialLanguage(res.settings.language);
      if (i18n.language !== lang) await i18n.changeLanguage(lang);
      set({ status: res, serviceConnected: true, lastError: null });
    }
  },

  toggleBypass: async (on) => {
    const res = await tauriInvoke<SystemStatus>('ipc_set_bypass', { on });
    if (res) {
      set({ status: res });
    } else {
      const cur = get().status;
      set({ status: { ...cur, bypass_on: on, game_pause_active: on ? null : cur.game_pause_active } });
    }
  },

  toggleVpn: async (on) => {
    const res = await tauriInvoke<SystemStatus>('ipc_set_vpn', { on });
    if (res) {
      set({ status: res });
    } else {
      const cur = get().status;
      if (!cur.vpn_configured && on) {
        set({ activeTab: 'vpn' });
        return;
      }
      set({ status: { ...cur, vpn_on: on } });
    }
  },

  startScan: async (scope, depth, serviceId, ignoreConflicts = false) => {
    set({
      activeTab: 'scan',
      scan: {
        ...get().scan,
        active: true,
        completed: false,
        percent: 5,
        done: 0,
        etaSeconds: depth === 'deep' ? 180 : 60,
      },
    });
    const res = await tauriInvoke<SystemStatus>('ipc_start_scan', {
      scope,
      depth,
      serviceId: serviceId ?? null,
      ignoreConflicts,
    });
    if (res) set({ status: res });
  },

  cancelScan: async () => {
    await tauriInvoke('ipc_cancel_scan');
    set({
      scan: { ...get().scan, active: false },
      status: { ...get().status, scanning: false },
    });
  },

  setServiceRoute: async (serviceId, route) => {
    const res = await tauriInvoke<SystemStatus>('ipc_set_service_route', { serviceId, route });
    if (res) {
      set({ status: res });
    } else {
      const cur = get().status;
      const existing = cur.services[serviceId];
      if (!existing) return;
      set({
        status: {
          ...cur,
          services: {
            ...cur.services,
            [serviceId]: { ...existing, route },
          },
        },
      });
    }
  },

  setServiceEnabled: async (serviceId, enabled) => {
    const res = await tauriInvoke<SystemStatus>('ipc_set_service_enabled', { serviceId, enabled });
    if (res) {
      set({ status: res });
    } else {
      const cur = get().status;
      const existing = cur.services[serviceId];
      if (!existing) return;
      set({
        status: {
          ...cur,
          services: {
            ...cur.services,
            [serviceId]: { ...existing, enabled, state: enabled ? 'ok' : 'disabled' },
          },
        },
      });
    }
  },

  setServicePinned: async (serviceId, pinned) => {
    const res = await tauriInvoke<SystemStatus>('ipc_set_service_pinned', { serviceId, pinned });
    if (res) {
      set({ status: res });
    } else {
      const cur = get().status;
      const existing = cur.services[serviceId];
      if (!existing) return;
      set({
        status: {
          ...cur,
          services: {
            ...cur.services,
            [serviceId]: { ...existing, pinned },
          },
        },
      });
    }
  },

  addCustomDomain: async (domain) => {
    const trimmed = domain.trim().toLowerCase();
    if (!trimmed) return;
    const res = await tauriInvoke<SystemStatus>('ipc_add_custom_domain', { domain: trimmed });
    if (res) {
      set({ status: res, lastError: null });
    } else {
      const cur = get().status;
      if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(trimmed)) {
        set({ lastError: 'INVALID_DOMAIN' });
        return;
      }
      set({
        lastError: null,
        status: {
          ...cur,
          custom_domains: [
            ...cur.custom_domains.filter((d) => d.domain !== trimmed),
            { domain: trimmed, route: 'bypass', enabled: true, state: 'waiting' },
          ],
        },
      });
    }
  },

  removeCustomDomain: async (domain) => {
    const res = await tauriInvoke<SystemStatus>('ipc_remove_custom_domain', { domain });
    if (res) {
      set({ status: res });
    } else {
      const cur = get().status;
      set({
        status: {
          ...cur,
          custom_domains: cur.custom_domains.filter((d) => d.domain !== domain),
        },
      });
    }
  },

  importVpn: async (linkOrUrl) => {
    const val = linkOrUrl.trim();
    if (!val) return;
    if (val.toLowerCase().startsWith('happ://')) {
      set({ vpnImportError: 'VPN_HAPP_ENCRYPTED' });
      return;
    }
    const res = await tauriInvoke<SystemStatus>('ipc_import_vpn', { linkOrUrl: val });
    if (res) {
      set({ status: res, vpnImportError: null, clipboardSuggestion: null });
    } else {
      set({ vpnImportError: 'VPN_PARSE_ERROR' });
    }
  },

  refreshSubscription: async () => {
    const subId = get().status.subscription?.id ?? 'default';
    const res = await tauriInvoke<SystemStatus>('ipc_refresh_subscription', { id: subId });
    if (res) set({ status: res });
  },

  selectServer: async (id) => {
    const res = await tauriInvoke<SystemStatus>('ipc_select_server', { id });
    if (res) {
      set({ status: res });
    } else {
      const cur = get().status;
      set({
        status: {
          ...cur,
          vpn_servers: cur.vpn_servers.map((s) => ({ ...s, selected: s.id === id })),
        },
      });
    }
  },

  setVpnScope: async (scope, ruDirect) => {
    const res = await tauriInvoke<SystemStatus>('ipc_set_vpn_scope', { scope, ruDirect });
    if (res) {
      set({ status: res });
    } else {
      const cur = get().status;
      set({
        status: {
          ...cur,
          settings: { ...cur.settings, vpn_scope: scope, vpn_ru_direct: ruDirect },
        },
      });
    }
  },

  updateSettings: async (patch) => {
    const cur = get().status;
    const nextSettings = { ...cur.settings, ...patch };
    if (patch.language) {
      const lang = resolveInitialLanguage(patch.language);
      await i18n.changeLanguage(lang);
    }
    const res = await tauriInvoke<SystemStatus>('ipc_set_settings', { settings: nextSettings });
    const updatedStatus = res ?? { ...cur, settings: nextSettings };
    set({ status: updatedStatus });
    // Re-sync default pins & routes when country override changes (Section 6.5)
    if (patch.country_override !== undefined) {
      const country = nextSettings.country_override || updatedStatus.network.country_code || 'VN';
      const nextServices: Record<string, ServiceRuntimeStatus> = { ...updatedStatus.services };
      for (const svc of get().catalog) {
        const reg = svc.regions[country];
        if (reg) {
          const isVpnOnly = reg.block === 'ip_block' || reg.block === 'geo_block';
          const pinned = reg.pinRank !== undefined && reg.pinRank <= 6;
          const prev = nextServices[svc.id];
          nextServices[svc.id] = {
            id: svc.id,
            state: isVpnOnly ? (reg.block === 'geo_block' ? 'geo_block' : 'need_vpn') : (prev?.state ?? 'waiting'),
            route: isVpnOnly ? 'vpn' : 'bypass',
            enabled: pinned && !isVpnOnly,
            pinned,
            strategy_id: prev?.strategy_id ?? null,
            last_checked: prev?.last_checked ?? null,
          };
        }
      }
      set({ status: { ...updatedStatus, services: nextServices } });
    }
  },

  exportDiagnostics: async () => {
    return await tauriInvoke<string>('ipc_export_diagnostics');
  },

  resetAll: async (keepVpn) => {
    const res = await tauriInvoke<SystemStatus>('ipc_reset_all', { keepVpn });
    if (res) {
      set({ status: res });
    } else {
      const cur = get().status;
      set({
        status: {
          ...DEFAULT_STATUS,
          vpn_configured: keepVpn ? cur.vpn_configured : false,
          vpn_servers: keepVpn ? cur.vpn_servers : [],
          subscription: keepVpn ? cur.subscription : null,
        },
      });
    }
  },

  dismissNewNetwork: () => set({ dismissedNewNetwork: true }),
  setClipboardSuggestion: (val) => set({ clipboardSuggestion: val }),

  repairService: async () => {
    await tauriInvoke('repair_service_elevated');
    await get().hydrateFromService();
  },

  handleServiceEvent: (evt) => {
    if (evt.event === 'statusChanged') {
      set({ status: evt.data, serviceConnected: true });
    } else if (evt.event === 'scanProgress') {
      set((s) => ({
        scan: {
          ...s.scan,
          active: evt.data.percent < 100,
          percent: evt.data.percent,
          done: evt.data.done,
          total: evt.data.total,
          etaSeconds: evt.data.eta_seconds,
          currentServiceId: evt.data.current_service_id,
          foundWorkingCount: evt.data.found_working_count,
          serviceStates: evt.data.service_states,
        },
      }));
    } else if (evt.event === 'scanCompleted') {
      set((s) => ({
        scan: {
          ...s.scan,
          active: false,
          completed: true,
          percent: 100,
          foundWorkingCount: evt.data.working_count,
          total: evt.data.total_count,
          vpnOnlyIds: evt.data.vpn_only_ids,
          durationSeconds: evt.data.duration_seconds,
        },
      }));
    }
  },
}));

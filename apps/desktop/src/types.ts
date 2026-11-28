// Mirrors crates/reopen-ipc (snake_case JSON). The service is the only source of truth for
// these values; the UI never derives or invents them.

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
  classification?: string | null;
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
  /** Why the bypass engine is not running although it should (see BYPASS_ERRORS). */
  bypass_error?: string | null;
  /** Why the VPN is not running although it should (see VPN_ERRORS). */
  vpn_error?: string | null;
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

export type ScanScope = 'fast' | 'full' | 'single';
export type ScanDepth = 'fast' | 'deep';

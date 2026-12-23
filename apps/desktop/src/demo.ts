// DEMO BACKEND — browser-only (`pnpm dev` without Tauri) for visual work on screens.
// Loaded lazily by src/ipc.ts only when `isDemoMode()` is true; it is never used inside the
// Tauri app, in tests or in production builds. Everything here is sample data.
//
// Pick a state with `?demo=<preset>`: normal | first_run | offline | whitelist | service_down |
// av | vpn_missing | bypass_error | vpn_error | game | conflict | no_vpn | unknown_country | update

import catalogData from '@catalogs/services.json';
import type {
  CatalogService,
  ServiceEventPayload,
  ServiceRuntimeStatus,
  ServiceState,
  SystemStatus,
  VpnServerSummary,
} from '@/types';

type Listener = (payload: unknown) => void;

const listeners = new Map<string, Set<Listener>>();
const catalog = ((catalogData as unknown as { services?: CatalogService[] }).services ?? []).slice();
const preset =
  typeof window !== 'undefined' ? new URLSearchParams(window.location.search).get('demo') ?? 'normal' : 'normal';

function emit(event: string, payload: unknown): void {
  listeners.get(event)?.forEach((fn) => fn(payload));
}

function emitService(evt: ServiceEventPayload): void {
  emit('reopen:service-event', evt);
}

export function demoListen<T>(event: string, handler: (payload: T) => void): () => void {
  const set = listeners.get(event) ?? new Set<Listener>();
  const fn = handler as Listener;
  set.add(fn);
  listeners.set(event, set);
  return () => set.delete(fn);
}

const SAMPLE_SERVERS: VpnServerSummary[] = [
  { id: 'demo-nl', name: 'Нидерланды · Амстердам', country_code: 'NL', host: 'nl.example.net', protocol: 'vless', ping_ms: 64, selected: true },
  { id: 'demo-de', name: 'Германия · Франкфурт', country_code: 'DE', host: 'de.example.net', protocol: 'vless', ping_ms: 118, selected: false },
  { id: 'demo-fi', name: 'Финляндия · Хельсинки', country_code: 'FI', host: 'fi.example.net', protocol: 'trojan', ping_ms: 240, selected: false },
];

function deriveServices(country: string, results: Record<string, ServiceState>): Record<string, ServiceRuntimeStatus> {
  const map: Record<string, ServiceRuntimeStatus> = {};
  for (const svc of catalog) {
    const reg = svc.regions[country];
    const vpnOnly = reg?.block === 'ip_block' || reg?.block === 'geo_block';
    const state: ServiceState =
      results[svc.id] ?? (reg?.block === 'geo_block' ? 'geo_block' : reg?.block === 'ip_block' ? 'need_vpn' : 'waiting');
    map[svc.id] = {
      id: svc.id,
      state,
      route: vpnOnly ? 'vpn' : 'bypass',
      enabled: Boolean(reg),
      pinned: reg?.pinRank !== undefined && reg.pinRank <= 6,
      strategy_id: state === 'ok' ? 'demo-method-1' : null,
      last_checked: results[svc.id] ? new Date(Date.now() - 12 * 60_000).toISOString() : null,
    };
  }
  return map;
}

function scannedResults(country: string): Record<string, ServiceState> {
  const out: Record<string, ServiceState> = {};
  for (const svc of catalog) {
    const reg = svc.regions[country];
    if (!reg) continue;
    out[svc.id] = reg.block === 'geo_block' ? 'geo_block' : reg.block === 'ip_block' ? 'need_vpn' : 'ok';
  }
  return out;
}

function buildState(): SystemStatus {
  const country = preset === 'unknown_country' ? '' : 'VN';
  const scanned = preset !== 'first_run' && preset !== 'unknown_country';
  const results = scanned ? scannedResults(country) : {};
  const hasVpn = preset !== 'no_vpn' && preset !== 'first_run';
  return {
    bypass_on: scanned && preset !== 'whitelist',
    vpn_on: preset === 'vpn_error',
    vpn_configured: hasVpn,
    scanning: false,
    first_run: !scanned,
    offline: preset === 'offline',
    whitelist_mode: preset === 'whitelist',
    game_pause_active: preset === 'game' ? 'Valorant (Vanguard)' : null,
    missing_binaries:
      preset === 'av' ? ['winws2/winws2.exe', 'winws2/WinDivert64.sys'] : preset === 'vpn_missing' ? ['sing-box/sing-box.exe'] : [],
    conflicts:
      preset === 'conflict'
        ? [{ display_name: 'Cloudflare WARP', process_name: 'warp-svc.exe', reason_code: 'ACTIVE_VPN_TUNNEL' }]
        : [],
    network: {
      profile_id: 'demo',
      country_code: country,
      isp: preset === 'unknown_country' ? '' : 'VNPT',
      asn: 45899,
      last_scan_at: scanned ? new Date(Date.now() - 12 * 60_000).toISOString() : null,
      is_new_network: false,
    },
    services: deriveServices(country || 'VN', results),
    custom_domains: scanned ? [{ domain: 'rutracker.org', route: 'bypass', enabled: true, state: 'ok', strategy_id: 'demo-method-2' }] : [],
    vpn_servers: hasVpn ? SAMPLE_SERVERS.map((s) => ({ ...s })) : [],
    subscription: hasVpn
      ? {
          id: 'primary',
          title: 'Demo VPN',
          remaining_bytes: 42 * 1024 ** 3,
          total_bytes: 100 * 1024 ** 3,
          expire_at: new Date(Date.now() + 20 * 86_400_000).toISOString(),
          expired: false,
        }
      : null,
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
    app_version: '0.1.0-demo',
    catalog_version: 'demo',
    bypass_error: preset === 'bypass_error' ? 'winws2_crashed' : null,
    vpn_error: preset === 'vpn_error' ? 'vpn_crashed' : null,
  };
}

let state: SystemStatus = buildState();
let scanTimer: ReturnType<typeof setInterval> | null = null;
let cancelRequested = false;

const snapshot = (): SystemStatus => JSON.parse(JSON.stringify(state)) as SystemStatus;

function commit(): SystemStatus {
  const snap = snapshot();
  emitService({ event: 'statusChanged', data: snapshot() });
  return snap;
}

function reject(code: string): never {
  throw JSON.stringify({ code });
}

function effectiveCountry(): string {
  return state.settings.country_override || state.network.country_code || 'VN';
}

function runDemoScan(scope: string, serviceId: string | null): void {
  const country = effectiveCountry();
  if (state.offline || state.whitelist_mode) {
    setTimeout(() => {
      emitService({ event: 'notification', data: { code: state.offline ? 'scan_offline' : 'scan_whitelist', service_id: null } });
      state.scanning = false;
      commit();
    }, 900);
    return;
  }
  const ids =
    scope === 'single' && serviceId
      ? [serviceId.startsWith('domain:') ? serviceId.slice('domain:'.length) : serviceId]
      : Object.values(state.services)
          .filter((s) => s.enabled && s.route !== 'direct' && (scope === 'full' || s.pinned))
          .filter((s) => catalog.find((c) => c.id === s.id)?.regions[country])
          .map((s) => s.id);
  const states: Record<string, ServiceState> = Object.fromEntries(ids.map((id) => [id, 'waiting' as ServiceState]));
  const results = scannedResults(country);
  let done = 0;
  let working = 0;
  const started = Date.now();
  cancelRequested = false;
  const progress = (current: string | null) =>
    emitService({
      event: 'scanProgress',
      data: {
        percent: Math.min(99, Math.floor((done * 100) / Math.max(1, ids.length))),
        done,
        total: ids.length,
        eta_seconds: (ids.length - done) * 2,
        current_service_id: current,
        found_working_count: working,
        service_states: { ...states },
      },
    });
  progress(null);
  scanTimer = setInterval(() => {
    if (cancelRequested || done >= ids.length) {
      if (scanTimer) clearInterval(scanTimer);
      scanTimer = null;
      if (!cancelRequested) {
        emitService({
          event: 'scanCompleted',
          data: {
            working_count: working,
            total_count: ids.length,
            vpn_only_ids: ids.filter((id) => states[id] === 'need_vpn' || states[id] === 'geo_block'),
            duration_seconds: Math.max(1, Math.round((Date.now() - started) / 1000)),
          },
        });
      }
      for (const id of ids) {
        if (state.services[id]) state.services[id] = { ...state.services[id], state: states[id], last_checked: new Date().toISOString() };
        const custom = state.custom_domains.find((d) => d.domain === id);
        if (custom) custom.state = states[id];
      }
      state.scanning = false;
      state.first_run = false;
      state.network.last_scan_at = new Date().toISOString();
      commit();
      return;
    }
    const id = ids[done];
    states[id] = 'scanning';
    progress(id);
    const result: ServiceState = results[id] ?? 'ok';
    states[id] = result;
    if (result === 'ok' || result === 'direct') working += 1;
    done += 1;
  }, 700);
}

function demoNetworkCountryChanged(): void {
  const results: Record<string, ServiceState> = {};
  state.services = deriveServices(effectiveCountry(), results);
}

export async function demoInvoke<T>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
  await new Promise((r) => setTimeout(r, 120));
  if (preset === 'service_down' && cmd.startsWith('ipc_')) throw 'SERVICE_UNAVAILABLE';
  const result = ((): unknown => {
    switch (cmd) {
      case 'ipc_get_status':
        return snapshot();
      case 'ipc_set_bypass':
        if (args.on && state.missing_binaries.some((b) => b.startsWith('winws2/'))) reject('binary_integrity_failed');
        state.bypass_on = Boolean(args.on);
        if (args.on) state.game_pause_active = null;
        return commit();
      case 'ipc_set_vpn':
        if (args.on && state.vpn_servers.length === 0) reject('vpn_parse_error');
        state.vpn_on = Boolean(args.on);
        if (!args.on) state.vpn_error = null;
        return commit();
      case 'ipc_start_scan':
        if (state.conflicts.length > 0 && !args.ignoreConflicts) reject('conflict_detected');
        if (state.missing_binaries.some((b) => b.startsWith('winws2/'))) reject('binary_integrity_failed');
        if (!state.scanning) {
          state.scanning = true;
          const snap = commit();
          runDemoScan(String(args.scope), (args.serviceId as string | null) ?? null);
          return snap;
        }
        return snapshot();
      case 'ipc_cancel_scan':
        cancelRequested = true;
        return snapshot();
      case 'ipc_set_service_route':
      case 'ipc_set_service_enabled':
      case 'ipc_set_service_pinned': {
        const id = String(args.serviceId);
        const patch: Partial<ServiceRuntimeStatus> =
          cmd === 'ipc_set_service_route'
            ? { route: args.route as ServiceRuntimeStatus['route'] }
            : cmd === 'ipc_set_service_enabled'
              ? { enabled: Boolean(args.enabled) }
              : { pinned: Boolean(args.pinned) };
        if (id.startsWith('domain:')) {
          const d = state.custom_domains.find((x) => x.domain === id.slice('domain:'.length));
          if (!d || 'pinned' in patch) reject('invalid_argument');
          Object.assign(d!, patch);
        } else {
          if (!state.services[id]) reject('invalid_argument');
          state.services[id] = { ...state.services[id], ...patch };
          if ('enabled' in patch) state.services[id].state = patch.enabled ? 'waiting' : 'disabled';
        }
        return commit();
      }
      case 'ipc_add_custom_domain': {
        const domain = String(args.domain).trim().toLowerCase();
        if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(domain)) reject('invalid_domain');
        if (!state.custom_domains.some((d) => d.domain === domain)) {
          state.custom_domains.push({ domain, route: 'bypass', enabled: true, state: 'waiting' });
        }
        return commit();
      }
      case 'ipc_remove_custom_domain':
        state.custom_domains = state.custom_domains.filter((d) => d.domain !== args.domain);
        return commit();
      case 'ipc_import_vpn': {
        const link = String(args.linkOrUrl).trim();
        if (/^happ:\/\//i.test(link)) reject('vpn_happ_encrypted');
        if (!/^(vless|vmess|trojan|ss|hysteria2|hy2|tuic|wireguard|https?):\/\//i.test(link)) reject('vpn_parse_error');
        state.vpn_servers = SAMPLE_SERVERS.map((s) => ({ ...s }));
        state.vpn_configured = true;
        if (/^https?:/i.test(link)) {
          state.subscription = { id: 'primary', title: 'Demo VPN', remaining_bytes: 42 * 1024 ** 3, total_bytes: 100 * 1024 ** 3, expire_at: null, expired: false };
        }
        return commit();
      }
      case 'ipc_refresh_subscription':
        return commit();
      case 'ipc_select_server':
        if (args.id === 'auto') state.settings.vpn_auto_fastest = true;
        else {
          state.settings.vpn_auto_fastest = false;
          state.vpn_servers = state.vpn_servers.map((s) => ({ ...s, selected: s.id === args.id }));
        }
        return commit();
      case 'ipc_set_vpn_scope':
        state.settings.vpn_scope = args.scope as SystemStatus['settings']['vpn_scope'];
        state.settings.vpn_ru_direct = Boolean(args.ruDirect);
        return commit();
      case 'ipc_set_settings': {
        const next = args.settings as SystemStatus['settings'];
        const countryChanged = next.country_override !== state.settings.country_override;
        state.settings = { ...next };
        if (countryChanged) demoNetworkCountryChanged();
        return commit();
      }
      case 'ipc_set_dns_mode':
        state.settings.dns_mode = args.mode as SystemStatus['settings']['dns_mode'];
        return commit();
      case 'ipc_export_diagnostics':
        return 'C:\\Users\\demo\\Downloads\\reopen-diagnostics-demo.zip';
      case 'ipc_reset_all':
        state = { ...buildState(), first_run: true, bypass_on: false, vpn_on: false };
        if (!args.keepVpn) {
          state.vpn_servers = [];
          state.vpn_configured = false;
          state.subscription = null;
        }
        return commit();
      case 'repair_service_elevated':
        // The demo never elevates anything; show the "reinstall" answer.
        throw 'REPAIR_FAILED';
      case 'update_status':
      case 'update_check':
        return {
          current: state.app_version,
          version: preset === 'update' ? '9.9.9' : null,
          ready: preset === 'update',
          checking: false,
          percent: null,
          installing: false,
          last_check: Math.floor(Date.now() / 1000) - 7200,
          error: null,
        };
      case 'update_install':
        // The demo never installs anything; show the answer to "No" in the Windows prompt.
        throw 'install_cancelled';
      case 'show_os_notification':
        console.info('[demo] Windows notification:', args.title, '—', args.body);
        return null;
      case 'take_pending_deep_link':
      case 'clipboard_vpn_link':
      case 'reveal_exported_file':
      case 'update_tray':
      case 'show_main_window':
        return null;
      default:
        return null;
    }
  })();
  return result as T;
}

// Let the UI know the (demo) service is reachable, like the real event loop does.
setTimeout(() => emit('reopen:service-connection', { connected: preset !== 'service_down' }), 50);

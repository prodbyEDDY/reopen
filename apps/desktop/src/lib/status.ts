// Pure helpers that *read* the service's SystemStatus for display. Nothing here decides
// routes, pins or states — those come from the service as-is.

import type { BadgeVariant } from '@/components/StatusBadge';
import type { CatalogService, ServiceRuntimeStatus, ServiceState, SystemStatus } from '@/types';

/** Country the service scans for: manual override, else detected network country, else unknown. */
export function getEffectiveCountry(status: SystemStatus): string | null {
  const code = status.settings.country_override || status.network.country_code;
  return code && code.trim() ? code.trim().toUpperCase() : null;
}

function normalizedBinaries(status: SystemStatus): string[] {
  return status.missing_binaries.map((p) => p.replace(/\\/g, '/').toLowerCase());
}

/** Bypass files gone (antivirus quarantine etc.) — bypass is impossible. */
export function isBypassBinaryMissing(status: SystemStatus): boolean {
  return normalizedBinaries(status).some((p) => p.startsWith('winws2/'));
}

/** VPN core gone — only VPN is impossible, bypass keeps working. */
export function isVpnBinaryMissing(status: SystemStatus): boolean {
  return normalizedBinaries(status).some((p) => p.startsWith('sing-box/'));
}

export function isVpnRoute(rt: ServiceRuntimeStatus | undefined): boolean {
  return Boolean(rt && (rt.route === 'vpn' || rt.state === 'need_vpn' || rt.state === 'geo_block'));
}

/** Bypass is actually running right now (not just requested). */
export function isBypassRunning(status: SystemStatus): boolean {
  return (
    status.bypass_on &&
    !status.game_pause_active &&
    !status.bypass_error &&
    !isBypassBinaryMissing(status)
  );
}

/** VPN is actually running right now (not just requested). */
export function isVpnRunning(status: SystemStatus): boolean {
  return status.vpn_on && status.vpn_configured && !status.vpn_error && !isVpnBinaryMissing(status);
}

export type TileStatus = 'works' | 'vpn_works' | 'needs_vpn' | 'failed' | 'checking' | 'idle';

export function getTileStatus(status: SystemStatus, rt: ServiceRuntimeStatus | undefined): TileStatus {
  if (!rt || rt.state === 'disabled') return 'idle';
  // A background check is looking for a new way to open it.
  if (rt.state === 'scanning') return 'checking';
  if (isVpnRoute(rt)) return isVpnRunning(status) ? 'vpn_works' : 'needs_vpn';
  if (rt.state === 'direct') return 'works';
  if (rt.state === 'ok') return isBypassRunning(status) ? 'works' : 'idle';
  if (rt.state === 'failed') return 'failed';
  return 'idle';
}

export function byPinRank(country: string | null) {
  return (a: CatalogService, b: CatalogService) => {
    const ra = country ? (a.regions[country]?.pinRank ?? 999) : 999;
    const rb = country ? (b.regions[country]?.pinRank ?? 999) : 999;
    return ra - rb || a.id.localeCompare(b.id);
  };
}

/** Services the service marked as pinned, in the country's pin order (max 6 on Home). */
export function getPinnedServices(status: SystemStatus, catalog: CatalogService[]): CatalogService[] {
  const country = getEffectiveCountry(status);
  return catalog
    .filter((s) => status.services[s.id]?.pinned)
    .sort(byPinRank(country))
    .slice(0, 6);
}

/**
 * Catalog services of the current country that are turned on but that the service has never
 * checked (no `last_checked`) — e.g. what a fast scan skipped. Empty while the country is unknown.
 */
export function getUncheckedServiceIds(status: SystemStatus, catalog: CatalogService[]): string[] {
  const country = getEffectiveCountry(status);
  if (!country) return [];
  return catalog
    .filter((svc) => {
      const rt = status.services[svc.id];
      return Boolean(svc.regions[country] && rt?.enabled && !rt.last_checked);
    })
    .map((svc) => svc.id);
}

export interface ServicesSummary {
  total: number;
  open: number;
  viaVpn: number;
  failed: number;
  unchecked: number;
}

export function summarizeServices(status: SystemStatus, services: CatalogService[]): ServicesSummary {
  const out: ServicesSummary = { total: services.length, open: 0, viaVpn: 0, failed: 0, unchecked: 0 };
  for (const svc of services) {
    const rt = status.services[svc.id];
    const tile = getTileStatus(status, rt);
    if (tile === 'works') out.open += 1;
    else if (tile === 'vpn_works') {
      out.open += 1;
      out.viaVpn += 1;
    } else if (tile === 'failed') out.failed += 1;
    else if (rt && (rt.state === 'waiting' || rt.state === 'scanning')) out.unchecked += 1;
  }
  return out;
}

export type HeroState = 'paused' | 'off' | 'error' | 'checking' | 'working' | 'partial' | 'needsCheck' | 'on';

export function getHeroState(status: SystemStatus, summary: ServicesSummary): HeroState {
  if (status.game_pause_active) return 'paused';
  if (!status.bypass_on) return 'off';
  if (status.bypass_error) return 'error';
  if (status.scanning) return 'checking';
  if (summary.total === 0) return 'on';
  if (summary.open === summary.total) return 'working';
  if (summary.open === 0 && summary.failed === 0 && summary.unchecked > 0) return 'needsCheck';
  return 'partial';
}

export const HERO_TITLE_KEY: Record<HeroState, string> = {
  paused: 'home.statusGamePause',
  off: 'home.statusOff',
  error: 'home.statusError',
  checking: 'home.statusChecking',
  working: 'home.statusWorking',
  partial: 'home.statusPartial',
  needsCheck: 'home.statusNeedsCheck',
  on: 'home.statusOn',
};

// ------------------------------------------------------------------ engine errors

export type BypassErrorAction = 'retry' | 'rescan' | 'diagnostics';
export type VpnErrorAction = 'retry' | 'openVpn' | 'refreshSub';

// Codes from SystemStatus.bypass_error / vpn_error (reopen-service engine). Each maps to a short
// sentence in locales (`bypassErrors.*` / `vpnErrors.*`) and the one action that helps.
const BYPASS_ERROR_ACTIONS: Record<string, BypassErrorAction> = {
  binary_missing: 'retry',
  integrity_failed: 'diagnostics',
  driver_failed: 'retry',
  winws2_exited: 'retry',
  winws2_crashed: 'diagnostics',
  spawn_failed: 'retry',
  allowlist_rejected: 'rescan',
  hostlist_failed: 'retry',
  dns_failed: 'retry',
  unknown_strategy: 'rescan',
};

const VPN_ERROR_ACTIONS: Record<string, VpnErrorAction> = {
  binary_missing: 'openVpn',
  integrity_failed: 'openVpn',
  no_servers: 'openVpn',
  config_failed: 'openVpn',
  vpn_start_failed: 'retry',
  vpn_crashed: 'retry',
  spawn_failed: 'retry',
  // Servers accept TCP but the VPN handshake never completes (likely DPI): a different link
  // (Reality) is needed, which is added on the VPN screen.
  protocol_blocked: 'openVpn',
  // No server answers: pick another one or get a fresh server list.
  server_unreachable: 'refreshSub',
  // VPN servers refuse a client whose clock is off by more than a minute or so.
  clock_wrong: 'retry',
};

const has = (map: Record<string, unknown>, code: string) => Object.prototype.hasOwnProperty.call(map, code);

export function getBypassErrorInfo(code: string): { textKey: string; action: BypassErrorAction } {
  const known = has(BYPASS_ERROR_ACTIONS, code);
  return {
    textKey: known ? `bypassErrors.${code}` : 'bypassErrors.unknown',
    action: known ? BYPASS_ERROR_ACTIONS[code] : 'retry',
  };
}

/**
 * `hasSubscription`: only a subscription can be refreshed — with plain links the user picks or
 * adds another server on the VPN screen instead.
 */
export function getVpnErrorInfo(
  code: string,
  opts: { hasSubscription?: boolean } = {},
): { textKey: string; action: VpnErrorAction } {
  const known = has(VPN_ERROR_ACTIONS, code);
  let action: VpnErrorAction = known ? VPN_ERROR_ACTIONS[code] : 'retry';
  if (action === 'refreshSub' && !opts.hasSubscription) action = 'openVpn';
  return {
    textKey: known ? `vpnErrors.${code}` : 'vpnErrors.unknown',
    action,
  };
}

export const BYPASS_ACTION_LABEL_KEY: Record<BypassErrorAction, string> = {
  retry: 'errorActions.retry',
  rescan: 'errorActions.rescan',
  diagnostics: 'errorActions.diagnostics',
};

export const VPN_ACTION_LABEL_KEY: Record<VpnErrorAction, string> = {
  retry: 'errorActions.retry',
  openVpn: 'errorActions.openVpn',
  refreshSub: 'errorActions.refreshSub',
};

// ------------------------------------------------------------------ sidebar / tray status

export interface OverallStatus {
  variant: BadgeVariant;
  labelKey: string;
  icon: 'auto' | 'shield' | 'spinner' | 'game' | 'none';
}

export function getOverallStatus(
  status: SystemStatus,
  opts: { connected: boolean | null; hydrated: boolean; scanActive: boolean },
): OverallStatus {
  if (opts.connected === false) return { variant: 'err', labelKey: 'sidebarStatus.serviceDown', icon: 'none' };
  if (!opts.hydrated) return { variant: 'idle', labelKey: 'sidebarStatus.connecting', icon: 'spinner' };
  if (isBypassBinaryMissing(status)) return { variant: 'err', labelKey: 'sidebarStatus.filesMissing', icon: 'none' };
  if (status.offline) return { variant: 'idle', labelKey: 'sidebarStatus.offline', icon: 'none' };
  if (status.whitelist_mode) return { variant: 'err', labelKey: 'sidebarStatus.whitelist', icon: 'none' };
  if (status.game_pause_active) return { variant: 'vpn', labelKey: 'sidebarStatus.gamePause', icon: 'game' };
  if (opts.scanActive || status.scanning) return { variant: 'scan', labelKey: 'sidebarStatus.scanning', icon: 'spinner' };
  if (status.bypass_on && (status.bypass_error || isBypassBinaryMissing(status)))
    return { variant: 'err', labelKey: 'sidebarStatus.bypassError', icon: 'none' };
  if (status.vpn_on && (status.vpn_error || isVpnBinaryMissing(status)))
    return { variant: 'err', labelKey: 'sidebarStatus.vpnError', icon: 'none' };
  if (status.bypass_on && status.vpn_on) return { variant: 'ok', labelKey: 'sidebarStatus.bothOn', icon: 'none' };
  if (status.bypass_on) return { variant: 'ok', labelKey: 'sidebarStatus.bypassOn', icon: 'none' };
  if (status.vpn_on) return { variant: 'vpn', labelKey: 'sidebarStatus.vpnOnly', icon: 'shield' };
  if (status.first_run) return { variant: 'idle', labelKey: 'sidebarStatus.firstRun', icon: 'none' };
  return { variant: 'idle', labelKey: 'sidebarStatus.off', icon: 'none' };
}

// ------------------------------------------------------------------ names

export function getServiceName(id: string, catalog: CatalogService[], lang: 'ru' | 'en'): string {
  const svc = catalog.find((s) => s.id === id);
  if (svc) return svc.name[lang];
  return id.startsWith('domain:') ? id.slice('domain:'.length) : id;
}

/**
 * Current state of a scanned item as the service reports it. Scan targets are catalog ids or
 * bare custom domains (`rutracker.org`); `domain:<d>` is accepted too.
 */
export function getItemState(status: SystemStatus, id: string): ServiceState | null {
  const rt = status.services[id];
  if (rt) return rt.state;
  const domain = id.startsWith('domain:') ? id.slice('domain:'.length) : id;
  return status.custom_domains.find((d) => d.domain === domain)?.state ?? null;
}

export function badgeForState(state: ServiceState): { variant: BadgeVariant; labelKey: string } {
  switch (state) {
    case 'ok':
      return { variant: 'ok', labelKey: 'badges.working' };
    case 'scanning':
      return { variant: 'scan', labelKey: 'badges.scanning' };
    case 'need_vpn':
      return { variant: 'vpn', labelKey: 'badges.needVpn' };
    case 'geo_block':
      return { variant: 'vpn', labelKey: 'badges.geoVpn' };
    case 'failed':
      return { variant: 'err', labelKey: 'badges.failed' };
    case 'direct':
      return { variant: 'idle', labelKey: 'badges.direct' };
    case 'disabled':
      return { variant: 'idle', labelKey: 'badges.off' };
    case 'waiting':
    default:
      return { variant: 'idle', labelKey: 'badges.waiting' };
  }
}

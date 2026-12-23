import { describe, it, expect } from 'vitest';
import { toIpcError } from '@/ipc';
import { describeVpnLinkHost, parseImportDeepLink } from './deepLink';
import {
  VPN_ACTION_LABEL_KEY,
  getBypassErrorInfo,
  getUncheckedServiceIds,
  getVpnErrorInfo,
  isBypassBinaryMissing,
  isVpnBinaryMissing,
} from './status';
import { EMPTY_STATUS } from '@/store/useAppStore';
import type { CatalogService, ServiceRuntimeStatus, SystemStatus } from '@/types';
import ru from '@locales/ru.json';
import en from '@locales/en.json';

function localeText(dict: unknown, key: string): unknown {
  return key.split('.').reduce<unknown>((node, part) => (node as Record<string, unknown> | undefined)?.[part], dict);
}

describe('toIpcError', () => {
  it('maps the rejection shapes produced by src-tauri', () => {
    expect(toIpcError('SERVICE_UNAVAILABLE').code).toBe('service_unavailable');
    expect(toIpcError('REPAIR_CANCELLED').code).toBe('repair_cancelled');
    expect(toIpcError('REPAIR_FAILED').code).toBe('repair_failed');
    expect(toIpcError('SERVICE_BINARY_MISSING').code).toBe('service_binary_missing');
    expect(toIpcError('USE_ADMIN_SCRIPT').code).toBe('internal');
    expect(toIpcError('{"code":"conflict_detected"}').code).toBe('conflict_detected');
    expect(toIpcError('{"code":"internal","detail":"x"}').code).toBe('internal');
    expect(toIpcError({ code: 'vpn_parse_error' }).code).toBe('vpn_parse_error');
    expect(toIpcError('{"code":"something_new"}').code).toBe('internal');
    expect(toIpcError(new Error('boom')).code).toBe('internal');
  });
});

describe('deep links', () => {
  it('extracts the url from reopen://import', () => {
    expect(parseImportDeepLink('reopen://import?url=https%3A%2F%2Fa.example%2Fsub')).toBe('https://a.example/sub');
    expect(parseImportDeepLink('reopen://import/?url=vless%3A%2F%2Fid%40h.example%3A443')).toBe('vless://id@h.example:443');
    expect(parseImportDeepLink('reopen://import')).toBeNull();
    expect(parseImportDeepLink('reopen://other?url=x')).toBeNull();
    expect(parseImportDeepLink('https://import?url=x')).toBeNull();
  });

  it('shows only the host of a link, never credentials', () => {
    expect(describeVpnLinkHost('vless://uuid-secret@srv.example.net:443?security=reality#Name')).toBe('srv.example.net');
    expect(describeVpnLinkHost('https://panel.example.com/sub/TOKEN')).toBe('panel.example.com');
  });
});

describe('status helpers', () => {
  it('tells bypass files from the VPN core apart', () => {
    const vpnOnly = { ...EMPTY_STATUS, missing_binaries: ['sing-box/sing-box.exe'] };
    expect(isVpnBinaryMissing(vpnOnly)).toBe(true);
    expect(isBypassBinaryMissing(vpnOnly)).toBe(false);
    const av = { ...EMPTY_STATUS, missing_binaries: ['winws2\\WinDivert64.sys'] };
    expect(isBypassBinaryMissing(av)).toBe(true);
  });

  it('maps every engine error code to a sentence and an action', () => {
    for (const code of [
      'binary_missing',
      'integrity_failed',
      'driver_failed',
      'winws2_exited',
      'winws2_crashed',
      'spawn_failed',
      'allowlist_rejected',
      'hostlist_failed',
      'dns_failed',
      'unknown_strategy',
    ]) {
      expect(getBypassErrorInfo(code).textKey).toBe(`bypassErrors.${code}`);
    }
    for (const code of ['binary_missing', 'integrity_failed', 'no_servers', 'config_failed', 'vpn_start_failed', 'vpn_crashed', 'spawn_failed', 'clock_wrong']) {
      expect(getVpnErrorInfo(code).textKey).toBe(`vpnErrors.${code}`);
    }
    expect(getBypassErrorInfo('toString').textKey).toBe('bypassErrors.unknown');
    expect(getVpnErrorInfo('whatever').textKey).toBe('vpnErrors.unknown');
  });
});

describe('VPN error mapping', () => {
  it('protocol_blocked asks for another link on the VPN screen', () => {
    expect(getVpnErrorInfo('protocol_blocked')).toEqual({ textKey: 'vpnErrors.protocol_blocked', action: 'openVpn' });
    expect(getVpnErrorInfo('protocol_blocked', { hasSubscription: true }).action).toBe('openVpn');
  });

  it('server_unreachable refreshes the subscription, or opens VPN when there is none', () => {
    expect(getVpnErrorInfo('server_unreachable', { hasSubscription: true })).toEqual({
      textKey: 'vpnErrors.server_unreachable',
      action: 'refreshSub',
    });
    expect(getVpnErrorInfo('server_unreachable').action).toBe('openVpn');
    expect(getVpnErrorInfo('server_unreachable', { hasSubscription: false }).action).toBe('openVpn');
  });

  it('unknown codes fall back to a generic sentence and retry', () => {
    expect(getVpnErrorInfo('hasOwnProperty')).toEqual({ textKey: 'vpnErrors.unknown', action: 'retry' });
  });

  it('every VPN error sentence and action label exists in RU and EN', () => {
    const codes = [
      'binary_missing',
      'integrity_failed',
      'no_servers',
      'config_failed',
      'vpn_start_failed',
      'vpn_crashed',
      'spawn_failed',
      'protocol_blocked',
      'server_unreachable',
      'unknown',
    ];
    for (const dict of [ru, en]) {
      for (const code of codes) {
        const key = getVpnErrorInfo(code, { hasSubscription: true }).textKey;
        expect(typeof localeText(dict, key), key).toBe('string');
      }
      for (const key of Object.values(VPN_ACTION_LABEL_KEY)) {
        expect(typeof localeText(dict, key), key).toBe('string');
      }
    }
    expect(localeText(ru, 'vpnErrors.protocol_blocked')).toContain('Reality');
    expect(localeText(ru, 'vpnErrors.server_unreachable')).toContain('Сервер VPN не отвечает');
  });
});

describe('remaining (never checked) services', () => {
  const svc = (id: string, regions: CatalogService['regions']): CatalogService => ({
    id,
    name: { ru: id, en: id },
    icon: 'globe',
    category: 'other',
    regions,
    infraGroup: id,
    domains: [`${id}.example`],
    testEndpoints: [],
    protocols: ['tls'],
  });
  const vn = { block: 'dpi_sni', since: '2024-01', source: 'x' };
  const catalog = [
    svc('a', { VN: vn }),
    svc('b', { VN: vn }),
    svc('c', { VN: vn }),
    svc('d', { VN: vn }),
    svc('ru_only', { RU: vn }),
  ];
  const rt = (id: string, patch: Partial<ServiceRuntimeStatus> = {}): ServiceRuntimeStatus => ({
    id,
    state: 'waiting',
    route: 'bypass',
    enabled: true,
    pinned: false,
    ...patch,
  });
  const status = (patch: Partial<SystemStatus> = {}): SystemStatus => ({
    ...EMPTY_STATUS,
    network: { ...EMPTY_STATUS.network, country_code: 'VN' },
    services: {
      a: rt('a', { state: 'ok', last_checked: '2026-11-28T10:00:00Z' }), // checked by the fast scan
      b: rt('b'), // never checked
      c: rt('c', { last_checked: null }), // never checked
      d: rt('d', { enabled: false, state: 'disabled' }), // turned off
      ru_only: rt('ru_only'), // other country
    },
    ...patch,
  });

  it('counts turned-on services of the current country without last_checked', () => {
    expect(getUncheckedServiceIds(status(), catalog)).toEqual(['b', 'c']);
  });

  it('follows the country override and is empty while the country is unknown', () => {
    const ruOverride = status({ settings: { ...EMPTY_STATUS.settings, country_override: 'RU' } });
    expect(getUncheckedServiceIds(ruOverride, catalog)).toEqual(['ru_only']);
    const unknown = status({ network: { ...EMPTY_STATUS.network, country_code: '' } });
    expect(getUncheckedServiceIds(unknown, catalog)).toEqual([]);
  });

  it('ignores catalog entries the service does not report', () => {
    const st = status();
    delete st.services.b;
    expect(getUncheckedServiceIds(st, catalog)).toEqual(['c']);
  });
});

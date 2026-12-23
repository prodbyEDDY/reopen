import { describe, it, expect, beforeEach, vi } from 'vitest';
import { render, screen, fireEvent, act, waitFor, within } from '@testing-library/react';
import i18n from './i18n';
import { App } from './App';
import { useAppStore, resetAppStore, EMPTY_STATUS, CatalogService, type UpdateStatus } from './store/useAppStore';
import type { ServiceEventPayload, ServiceRuntimeStatus, ServiceState, SystemStatus } from './types';
import realCatalog from '@catalogs/services.json';

// ---------------------------------------------------------------- Tauri IPC test double
// The UI talks to the service only through `invoke` / `listen`; tests stand in for the service.

type Handler = (args: Record<string, unknown>) => unknown | Promise<unknown>;
const handlers = new Map<string, Handler>();
const invokeMock = vi.fn(async (cmd: string, args: Record<string, unknown> = {}) => {
  const h = handlers.get(cmd);
  if (!h) return null;
  return h(args);
});
const listeners = new Map<string, Set<(e: { payload: unknown }) => void>>();

vi.mock('@tauri-apps/api/core', () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) => invokeMock(cmd, args),
}));
vi.mock('@tauri-apps/api/event', () => ({
  listen: async (event: string, cb: (e: { payload: unknown }) => void) => {
    const set = listeners.get(event) ?? new Set();
    set.add(cb);
    listeners.set(event, set);
    return () => set.delete(cb);
  },
}));

HTMLCanvasElement.prototype.getContext = vi.fn(() => null) as unknown as typeof HTMLCanvasElement.prototype.getContext;

const catalog = (realCatalog as unknown as { services: CatalogService[] }).services;

/** What the service would report for `country` (test fixture only — the UI never derives this). */
function servicesFor(country: string, results: Record<string, ServiceState> = {}): Record<string, ServiceRuntimeStatus> {
  const map: Record<string, ServiceRuntimeStatus> = {};
  for (const svc of catalog) {
    const reg = svc.regions[country];
    map[svc.id] = {
      id: svc.id,
      state: results[svc.id] ?? (reg ? 'waiting' : 'disabled'),
      route: 'bypass',
      enabled: Boolean(reg),
      pinned: reg?.pinRank !== undefined && reg.pinRank <= 6,
    };
  }
  return map;
}

function makeStatus(patch: Partial<SystemStatus> = {}): SystemStatus {
  return {
    ...EMPTY_STATUS,
    first_run: false,
    network: { ...EMPTY_STATUS.network, profile_id: 'p1', country_code: 'VN', isp: '' },
    services: servicesFor('VN'),
    settings: { ...EMPTY_STATUS.settings, language: 'ru', autostart: true },
    app_version: '0.1.0',
    catalog_version: '2026.11.1',
    ...patch,
  };
}

async function emit(event: string, payload: unknown) {
  await act(async () => {
    listeners.get(event)?.forEach((cb) => cb({ payload }));
  });
}

const emitService = (evt: ServiceEventPayload) => emit('reopen:service-event', evt);

async function renderApp(status: SystemStatus | null = makeStatus()) {
  if (status) handlers.set('ipc_get_status', () => status);
  render(<App />);
  await waitFor(() => expect(listeners.get('reopen:service-event')?.size ?? 0).toBeGreaterThan(0));
  if (status) await waitFor(() => expect(useAppStore.getState().hydrated).toBe(true));
}

const reject = (raw: string) => () => Promise.reject(raw);

describe('Reopen UI — shows only the service state', () => {
  beforeEach(async () => {
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
    handlers.clear();
    listeners.clear();
    invokeMock.mockClear();
    resetAppStore();
    useAppStore.getState().setCatalog(catalog);
    await i18n.changeLanguage('ru');
  });

  it('shows a neutral connecting state and no invented data before the first status', async () => {
    handlers.set('ipc_get_status', () => new Promise(() => {}));
    await renderApp(null);
    expect(screen.getByText('Подключаемся к службе Reopen…')).toBeTruthy();
    expect(screen.queryByText(/VNPT/)).toBeNull();
    expect(screen.queryByText(/мин назад/)).toBeNull();
    expect(screen.queryByText('Включить')).toBeNull();
    expect(useAppStore.getState().serviceConnected).toBeNull();
  });

  it('renders Home from the real status (empty ISP → "your ISP", never-scanned footer)', async () => {
    await renderApp();
    expect(screen.getByText('Включить')).toBeTruthy();
    expect(screen.getByText('Обход')).toBeTruthy();
    expect(screen.getByText('Добавить ссылку')).toBeTruthy();
    expect(screen.getByText('Ваш провайдер · Вьетнам')).toBeTruthy();
    expect(screen.getByText('Ещё не проверялось')).toBeTruthy();
    expect(screen.queryByText(/VNPT/)).toBeNull();
  });

  it('SERVICE_UNAVAILABLE sets serviceConnected=false; a reconnect event re-hydrates', async () => {
    handlers.set('ipc_get_status', reject('SERVICE_UNAVAILABLE'));
    await renderApp(null);
    expect(await screen.findByText('Служба Reopen не отвечает')).toBeTruthy();
    expect(useAppStore.getState().serviceConnected).toBe(false);
    expect(useAppStore.getState().hydrated).toBe(false);

    handlers.set('ipc_get_status', () => makeStatus());
    await emit('reopen:service-connection', { connected: true });
    expect(await screen.findByText('Включить')).toBeTruthy();
    expect(useAppStore.getState().serviceConnected).toBe(true);

    await emit('reopen:service-connection', { connected: false });
    expect(useAppStore.getState().serviceConnected).toBe(false);
    expect(screen.getByText('Служба Reopen не отвечает')).toBeTruthy();
  });

  it('never fakes success when a command fails', async () => {
    await renderApp(makeStatus({ bypass_on: false }));
    handlers.set('ipc_set_bypass', reject('{"code":"internal"}'));

    let ok = true;
    await act(async () => {
      ok = await useAppStore.getState().toggleBypass(true);
    });
    expect(ok).toBe(false);
    expect(useAppStore.getState().status.bypass_on).toBe(false);
    expect(screen.getByText('Включить')).toBeTruthy();
    expect(await screen.findByText('Что-то пошло не так. Попробуйте ещё раз.')).toBeTruthy();

    // A settings change that the service rejects is not applied locally either.
    handlers.set('ipc_set_settings', reject('{"code":"invalid_argument"}'));
    await act(async () => {
      await useAppStore.getState().updateSettings({ autostart: false });
    });
    expect(useAppStore.getState().status.settings.autostart).toBe(true);
  });

  it('a command rejected with SERVICE_UNAVAILABLE marks the service as disconnected', async () => {
    await renderApp(makeStatus({ vpn_configured: true }));
    handlers.set('ipc_set_vpn', reject('SERVICE_UNAVAILABLE'));
    await act(async () => {
      await useAppStore.getState().toggleVpn(true);
    });
    expect(useAppStore.getState().serviceConnected).toBe(false);
    expect(useAppStore.getState().status.vpn_on).toBe(false);
    expect(await screen.findByText('Служба Reopen не отвечает')).toBeTruthy();
  });

  it('applies the status the service returns (country switch re-derived by the service)', async () => {
    useAppStore.setState({ activeTab: 'services' });
    await renderApp();
    expect(screen.getByText('54 в каталоге · Вьетнам')).toBeTruthy();

    handlers.set('ipc_set_settings', (args) => {
      const settings = args.settings as SystemStatus['settings'];
      return makeStatus({ settings, services: servicesFor(settings.country_override ?? 'VN') });
    });
    await act(async () => {
      await useAppStore.getState().updateSettings({ country_override: 'RU' });
    });
    expect(screen.getByText('100 в каталоге · Россия')).toBeTruthy();
    expect(invokeMock).toHaveBeenCalledWith(
      'ipc_set_settings',
      expect.objectContaining({ settings: expect.objectContaining({ country_override: 'RU' }) }),
    );
  });

  it('scan aborted by the service (offline) leaves the scanning state and shows offline', async () => {
    const base = makeStatus();
    await renderApp(base);
    handlers.set('ipc_start_scan', () => ({ ...base, scanning: true }));

    await act(async () => {
      await useAppStore.getState().startScan('fast', 'fast');
    });
    expect(useAppStore.getState().activeTab).toBe('scan');
    expect(useAppStore.getState().scan.active).toBe(true);
    expect(screen.getByText('Готовим проверку…')).toBeTruthy();

    const offline = { ...base, scanning: false, offline: true };
    handlers.set('ipc_get_status', () => offline);
    await emitService({ event: 'notification', data: { code: 'scan_offline', service_id: null } });
    await emitService({ event: 'statusChanged', data: offline });

    expect(useAppStore.getState().scan.active).toBe(false);
    expect(useAppStore.getState().scan.completed).toBe(false);
    expect(await screen.findByRole('heading', { name: 'Нет подключения к интернету' })).toBeTruthy();
    expect(screen.queryByText('Готовим проверку…')).toBeNull();
  });

  it('scanning=false without scanCompleted (cancel) returns to the launcher', async () => {
    const base = makeStatus();
    await renderApp(base);
    handlers.set('ipc_start_scan', () => ({ ...base, scanning: true }));
    await act(async () => {
      await useAppStore.getState().startScan('full', 'deep');
    });
    expect(useAppStore.getState().scan.active).toBe(true);

    await emitService({ event: 'statusChanged', data: { ...base, scanning: false } });
    expect(useAppStore.getState().scan.active).toBe(false);
    expect(screen.getByText('Проверка сети')).toBeTruthy();
  });

  it('scan progress and results use only the numbers from the service', async () => {
    const base = makeStatus();
    await renderApp(base);
    const [a, b] = catalog.filter((s) => s.regions.VN);
    handlers.set('ipc_start_scan', () => ({ ...base, scanning: true }));
    await act(async () => {
      await useAppStore.getState().startScan('fast', 'fast');
    });

    await emitService({
      event: 'scanProgress',
      data: {
        percent: 50,
        done: 1,
        total: 2,
        eta_seconds: 12,
        current_service_id: b.id,
        found_working_count: 1,
        service_states: { [a.id]: 'ok', [b.id]: 'scanning' },
      },
    });
    expect(screen.getByText('50%')).toBeTruthy();
    expect(screen.getByText('1 из 2 сервисов')).toBeTruthy();
    expect(screen.getByText(`Проверяем ${b.name.ru}… работает: 1`)).toBeTruthy();

    await emitService({
      event: 'scanProgress',
      data: {
        percent: 100,
        done: 2,
        total: 2,
        eta_seconds: 0,
        current_service_id: null,
        found_working_count: 1,
        service_states: { [a.id]: 'ok', [b.id]: 'need_vpn' },
      },
    });
    await emitService({
      event: 'scanCompleted',
      data: { working_count: 1, total_count: 2, vpn_only_ids: [b.id], duration_seconds: 41 },
    });
    await emitService({ event: 'statusChanged', data: { ...base, scanning: false } });

    expect(screen.getByText('Готово — работает 1 из 2')).toBeTruthy();
    expect(screen.getByText(`${b.name.ru} откроется только через VPN`)).toBeTruthy();
    expect(screen.getByText('Проверка заняла 41 сек · Ваш провайдер · Вьетнам')).toBeTruthy();
  });

  it('conflict_detected shows the conflicts reported in status and can continue anyway', async () => {
    const base = makeStatus();
    await renderApp(base);
    handlers.set('ipc_start_scan', (args) =>
      args.ignoreConflicts ? { ...base, scanning: true } : Promise.reject('{"code":"conflict_detected"}'),
    );
    handlers.set('ipc_get_status', () => ({
      ...base,
      conflicts: [{ display_name: 'Cloudflare WARP', process_name: 'warp-svc.exe', reason_code: 'ACTIVE_VPN_TUNNEL' }],
    }));

    await act(async () => {
      await useAppStore.getState().startScan('fast', 'fast');
    });
    expect(await screen.findByText('Cloudflare WARP')).toBeTruthy();
    expect(useAppStore.getState().scan.active).toBe(false);

    await act(async () => {
      fireEvent.click(screen.getByText('Продолжить всё равно'));
    });
    expect(invokeMock).toHaveBeenCalledWith('ipc_start_scan', expect.objectContaining({ ignoreConflicts: true }));
    await waitFor(() => expect(useAppStore.getState().scan.active).toBe(true));
  });

  it('bypass_error is shown as a plain sentence with an action', async () => {
    await renderApp(makeStatus({ bypass_on: true, bypass_error: 'winws2_crashed' }));
    expect(screen.getByRole('heading', { name: 'Обход не работает' })).toBeTruthy();
    expect(screen.getByText('Обход несколько раз падал. Пробуем запустить его снова. Если не помогает, сохраните диагностику.')).toBeTruthy();
    fireEvent.click(screen.getByText('Экспорт диагностики'));
    expect(useAppStore.getState().activeTab).toBe('settings');
  });

  it('missing sing-box only makes VPN unavailable; missing winws2 shows the antivirus screen', async () => {
    await renderApp(makeStatus({ missing_binaries: ['sing-box/sing-box.exe'], vpn_configured: true }));
    expect(screen.getByText('VPN недоступен')).toBeTruthy();
    expect(screen.getByText('Включить')).toBeTruthy();
    expect(screen.queryByText('Антивирус удалил компоненты обхода')).toBeNull();

    await emitService({ event: 'statusChanged', data: makeStatus({ missing_binaries: ['winws2/winws2.exe'] }) });
    expect(screen.getByText('Антивирус удалил компоненты обхода')).toBeTruthy();
  });

  it('VPN import errors map to friendly text and keep the typed link', async () => {
    useAppStore.setState({ activeTab: 'vpn' });
    await renderApp();
    handlers.set('ipc_import_vpn', reject('{"code":"vpn_happ_encrypted"}'));
    const input = screen.getByPlaceholderText('Вставьте ссылку или подписку') as HTMLInputElement;
    fireEvent.change(input, { target: { value: 'happ://crypt3/abcd1234' } });
    await act(async () => {
      fireEvent.click(screen.getByText('Добавить'));
    });
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('Happ');
    expect(input.value).toBe('happ://crypt3/abcd1234');
    expect(useAppStore.getState().status.vpn_configured).toBe(false);
  });

  it('reopen://import opens the VPN screen prefilled and imports only after confirmation', async () => {
    await renderApp();
    handlers.set('ipc_import_vpn', () => makeStatus({ vpn_configured: true }));
    await act(async () => {
      useAppStore.getState().handleDeepLink('reopen://import?url=https%3A%2F%2Fsub.example.com%2Fs%2Fabc');
    });
    expect(useAppStore.getState().activeTab).toBe('vpn');
    const input = screen.getByPlaceholderText('Вставьте ссылку или подписку') as HTMLInputElement;
    expect(input.value).toBe('https://sub.example.com/s/abc');
    const dialog = screen.getByRole('dialog');
    expect(dialog.textContent).toContain('sub.example.com');
    expect(invokeMock).not.toHaveBeenCalledWith('ipc_import_vpn', expect.anything());

    await act(async () => {
      fireEvent.click(within(dialog).getByText('Добавить'));
    });
    expect(invokeMock).toHaveBeenCalledWith('ipc_import_vpn', { linkOrUrl: 'https://sub.example.com/s/abc' });
    expect(useAppStore.getState().deepLinkImport).toBeNull();
  });

  it('a copied VPN link is offered on the VPN screen, each link once', async () => {
    const link = 'vless://00000000-0000-0000-0000-000000000000@192.0.2.10:443#Test';
    let copied: string | null = link;
    handlers.set('clipboard_vpn_link', () => copied);
    await renderApp();
    await act(async () => window.dispatchEvent(new Event('focus')));
    expect(invokeMock).not.toHaveBeenCalledWith('clipboard_vpn_link', undefined);

    await act(async () => useAppStore.getState().setActiveTab('vpn'));
    const banner = 'Найдена VPN-ссылка в буфере обмена. Добавить?';
    expect(await screen.findByText(banner)).toBeTruthy();
    fireEvent.click(screen.getByText('Скрыть'));
    expect(screen.queryByText(banner)).toBeNull();

    await act(async () => window.dispatchEvent(new Event('focus')));
    expect(screen.queryByText(banner)).toBeNull();
    copied = link.replace('192.0.2.10', '192.0.2.11');
    await act(async () => window.dispatchEvent(new Event('focus')));
    expect(await screen.findByText(banner)).toBeTruthy();
  });

  it('service notifications become toasts and a quiet Windows notification', async () => {
    await renderApp();
    const svc = catalog.find((s) => s.id === 'youtube')!;
    await emitService({ event: 'notification', data: { code: 'service_broken', service_id: svc.id } });
    expect(screen.getByText(`${svc.name.ru} не открывается`)).toBeTruthy();
    expect(invokeMock).toHaveBeenCalledWith('show_os_notification', {
      title: 'Reopen',
      body: `${svc.name.ru} не открывается — нажмите, чтобы проверить`,
    });

    handlers.set('ipc_start_scan', () => makeStatus({ scanning: true }));
    await act(async () => {
      fireEvent.click(screen.getByText('Проверить'));
    });
    expect(invokeMock).toHaveBeenCalledWith(
      'ipc_start_scan',
      expect.objectContaining({ scope: 'single', depth: 'deep', serviceId: svc.id }),
    );
  });

  it('Repair runs the elevated repair and explains a cancelled UAC prompt', async () => {
    handlers.set('ipc_get_status', reject('SERVICE_UNAVAILABLE'));
    await renderApp(null);
    expect(await screen.findByText('Служба Reopen не отвечает')).toBeTruthy();

    let release: () => void = () => {};
    handlers.set('repair_service_elevated', () => new Promise<never>((_, rej) => (release = () => rej('REPAIR_CANCELLED'))));
    await act(async () => {
      fireEvent.click(screen.getByText('Починить'));
    });
    // Busy while the UAC prompt / repair is running.
    expect(screen.getByText('Чиним…')).toBeTruthy();
    expect((screen.getByText('Чиним…').closest('button') as HTMLButtonElement).disabled).toBe(true);

    await act(async () => release());
    expect(await screen.findByText(/Windows не получила разрешение/)).toBeTruthy();
    expect(screen.getByText('Починить')).toBeTruthy();
    expect(useAppStore.getState().serviceConnected).toBe(false);
    expect(invokeMock).toHaveBeenCalledWith('repair_service_elevated', undefined);

    // Non-zero exit / any other failure suggests reinstalling.
    handlers.set('repair_service_elevated', reject('REPAIR_FAILED'));
    await act(async () => {
      fireEvent.click(screen.getByText('Починить'));
    });
    expect(await screen.findByText(/Переустановите Reopen — установщик снова запустит службу/)).toBeTruthy();
  });

  it('a successful repair re-reads the real status from the service', async () => {
    handlers.set('ipc_get_status', reject('SERVICE_UNAVAILABLE'));
    await renderApp(null);
    expect(await screen.findByText('Служба Reopen не отвечает')).toBeTruthy();

    handlers.set('repair_service_elevated', () => {
      handlers.set('ipc_get_status', () => makeStatus());
      return null;
    });
    await act(async () => {
      fireEvent.click(screen.getByText('Починить'));
    });
    expect(await screen.findByText('Включить')).toBeTruthy();
    expect(useAppStore.getState().serviceConnected).toBe(true);
    expect(useAppStore.getState().repairError).toBeNull();
  });

  const upToDate: UpdateStatus = {
    current: '0.3.0',
    version: null,
    ready: false,
    checking: false,
    percent: null,
    installing: false,
    last_check: Math.floor(Date.now() / 1000) - 7200,
    error: null,
  };

  it('a found update shows its progress and is installed only on click', async () => {
    handlers.set('update_status', () => upToDate);
    handlers.set('update_install', () => null);
    await renderApp(makeStatus({ app_version: '0.3.0' }));
    expect(screen.queryByRole('button', { name: /Доступно/ })).toBeNull();

    await emit('reopen:update-state', { ...upToDate, version: '0.4.0' });
    const button = await screen.findByRole('button', { name: /Доступно 0\.4\.0/ });
    expect(within(button).getByText('Нажмите для установки')).toBeTruthy();
    await emit('reopen:update-state', { ...upToDate, version: '0.4.0', percent: 45 });
    expect(within(button).getByText('Скачиваем… 45%')).toBeTruthy();
    await emit('reopen:update-state', { ...upToDate, version: '0.4.0', error: 'download_failed' });
    expect(within(button).getByText('Не скачалось. Нажмите, чтобы повторить')).toBeTruthy();
    await emit('reopen:update-state', { ...upToDate, version: '0.4.0', ready: true });
    expect(within(button).getByText('Скачано, нажмите для установки')).toBeTruthy();
    expect(invokeMock).not.toHaveBeenCalledWith('update_install', undefined);

    fireEvent.click(button);
    await waitFor(() => expect(invokeMock).toHaveBeenCalledWith('update_install', undefined));
  });

  it('a declined or failed installation is explained and the app goes on', async () => {
    handlers.set('update_status', () => ({ ...upToDate, version: '0.4.0', ready: true }));
    await renderApp(makeStatus({ app_version: '0.3.0' }));
    const button = await screen.findByRole('button', { name: /Доступно 0\.4\.0/ });

    handlers.set('update_install', reject('install_cancelled'));
    fireEvent.click(button);
    expect(await screen.findByText('Обновление отложено: Windows не получила разрешение')).toBeTruthy();
    handlers.set('update_install', reject('install_failed'));
    await waitFor(() => expect(useAppStore.getState().busy.updateInstall).toBeUndefined());
    fireEvent.click(button);
    expect(await screen.findByText('Установщик не запустился. Скачайте новую версию на GitHub.')).toBeTruthy();
  });

  it('tells after the restart how the update ended', async () => {
    handlers.set('update_status', () => ({ ...upToDate, current: '0.4.0' }));
    handlers.set('update_take_result', () => ({ version: '0.4.0', ok: true }));
    await renderApp(makeStatus({ app_version: '0.4.0' }));
    expect(await screen.findByText('Reopen обновлён до версии 0.4.0')).toBeTruthy();
  });

  it('an update that did not install can be started again', async () => {
    handlers.set('update_status', () => ({ ...upToDate, version: '0.4.0', ready: true }));
    handlers.set('update_take_result', () => ({ version: '0.4.0', ok: false }));
    handlers.set('update_install', () => null);
    await renderApp(makeStatus({ app_version: '0.3.0' }));
    expect(await screen.findByText('Версия 0.4.0 не установилась, работает прежняя')).toBeTruthy();
    fireEvent.click(screen.getByText('Ещё раз'));
    await waitFor(() => expect(invokeMock).toHaveBeenCalledWith('update_install', undefined));
  });

  it('Settings check for updates on demand and say what came out', async () => {
    handlers.set('update_status', () => upToDate);
    await renderApp(makeStatus({ app_version: '0.3.0' }));
    act(() => useAppStore.getState().setActiveTab('settings'));
    expect(await screen.findByText(/У вас последняя версия\. Проверено 2 ч/)).toBeTruthy();

    handlers.set('update_check', reject('check_failed'));
    fireEvent.click(screen.getByText('Проверить обновления'));
    await emit('reopen:update-state', { ...upToDate, error: 'check_failed' });
    expect(await screen.findByText(/GitHub не ответил/)).toBeTruthy();

    handlers.set('update_check', () => ({ ...upToDate, version: '0.4.0' }));
    await waitFor(() => expect(useAppStore.getState().busy.updateCheck).toBeUndefined());
    fireEvent.click(screen.getByText('Проверить обновления'));
    expect(await screen.findByText('Вышла версия 0.4.0')).toBeTruthy();
    expect(screen.getByText('Обновить')).toBeTruthy();
  });

  it('offers to repair a service that stayed behind the app', async () => {
    handlers.set('update_status', () => ({ ...upToDate, current: '0.4.0' }));
    handlers.set('repair_service_elevated', () => {
      handlers.set('ipc_get_status', () => makeStatus({ app_version: '0.4.0' }));
      return null;
    });
    await renderApp(makeStatus({ app_version: '0.3.0' }));
    expect(await screen.findByText(/у неё версия 0\.3\.0, у приложения 0\.4\.0/)).toBeTruthy();
    fireEvent.click(screen.getByText('Починить'));
    await waitFor(() => expect(useAppStore.getState().status.app_version).toBe('0.4.0'));
  });

  it('a service that a background check works on says so, and bypass counts as running', async () => {
    const services = servicesFor('VN', { steam: 'scanning', roblox: 'ok' });
    await renderApp(makeStatus({ bypass_on: true, scanning: true, services }));
    expect(screen.getAllByLabelText(i18n.t('badges.scanning')).length).toBeGreaterThan(0);
    expect(screen.getByText('Идёт проверка. Обход в это время продолжает работать')).toBeTruthy();
  });

  it('a scan refused because of a running game is explained', async () => {
    await renderApp(makeStatus({ bypass_on: true, game_pause_active: 'Vanguard' }));
    handlers.set('ipc_start_scan', reject('{"code":"game_paused"}'));
    await act(async () => {
      await useAppStore.getState().startScan('fast', 'fast');
    });
    expect(await screen.findByText('Запущена игра с античитом. Закройте её и проверьте снова.')).toBeTruthy();
  });

  it('sends the overall state to the tray icon only once it is known', async () => {
    const trayIndicators = () =>
      invokeMock.mock.calls.filter(([cmd]) => cmd === 'update_tray').map(([, args]) => (args as { indicator: unknown }).indicator);

    handlers.set('ipc_get_status', () => new Promise(() => {}));
    await renderApp(null);
    expect(trayIndicators().length).toBeGreaterThan(0);
    expect(trayIndicators().every((v) => v === null)).toBe(true);

    await emitService({ event: 'statusChanged', data: makeStatus({ bypass_on: true }) });
    expect(trayIndicators().at(-1)).toBe('ok');
    await emitService({ event: 'statusChanged', data: makeStatus({ bypass_on: true, bypass_error: 'winws2_exited' }) });
    expect(trayIndicators().at(-1)).toBe('err');
    await emitService({ event: 'statusChanged', data: makeStatus({ vpn_on: true, vpn_configured: true }) });
    expect(trayIndicators().at(-1)).toBe('vpn');
    await emitService({ event: 'statusChanged', data: makeStatus({ bypass_on: true, scanning: true }) });
    expect(trayIndicators().at(-1)).toBe('scan');
    await emitService({ event: 'statusChanged', data: makeStatus() });
    expect(trayIndicators().at(-1)).toBe('idle');
    await emit('reopen:service-connection', { connected: false });
    expect(trayIndicators().at(-1)).toBe('err');
  });

  it('new VPN errors: server_unreachable refreshes the subscription, protocol_blocked opens VPN', async () => {
    const sub = { id: 'sub1', title: 'Provider', expired: false };
    await renderApp(
      makeStatus({ vpn_on: true, vpn_configured: true, vpn_error: 'server_unreachable', subscription: sub }),
    );
    expect(screen.getByText('Сервер VPN не отвечает. Выберите другой сервер или обновите подписку.')).toBeTruthy();
    handlers.set('ipc_refresh_subscription', () =>
      makeStatus({ vpn_on: true, vpn_configured: true, vpn_error: 'server_unreachable', subscription: sub }),
    );
    await act(async () => {
      fireEvent.click(screen.getByText('Обновить подписку'));
    });
    expect(invokeMock).toHaveBeenCalledWith('ipc_refresh_subscription', { id: 'sub1' });

    await emitService({
      event: 'statusChanged',
      data: makeStatus({ vpn_on: true, vpn_configured: true, vpn_error: 'protocol_blocked' }),
    });
    expect(
      screen.getByText('Похоже, этот тип подключения блокируется в вашей сети. Попросите у продавца ссылку с Reality.'),
    ).toBeTruthy();
    fireEvent.click(screen.getByText('Открыть VPN'));
    expect(useAppStore.getState().activeTab).toBe('vpn');
    expect(screen.getAllByRole('alert').some((el) => el.textContent?.includes('Reality'))).toBe(true);
  });

  it('after a fast scan offers to check the never-checked services (no auto start)', async () => {
    const base = makeStatus();
    await renderApp(base);
    const [a, b] = catalog.filter((s) => s.regions.VN);
    const totalVn = catalog.filter((s) => s.regions.VN).length;
    handlers.set('ipc_start_scan', () => ({ ...base, scanning: true }));
    await act(async () => {
      await useAppStore.getState().startScan('fast', 'fast');
    });
    await emitService({
      event: 'scanCompleted',
      data: { working_count: 2, total_count: 2, vpn_only_ids: [], duration_seconds: 9 },
    });
    const checked = '2026-11-28T10:00:00Z';
    const after: SystemStatus = {
      ...base,
      scanning: false,
      services: {
        ...base.services,
        [a.id]: { ...base.services[a.id], state: 'ok', last_checked: checked },
        [b.id]: { ...base.services[b.id], state: 'ok', last_checked: checked },
      },
    };
    await emitService({ event: 'statusChanged', data: after });

    const label = `Проверить остальные сервисы (${totalVn - 2})`;
    expect(screen.getByText(label)).toBeTruthy();
    expect(invokeMock.mock.calls.filter(([cmd]) => cmd === 'ipc_start_scan')).toHaveLength(1);

    handlers.set('ipc_start_scan', () => ({ ...after, scanning: true }));
    await act(async () => {
      fireEvent.click(screen.getByText(label));
    });
    const scans = invokeMock.mock.calls.filter(([cmd]) => cmd === 'ipc_start_scan');
    expect(scans).toHaveLength(2);
    expect(scans[1][1]).toEqual(expect.objectContaining({ scope: 'full', depth: 'fast' }));
  });

  it('Services shows an inline action for never-checked services', async () => {
    useAppStore.setState({ activeTab: 'services' });
    const totalVn = catalog.filter((s) => s.regions.VN).length;
    await renderApp();
    const label = `· Ещё не проверены: ${totalVn} — проверить`;
    expect(screen.getByText(label)).toBeTruthy();

    // Everything checked → no inline action.
    const all = makeStatus();
    for (const id of Object.keys(all.services)) all.services[id] = { ...all.services[id], last_checked: '2026-11-28T10:00:00Z' };
    await emitService({ event: 'statusChanged', data: all });
    expect(screen.queryByText(/Ещё не проверены: \d+ — проверить/)).toBeNull();

    await emitService({ event: 'statusChanged', data: makeStatus() });
    expect(invokeMock.mock.calls.some(([cmd]) => cmd === 'ipc_start_scan')).toBe(false);
    handlers.set('ipc_start_scan', () => makeStatus({ scanning: true }));
    await act(async () => {
      fireEvent.click(screen.getByText(label));
    });
    expect(invokeMock).toHaveBeenCalledWith('ipc_start_scan', expect.objectContaining({ scope: 'full', depth: 'fast' }));
  });

  it('switches tabs via Ctrl+1..5 and follows the language', async () => {
    await renderApp();
    fireEvent.keyDown(window, { key: '4', ctrlKey: true });
    expect(useAppStore.getState().activeTab).toBe('vpn');
    expect(screen.getByPlaceholderText('Вставьте ссылку или подписку')).toBeTruthy();

    await act(async () => {
      await i18n.changeLanguage('en');
    });
    expect(await screen.findByPlaceholderText('Paste a link or subscription URL')).toBeTruthy();
  });
});

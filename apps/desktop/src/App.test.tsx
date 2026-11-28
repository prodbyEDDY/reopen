import { describe, it, expect, beforeEach, vi } from 'vitest';
import { render, screen, fireEvent, act } from '@testing-library/react';
import './i18n';
import i18n from './i18n';
import { App } from './App';
import { useAppStore, CatalogService } from './store/useAppStore';
import realCatalog from '@catalogs/services.json';

// Silence jsdom canvas getContext warning in unit tests
HTMLCanvasElement.prototype.getContext = vi.fn(() => null) as unknown as typeof HTMLCanvasElement.prototype.getContext;

describe('Reopen UI', () => {
  beforeEach(async () => {
    await i18n.changeLanguage('ru');
    const parsed = realCatalog as unknown as { services: CatalogService[] };
    useAppStore.setState({ activeTab: 'home', vpnImportError: null });
    useAppStore.getState().setCatalog(parsed.services);
  });

  it('renders Reopen home screen with square bypass CTA and VPN panel', () => {
    render(<App />);
    expect(screen.getByText('Reopen')).toBeTruthy();
    expect(screen.getByText('Включить')).toBeTruthy();
    expect(screen.getByText('Обход')).toBeTruthy();
    expect(screen.getByText('Добавить ссылку')).toBeTruthy();
  });

  it('loads full verified RU (100) and VN (54) catalogs and switches country cleanly', async () => {
    const services = useAppStore.getState().catalog;
    const ruCount = services.filter((s) => Boolean(s.regions.RU)).length;
    const vnCount = services.filter((s) => Boolean(s.regions.VN)).length;
    expect(ruCount).toBe(100);
    expect(vnCount).toBe(54);

    useAppStore.setState({ activeTab: 'services' });
    render(<App />);
    expect(screen.getByText(/54/)).toBeTruthy();

    await act(async () => {
      await useAppStore.getState().updateSettings({ country_override: 'RU' });
    });
    expect(screen.getByText(/100/)).toBeTruthy();
  });

  it('switches tabs via Ctrl+1..5 shortcuts and updates language to EN', async () => {
    render(<App />);
    fireEvent.keyDown(window, { key: '4', ctrlKey: true });
    expect(useAppStore.getState().activeTab).toBe('vpn');
    expect(screen.getByPlaceholderText('Вставьте ссылку или подписку')).toBeTruthy();

    await act(async () => {
      await i18n.changeLanguage('en');
    });
    expect(await screen.findByPlaceholderText('Paste a link or subscription URL')).toBeTruthy();
  });

  it('detects encrypted Happ format with friendly error message', async () => {
    useAppStore.setState({ activeTab: 'vpn' });
    render(<App />);
    const input = screen.getByPlaceholderText('Вставьте ссылку или подписку');
    fireEvent.change(input, { target: { value: 'happ://crypt3/abcd1234' } });
    fireEvent.click(screen.getByText('Добавить'));
    expect(await screen.findByRole('alert')).toBeTruthy();
    expect(screen.getByRole('alert').textContent).toContain('Happ');
  });
});

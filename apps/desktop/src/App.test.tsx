import { describe, it, expect, beforeEach } from 'vitest';
import { render, screen, fireEvent, act } from '@testing-library/react';
import './i18n';
import i18n from './i18n';
import { App } from './App';
import { useAppStore } from './store/useAppStore';

describe('Reopen UI', () => {
  beforeEach(async () => {
    await i18n.changeLanguage('ru');
    useAppStore.setState({ activeTab: 'home', vpnImportError: null });
    useAppStore.getState().setCatalog([
      {
        id: 'steam',
        name: { ru: 'Steam', en: 'Steam' },
        icon: 'gamepad-2',
        category: 'games',
        regions: {
          VN: { block: 'dpi_sni', since: '2024-05', source: 'confirmed-local', pinRank: 1 },
        },
        infraGroup: 'steam',
        domains: ['store.steampowered.com', 'steamcommunity.com'],
        testEndpoints: ['https://store.steampowered.com/'],
        protocols: ['tls'],
      },
      {
        id: 'instagram',
        name: { ru: 'Instagram', en: 'Instagram' },
        icon: 'camera',
        category: 'social',
        regions: {
          RU: { block: 'ip_block', since: '2022-03', source: 'rkn', pinRank: 6 },
          VN: { block: 'ip_block', since: '2025-01', source: 'test', pinRank: 2 },
        },
        infraGroup: 'meta',
        domains: ['instagram.com'],
        testEndpoints: ['https://www.instagram.com/'],
        protocols: ['tls'],
      },
    ]);
  });

  it('renders Reopen home screen with square bypass CTA and VPN panel', () => {
    render(<App />);
    expect(screen.getByText('Reopen')).toBeTruthy();
    expect(screen.getByText('Включить')).toBeTruthy();
    expect(screen.getByText('Обход')).toBeTruthy();
    expect(screen.getByText('Добавить ссылку')).toBeTruthy();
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

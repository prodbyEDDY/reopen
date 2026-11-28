import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Radar,
  Plus,
  Search,
  Pin,
  ChevronDown,
  ChevronUp,
  RefreshCw,
  Globe,
  Trash2,
} from 'lucide-react';
import { useVirtualizer } from '@tanstack/react-virtual';
import { useTranslation } from 'react-i18next';
import { useAppStore, CatalogService, CustomDomainEntry, ServiceRoute } from '@/store/useAppStore';
import { StatusBadge } from '@/components/StatusBadge';
import { ToggleSwitch } from '@/components/ToggleSwitch';
import { ServiceIcon } from '@/components/ServiceIcon';
import { formatRelativeTime } from '@/i18n';
import { badgeForState, byPinRank, getEffectiveCountry, getUncheckedServiceIds } from '@/lib/status';
import type { ServiceRuntimeStatus, ServiceState } from '@/types';

const CATEGORIES = [
  { id: 'all', key: 'services.catAll' },
  { id: 'video', key: 'services.catVideo' },
  { id: 'messengers', key: 'services.catMessengers' },
  { id: 'social', key: 'services.catSocial' },
  { id: 'games', key: 'services.catGames' },
  { id: 'ai', key: 'services.catAi' },
  { id: 'work', key: 'services.catWork' },
  { id: 'dev', key: 'services.catDev' },
  { id: 'music', key: 'services.catMusic' },
  { id: 'news', key: 'services.catNews' },
] as const;

type FlatRow =
  | { kind: 'section'; id: string; title: string }
  | { kind: 'service'; id: string; svc: CatalogService; rt: ServiceRuntimeStatus }
  | { kind: 'custom'; id: string; entry: CustomDomainEntry };

type SectionKey = 'blocked' | 'working' | 'needVpn' | 'direct' | 'unchecked' | 'off';

const SECTION_ORDER: { key: SectionKey; titleKey: string }[] = [
  { key: 'blocked', titleKey: 'services.secBlocked' },
  { key: 'working', titleKey: 'services.secWorking' },
  { key: 'needVpn', titleKey: 'services.secNeedVpn' },
  { key: 'direct', titleKey: 'services.secDirect' },
  { key: 'unchecked', titleKey: 'services.secUnchecked' },
  { key: 'off', titleKey: 'services.secOff' },
];

/** Groups by the state/route the service reports; nothing is recomputed here. */
function sectionOf(state: ServiceState, route: ServiceRoute): SectionKey {
  if (state === 'disabled') return 'off';
  if (state === 'failed') return 'blocked';
  if (state === 'need_vpn' || state === 'geo_block' || route === 'vpn') return 'needVpn';
  if (state === 'direct' || route === 'direct') return 'direct';
  if (state === 'ok') return 'working';
  return 'unchecked';
}

const domainKey = (domain: string) => `domain:${domain}`;

export const ServicesScreen: React.FC = () => {
  const { t, i18n } = useTranslation();
  const lang = i18n.language.startsWith('ru') ? 'ru' : 'en';
  const status = useAppStore((s) => s.status);
  const catalog = useAppStore((s) => s.catalog);
  const lastError = useAppStore((s) => s.lastError);
  const busy = useAppStore((s) => s.busy);
  const startScan = useAppStore((s) => s.startScan);
  const setServiceRoute = useAppStore((s) => s.setServiceRoute);
  const setServiceEnabled = useAppStore((s) => s.setServiceEnabled);
  const setServicePinned = useAppStore((s) => s.setServicePinned);
  const addCustomDomain = useAppStore((s) => s.addCustomDomain);
  const removeCustomDomain = useAppStore((s) => s.removeCustomDomain);
  const clearDomainError = useAppStore((s) => s.clearDomainError);
  const setActiveTab = useAppStore((s) => s.setActiveTab);

  const [query, setQuery] = useState('');
  const [category, setCategory] = useState<string>('all');
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [newDomain, setNewDomain] = useState('');
  const addInputRef = useRef<HTMLInputElement | null>(null);
  const scrollRef = useRef<HTMLDivElement | null>(null);

  const country = getEffectiveCountry(status);
  const countryName = country ? t(`countries.${country}`, { defaultValue: country }) : null;
  const scanBusy = Boolean(busy.scan) || status.scanning;
  const uncheckedCount = useMemo(
    () => (status.scanning ? 0 : getUncheckedServiceIds(status, catalog).length),
    [status, catalog],
  );

  // Catalog entries the service knows about, relevant to the network's country (or enabled by
  // the user); searching looks through the whole catalog.
  const filteredServices = useMemo(() => {
    const q = query.trim().toLowerCase();
    return catalog
      .filter((svc) => {
        const rt = status.services[svc.id];
        if (!rt) return false;
        if (!q && country && !svc.regions[country] && !rt.enabled) return false;
        if (category !== 'all' && svc.category !== category) return false;
        if (!q) return true;
        return (
          svc.name.ru.toLowerCase().includes(q) ||
          svc.name.en.toLowerCase().includes(q) ||
          svc.domains.some((d) => d.toLowerCase().includes(q))
        );
      })
      .sort(byPinRank(country));
  }, [catalog, status.services, country, category, query]);

  const customDomains = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (category !== 'all') return [];
    return status.custom_domains.filter((d) => !q || d.domain.includes(q));
  }, [status.custom_domains, category, query]);

  const flatRows = useMemo<FlatRow[]>(() => {
    const groups: Record<SectionKey, FlatRow[]> = {
      blocked: [],
      working: [],
      needVpn: [],
      direct: [],
      unchecked: [],
      off: [],
    };
    for (const svc of filteredServices) {
      const rt = status.services[svc.id];
      groups[sectionOf(rt.state, rt.route)].push({ kind: 'service', id: svc.id, svc, rt });
    }
    const out: FlatRow[] = [];
    for (const { key, titleKey } of SECTION_ORDER) {
      if (groups[key].length === 0) continue;
      out.push({ kind: 'section', id: `sec-${key}`, title: t(titleKey, { count: groups[key].length }) });
      out.push(...groups[key]);
    }
    if (customDomains.length > 0) {
      out.push({ kind: 'section', id: 'sec-custom', title: t('services.secCustom', { count: customDomains.length }) });
      customDomains.forEach((entry) => out.push({ kind: 'custom', id: domainKey(entry.domain), entry }));
    }
    return out;
  }, [filteredServices, customDomains, status.services, t]);

  const virtualizer = useVirtualizer({
    count: flatRows.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: (index) => {
      const row = flatRows[index];
      if (!row) return 46;
      if (row.kind === 'section') return 30;
      if (expandedId === row.id) return 154;
      return 48;
    },
    overscan: 8,
  });

  useEffect(() => {
    virtualizer.measure();
  }, [expandedId, flatRows.length, virtualizer]);

  const handleAddDomain = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newDomain.trim()) return;
    // Keep what the user typed if the service rejected it.
    if (await addCustomDomain(newDomain)) setNewDomain('');
  };

  const renderRouteSelector = (id: string, route: ServiceRoute, disabled: boolean) => (
    <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
      <span style={{ fontSize: 12, color: 'var(--text-tertiary)' }}>{t('services.routeLabel')}</span>
      <div
        role="radiogroup"
        aria-label={t('services.routeLabel')}
        style={{
          display: 'inline-flex',
          gap: 2,
          padding: 2,
          borderRadius: 'var(--radius-sm)',
          background: '#15161A',
        }}
      >
        {(
          [
            ['bypass', 'services.routeBypass'],
            ['vpn', 'services.routeVpn'],
            ['direct', 'services.routeDirect'],
          ] as const
        ).map(([rVal, rKey]) => {
          const active = route === rVal;
          return (
            <button
              key={rVal}
              type="button"
              role="radio"
              aria-checked={active}
              disabled={disabled}
              onClick={() => {
                if (!active) void setServiceRoute(id, rVal);
              }}
              style={{
                padding: '3px 10px',
                borderRadius: 4,
                background: active ? '#23252C' : 'transparent',
                color: active ? 'var(--text-primary)' : 'var(--text-tertiary)',
                fontSize: 11,
                fontWeight: active ? 500 : 400,
              }}
            >
              {t(rKey)}
            </button>
          );
        })}
      </div>
    </div>
  );

  const renderCheckedLine = (strategyId: string | null | undefined, lastChecked: string | null | undefined) => {
    const ago = lastChecked ? formatRelativeTime(lastChecked, lang) : null;
    if (strategyId) return t('services.methodLabel', { method: strategyId, ago: ago ?? '—' });
    if (ago) return t('services.checkedLabel', { ago });
    return t('services.neverChecked');
  };

  const recheckButton = (scanId: string) => (
    <button
      type="button"
      disabled={scanBusy}
      onClick={() => startScan('single', 'deep', scanId)}
      style={{
        height: 28,
        padding: '0 10px',
        borderRadius: 'var(--radius-sm)',
        background: 'var(--bg-elevated)',
        color: 'var(--text-secondary)',
        display: 'inline-flex',
        alignItems: 'center',
        gap: 6,
        fontSize: 12,
        fontWeight: 500,
        flexShrink: 0,
      }}
    >
      <RefreshCw size={11} strokeWidth={1.6} />
      <span>{t('services.repick')}</span>
    </button>
  );

  const detailsToggle = (rowId: string, isExpanded: boolean) => (
    <button
      type="button"
      aria-expanded={isExpanded}
      onClick={() => setExpandedId(isExpanded ? null : rowId)}
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: 4,
        fontSize: 12,
        color: 'var(--text-tertiary)',
      }}
    >
      <span>{isExpanded ? t('services.hide') : t('services.details')}</span>
      {isExpanded ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
    </button>
  );

  const drawerStyle: React.CSSProperties = {
    padding: '11px 14px 13px 52px',
    background: 'var(--bg-drawer)',
    display: 'flex',
    flexDirection: 'column',
    gap: 10,
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, padding: '8px 40px 18px 40px', gap: 12 }}>
      {/* Header */}
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexShrink: 0 }}>
        <div style={{ display: 'flex', alignItems: 'flex-end', gap: 10 }}>
          <h1 style={{ margin: 0, fontSize: 22, fontWeight: 600, letterSpacing: '-0.45px' }}>
            {t('services.title')}
          </h1>
          <span style={{ fontSize: 12, color: 'var(--text-tertiary)', paddingBottom: 2 }}>
            {countryName
              ? t('services.catalogCount', { count: filteredServices.length, country: countryName })
              : t('services.catalogCountAll', { count: filteredServices.length })}
          </span>
          {uncheckedCount > 0 && (
            <button
              type="button"
              disabled={scanBusy}
              onClick={() => startScan('full', 'fast')}
              style={{ fontSize: 12, fontWeight: 500, color: 'var(--text-secondary)', paddingBottom: 2 }}
            >
              · {t('services.checkUnchecked', { count: uncheckedCount })}
            </button>
          )}
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <button
            type="button"
            disabled={scanBusy}
            onClick={() => startScan('full', 'fast')}
            style={{
              height: 32,
              padding: '0 12px',
              borderRadius: 'var(--radius-sm)',
              background: 'var(--bg-surface)',
              color: 'var(--text-secondary)',
              display: 'inline-flex',
              alignItems: 'center',
              gap: 6,
              fontSize: 12,
              fontWeight: 500,
            }}
          >
            <Radar size={13} strokeWidth={1.5} />
            <span>{t('services.scanAll')}</span>
          </button>
          <button
            type="button"
            onClick={() => addInputRef.current?.focus()}
            style={{
              height: 32,
              padding: '0 12px',
              borderRadius: 'var(--radius-sm)',
              background: 'var(--bg-elevated)',
              color: 'var(--text-primary)',
              display: 'inline-flex',
              alignItems: 'center',
              gap: 6,
              fontSize: 12,
              fontWeight: 500,
            }}
          >
            <Plus size={13} strokeWidth={1.6} />
            <span>{t('services.addSite')}</span>
          </button>
        </div>
      </div>

      {/* Search + Category Chips */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 8, flexShrink: 0 }}>
        <div
          style={{
            height: 38,
            padding: '0 12px',
            borderRadius: 'var(--radius-md)',
            background: 'var(--bg-input)',
            border: '1px solid var(--border-default)',
            display: 'flex',
            alignItems: 'center',
            gap: 10,
          }}
        >
          <Search size={14} strokeWidth={1.5} color="var(--text-tertiary)" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t('services.searchPlaceholder')}
            aria-label={t('services.searchPlaceholder')}
            style={{
              flex: 1,
              background: 'transparent',
              border: 'none',
              outline: 'none',
              fontSize: 13,
              color: 'var(--text-primary)',
            }}
          />
        </div>

        <div style={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 5 }}>
          {CATEGORIES.map((c) => {
            const active = category === c.id;
            return (
              <button
                key={c.id}
                type="button"
                aria-pressed={active}
                onClick={() => setCategory(c.id)}
                style={{
                  height: 26,
                  padding: '0 9px',
                  borderRadius: 'var(--radius-sm)',
                  background: active ? 'var(--accent)' : 'var(--bg-surface)',
                  color: active ? 'var(--accent-fg)' : 'var(--text-secondary)',
                  fontSize: 11.5,
                  fontWeight: active ? 600 : 400,
                  whiteSpace: 'nowrap',
                  flexShrink: 0,
                }}
              >
                {t(c.key)}
              </button>
            );
          })}
        </div>
      </div>

      {/* Virtualized Service List */}
      <div ref={scrollRef} className="scroll-area" style={{ flex: 1, minHeight: 0, position: 'relative' }}>
        {flatRows.length === 0 ? (
          <div style={{ padding: 32, textAlign: 'center', color: 'var(--text-tertiary)', fontSize: 13 }}>
            {t('services.emptySearch')}
          </div>
        ) : (
          <div style={{ height: virtualizer.getTotalSize(), width: '100%', position: 'relative' }}>
            {virtualizer.getVirtualItems().map((vItem) => {
              const row = flatRows[vItem.index];
              if (!row) return null;

              if (row.kind === 'section') {
                return (
                  <div
                    key={row.id}
                    style={{
                      position: 'absolute',
                      top: 0,
                      left: 0,
                      width: '100%',
                      transform: `translateY(${vItem.start}px)`,
                      padding: '8px 2px 4px 2px',
                      fontSize: 11,
                      fontWeight: 500,
                      textTransform: 'uppercase',
                      letterSpacing: '0.04em',
                      color: 'var(--text-tertiary)',
                    }}
                  >
                    {row.title}
                  </div>
                );
              }

              const isExpanded = expandedId === row.id;
              const rowWrapStyle: React.CSSProperties = {
                position: 'absolute',
                top: 0,
                left: 0,
                width: '100%',
                transform: `translateY(${vItem.start}px)`,
                paddingBottom: 2,
              };

              if (row.kind === 'custom') {
                const d = row.entry;
                const key = domainKey(d.domain);
                const rowBusy = Boolean(busy[`service:${key}`]);
                const badge = badgeForState(d.state);
                return (
                  <div key={row.id} data-index={vItem.index} ref={virtualizer.measureElement} style={rowWrapStyle}>
                    <div style={{ borderRadius: 'var(--radius-sm)', overflow: 'hidden', background: 'var(--bg-surface)' }}>
                      <div
                        style={{
                          height: 46,
                          padding: '0 14px',
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                        }}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
                          <span
                            style={{
                              width: 28,
                              height: 28,
                              borderRadius: 'var(--radius-sm)',
                              background: 'var(--bg-elevated)',
                              color: d.enabled ? '#D8DCE2' : 'var(--text-tertiary)',
                              display: 'inline-flex',
                              alignItems: 'center',
                              justifyContent: 'center',
                              flexShrink: 0,
                            }}
                          >
                            <Globe size={14} strokeWidth={1.5} />
                          </span>
                          <span
                            style={{
                              minWidth: 118,
                              maxWidth: 220,
                              fontSize: 13,
                              fontWeight: 500,
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap',
                            }}
                          >
                            {d.domain}
                          </span>
                          <StatusBadge variant={badge.variant} label={t(badge.labelKey)} />
                        </div>

                        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                          {detailsToggle(row.id, isExpanded)}
                          <button
                            type="button"
                            disabled={rowBusy}
                            onClick={() => removeCustomDomain(d.domain)}
                            aria-label={t('services.removeCustom', { domain: d.domain })}
                            title={t('services.removeCustom', { domain: d.domain })}
                            style={{ color: 'var(--text-tertiary)', padding: 4 }}
                          >
                            <Trash2 size={13} strokeWidth={1.5} />
                          </button>
                          <ToggleSwitch
                            checked={d.enabled}
                            disabled={rowBusy}
                            onChange={(v) => setServiceEnabled(key, v)}
                            ariaLabel={d.domain}
                          />
                        </div>
                      </div>

                      {isExpanded && (
                        <div style={drawerStyle}>
                          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12 }}>
                            <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                              {renderCheckedLine(d.strategy_id, null)}
                            </span>
                            {d.enabled && d.route !== 'direct' && recheckButton(key)}
                          </div>
                          {renderRouteSelector(key, d.route, rowBusy)}
                        </div>
                      )}
                    </div>
                  </div>
                );
              }

              const { svc, rt } = row;
              const rowBusy = Boolean(busy[`service:${svc.id}`]);
              const pinBusy = Boolean(busy[`pin:${svc.id}`]);
              const isVpnOnly = rt.state === 'need_vpn' || rt.state === 'geo_block';
              const badge = badgeForState(rt.state);

              return (
                <div key={row.id} data-index={vItem.index} ref={virtualizer.measureElement} style={rowWrapStyle}>
                  <div
                    style={{
                      borderRadius: 'var(--radius-sm)',
                      overflow: 'hidden',
                      background: 'var(--bg-surface)',
                    }}
                  >
                    <div
                      style={{
                        height: 46,
                        padding: '0 14px',
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                      }}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
                        <span
                          style={{
                            width: 28,
                            height: 28,
                            borderRadius: 'var(--radius-sm)',
                            background: 'var(--bg-elevated)',
                            color: rt.enabled ? '#D8DCE2' : 'var(--text-tertiary)',
                            display: 'inline-flex',
                            alignItems: 'center',
                            justifyContent: 'center',
                            flexShrink: 0,
                          }}
                        >
                          <ServiceIcon name={svc.icon} size={14} />
                        </span>
                        <span
                          style={{
                            minWidth: 118,
                            maxWidth: 220,
                            fontSize: 13,
                            fontWeight: 500,
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                            whiteSpace: 'nowrap',
                          }}
                        >
                          {svc.name[lang]}
                        </span>
                        <StatusBadge variant={badge.variant} label={t(badge.labelKey)} />
                      </div>

                      <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                        {detailsToggle(row.id, isExpanded)}

                        <button
                          type="button"
                          disabled={pinBusy}
                          aria-pressed={rt.pinned}
                          aria-label={rt.pinned ? t('services.unpinTooltip') : t('services.pinTooltip')}
                          title={rt.pinned ? t('services.unpinTooltip') : t('services.pinTooltip')}
                          onClick={() => setServicePinned(svc.id, !rt.pinned)}
                          style={{
                            color: rt.pinned ? 'var(--text-primary)' : '#3A3E47',
                            padding: 4,
                          }}
                        >
                          <Pin size={13} strokeWidth={1.6} />
                        </button>

                        {isVpnOnly && rt.enabled ? (
                          <button
                            type="button"
                            onClick={() => setActiveTab('vpn')}
                            style={{
                              fontSize: 12,
                              fontWeight: 500,
                              color: 'var(--badge-vpn-text)',
                              whiteSpace: 'nowrap',
                            }}
                          >
                            {t('services.viaVpnLink')}
                          </button>
                        ) : (
                          <ToggleSwitch
                            checked={rt.enabled}
                            disabled={rowBusy}
                            onChange={(v) => setServiceEnabled(svc.id, v)}
                            ariaLabel={svc.name[lang]}
                          />
                        )}
                      </div>
                    </div>

                    {/* Secondary Technical Layer ("Подробнее") */}
                    {isExpanded && (
                      <div style={drawerStyle}>
                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12 }}>
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 2, fontSize: 12 }}>
                            <span style={{ color: 'var(--text-secondary)' }}>
                              {renderCheckedLine(rt.strategy_id, rt.last_checked)}
                            </span>
                            <span style={{ color: 'var(--text-tertiary)' }}>
                              {t('services.domainsLabel', { domains: svc.domains.slice(0, 3).join(', ') })}
                            </span>
                          </div>
                          {rt.enabled && rt.route !== 'direct' && recheckButton(svc.id)}
                        </div>

                        {/* Route selector: Bypass / VPN / Direct */}
                        {renderRouteSelector(svc.id, rt.route, rowBusy)}
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Quick Add Domain Bar (1px input border kept intentionally) */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 6, flexShrink: 0 }}>
        {lastError && (
          <div id="add-domain-error" role="alert" style={{ fontSize: 12, color: 'var(--badge-err-text)' }}>
            {t(`errors.${lastError}`)}
          </div>
        )}
        <form
          onSubmit={handleAddDomain}
          style={{
            height: 44,
            padding: '0 8px 0 14px',
            borderRadius: 'var(--radius-md)',
            background: '#0B0C0E',
            border: `1px solid ${lastError ? 'var(--badge-err-text)' : 'var(--border-subtle)'}`,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 10,
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flex: 1 }}>
            <Globe size={14} strokeWidth={1.5} color="var(--text-tertiary)" />
            <input
              ref={addInputRef}
              type="text"
              value={newDomain}
              onChange={(e) => {
                setNewDomain(e.target.value);
                if (lastError) clearDomainError();
              }}
              placeholder={t('services.quickAddPlaceholder')}
              aria-label={t('services.addSite')}
              aria-invalid={Boolean(lastError)}
              aria-describedby={lastError ? 'add-domain-error' : undefined}
              style={{
                flex: 1,
                background: 'transparent',
                border: 'none',
                outline: 'none',
                fontSize: 12,
                color: 'var(--text-primary)',
              }}
            />
          </div>
          <button
            type="submit"
            disabled={Boolean(busy.domain)}
            style={{
              height: 28,
              padding: '0 12px',
              borderRadius: 'var(--radius-sm)',
              background: 'var(--bg-elevated)',
              color: 'var(--text-secondary)',
              fontSize: 12,
              fontWeight: 500,
            }}
          >
            {t('services.quickAddSubmit')}
          </button>
        </form>
      </div>
    </div>
  );
};

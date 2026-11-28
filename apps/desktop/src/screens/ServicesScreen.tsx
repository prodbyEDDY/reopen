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
import { useAppStore, CatalogService, ServiceRoute } from '@/store/useAppStore';
import { StatusBadge, BadgeVariant } from '@/components/StatusBadge';
import { ToggleSwitch } from '@/components/ToggleSwitch';
import { ServiceIcon } from '@/components/ServiceIcon';
import { formatRelativeTime } from '@/i18n';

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
  | { kind: 'service'; id: string; svc: CatalogService }
  | { kind: 'custom'; id: string; domain: string };

export const ServicesScreen: React.FC = () => {
  const { t, i18n } = useTranslation();
  const lang = i18n.language.startsWith('ru') ? 'ru' : 'en';
  const {
    status,
    catalog,
    lastError,
    startScan,
    setServiceRoute,
    setServiceEnabled,
    setServicePinned,
    addCustomDomain,
    removeCustomDomain,
    setActiveTab,
  } = useAppStore();

  const [query, setQuery] = useState('');
  const [category, setCategory] = useState<string>('all');
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [newDomain, setNewDomain] = useState('');
  const addInputRef = useRef<HTMLInputElement | null>(null);
  const scrollRef = useRef<HTMLDivElement | null>(null);

  const effectiveCountry = status.settings.country_override || status.network.country_code || 'VN';
  const countryName = t(`countries.${effectiveCountry}`, { defaultValue: effectiveCountry });

  const filteredServices = useMemo(() => {
    const q = query.trim().toLowerCase();
    return catalog
      .filter((svc) => {
        if (!svc.regions[effectiveCountry] && !q) return false;
        if (category !== 'all' && svc.category !== category) return false;
        if (!q) return true;
        return (
          svc.name.ru.toLowerCase().includes(q) ||
          svc.name.en.toLowerCase().includes(q) ||
          svc.domains.some((d) => d.toLowerCase().includes(q))
        );
      })
      .sort((a, b) => (a.regions[effectiveCountry]?.pinRank ?? 999) - (b.regions[effectiveCountry]?.pinRank ?? 999));
  }, [catalog, effectiveCountry, category, query]);

  const flatRows = useMemo<FlatRow[]>(() => {
    const blocked: CatalogService[] = [];
    const working: CatalogService[] = [];
    const needVpn: CatalogService[] = [];
    const direct: CatalogService[] = [];

    for (const svc of filteredServices) {
      const rt = status.services[svc.id];
      const st = rt?.state ?? 'waiting';
      if (st === 'failed') blocked.push(svc);
      else if (st === 'need_vpn' || st === 'geo_block' || rt?.route === 'vpn') needVpn.push(svc);
      else if (st === 'direct' || rt?.route === 'direct') direct.push(svc);
      else working.push(svc);
    }

    const out: FlatRow[] = [];
    if (blocked.length > 0) {
      out.push({ kind: 'section', id: 'sec-blocked', title: t('services.secBlocked', { count: blocked.length }) });
      blocked.forEach((svc) => out.push({ kind: 'service', id: svc.id, svc }));
    }
    if (working.length > 0) {
      out.push({ kind: 'section', id: 'sec-working', title: t('services.secWorking', { count: working.length }) });
      working.forEach((svc) => out.push({ kind: 'service', id: svc.id, svc }));
    }
    if (needVpn.length > 0) {
      out.push({ kind: 'section', id: 'sec-vpn', title: t('services.secNeedVpn', { count: needVpn.length }) });
      needVpn.forEach((svc) => out.push({ kind: 'service', id: svc.id, svc }));
    }
    if (direct.length > 0) {
      out.push({ kind: 'section', id: 'sec-direct', title: t('services.secDirect', { count: direct.length }) });
      direct.forEach((svc) => out.push({ kind: 'service', id: svc.id, svc }));
    }
    if (status.custom_domains.length > 0) {
      out.push({ kind: 'section', id: 'sec-custom', title: `${t('services.addSite')} (${status.custom_domains.length})` });
      status.custom_domains.forEach((d) => out.push({ kind: 'custom', id: `custom-${d.domain}`, domain: d.domain }));
    }
    return out;
  }, [filteredServices, status.services, status.custom_domains, t]);

  const virtualizer = useVirtualizer({
    count: flatRows.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: (index) => {
      const row = flatRows[index];
      if (!row) return 46;
      if (row.kind === 'section') return 30;
      if (row.kind === 'service' && expandedId === row.svc.id) return 154;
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
    await addCustomDomain(newDomain);
    setNewDomain('');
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
            {t('services.catalogCount', { count: filteredServices.length, country: countryName })}
          </span>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <button
            type="button"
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

              if (row.kind === 'custom') {
                return (
                  <div
                    key={row.id}
                    style={{
                      position: 'absolute',
                      top: 0,
                      left: 0,
                      width: '100%',
                      transform: `translateY(${vItem.start}px)`,
                      paddingBottom: 2,
                    }}
                  >
                    <div
                      style={{
                        height: 46,
                        padding: '0 14px',
                        borderRadius: 'var(--radius-sm)',
                        background: 'var(--bg-surface)',
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                      }}
                    >
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 10, fontSize: 13, fontWeight: 500 }}>
                        <Globe size={14} strokeWidth={1.5} color="var(--text-secondary)" />
                        <span>{row.domain}</span>
                      </span>
                      <button
                        type="button"
                        onClick={() => removeCustomDomain(row.domain)}
                        aria-label={t('services.removeCustom')}
                        style={{ color: 'var(--text-tertiary)', padding: 6 }}
                      >
                        <Trash2 size={14} strokeWidth={1.5} />
                      </button>
                    </div>
                  </div>
                );
              }

              const svc = row.svc;
              const rt = status.services[svc.id];
              const st = rt?.state ?? 'waiting';
              const route: ServiceRoute = rt?.route ?? 'bypass';
              const isExpanded = expandedId === svc.id;
              const isVpnOnly = st === 'need_vpn' || st === 'geo_block';

              let badgeVar: BadgeVariant = 'idle';
              let badgeLbl = t('badges.waiting');
              if (st === 'ok') {
                badgeVar = 'ok';
                badgeLbl = t('badges.working');
              } else if (st === 'scanning') {
                badgeVar = 'scan';
                badgeLbl = t('badges.scanning');
              } else if (st === 'need_vpn') {
                badgeVar = 'vpn';
                badgeLbl = t('badges.needVpn');
              } else if (st === 'geo_block') {
                badgeVar = 'vpn';
                badgeLbl = t('badges.geoVpn');
              } else if (st === 'failed') {
                badgeVar = 'err';
                badgeLbl = t('badges.failed');
              } else if (st === 'direct') {
                badgeVar = 'idle';
                badgeLbl = t('badges.direct');
              } else if (st === 'disabled') {
                badgeVar = 'idle';
                badgeLbl = t('badges.off');
              }

              return (
                <div
                  key={row.id}
                  data-index={vItem.index}
                  ref={virtualizer.measureElement}
                  style={{
                    position: 'absolute',
                    top: 0,
                    left: 0,
                    width: '100%',
                    transform: `translateY(${vItem.start}px)`,
                    paddingBottom: 2,
                  }}
                >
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
                            color: rt?.enabled ? '#D8DCE2' : 'var(--text-tertiary)',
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
                        <StatusBadge variant={badgeVar} label={badgeLbl} />
                      </div>

                      <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                        <button
                          type="button"
                          onClick={() => setExpandedId(isExpanded ? null : svc.id)}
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

                        <button
                          type="button"
                          aria-label={rt?.pinned ? t('services.unpinTooltip') : t('services.pinTooltip')}
                          title={rt?.pinned ? t('services.unpinTooltip') : t('services.pinTooltip')}
                          onClick={() => setServicePinned(svc.id, !rt?.pinned)}
                          style={{
                            color: rt?.pinned ? 'var(--text-primary)' : '#3A3E47',
                            padding: 4,
                          }}
                        >
                          <Pin size={13} strokeWidth={1.6} />
                        </button>

                        {isVpnOnly ? (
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
                            checked={Boolean(rt?.enabled)}
                            onChange={(v) => setServiceEnabled(svc.id, v)}
                            ariaLabel={svc.name[lang]}
                          />
                        )}
                      </div>
                    </div>

                    {/* Secondary Technical Layer ("Подробнее") */}
                    {isExpanded && (
                      <div
                        style={{
                          padding: '11px 14px 13px 52px',
                          background: 'var(--bg-drawer)',
                          display: 'flex',
                          flexDirection: 'column',
                          gap: 10,
                        }}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12 }}>
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 2, fontSize: 12 }}>
                            <span style={{ color: 'var(--text-secondary)' }}>
                              {t('services.methodLabel', {
                                method: rt?.strategy_id ?? 'auto',
                                ago: rt?.last_checked ? formatRelativeTime(rt.last_checked, lang) : '—',
                              })}
                            </span>
                            <span style={{ color: 'var(--text-tertiary)' }}>
                              {t('services.domainsLabel', { domains: svc.domains.slice(0, 3).join(', ') })}
                            </span>
                          </div>
                          <button
                            type="button"
                            onClick={() => startScan('single', 'deep', svc.id)}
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
                        </div>

                        {/* Route selector: Bypass / VPN / Direct */}
                        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                          <span style={{ fontSize: 12, color: 'var(--text-tertiary)' }}>
                            {t('services.routeLabel')}
                          </span>
                          <div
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
                                  onClick={() => setServiceRoute(svc.id, rVal)}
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
      <form
        onSubmit={handleAddDomain}
        style={{
          height: 44,
          padding: '0 8px 0 14px',
          borderRadius: 'var(--radius-md)',
          background: '#0B0C0E',
          border: `1px solid ${lastError === 'INVALID_DOMAIN' ? 'var(--badge-err-text)' : 'var(--border-subtle)'}`,
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 10,
          flexShrink: 0,
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flex: 1 }}>
          <Globe size={14} strokeWidth={1.5} color="var(--text-tertiary)" />
          <input
            ref={addInputRef}
            type="text"
            value={newDomain}
            onChange={(e) => setNewDomain(e.target.value)}
            placeholder={t('services.quickAddPlaceholder')}
            aria-label={t('services.addSite')}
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
  );
};

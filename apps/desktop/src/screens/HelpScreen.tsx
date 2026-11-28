import React, { useEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  ArrowRight,
  BookOpen,
  Check,
  ChevronRight,
  Download,
  Feather,
  Gamepad2,
  Globe2,
  Info,
  Lightbulb,
  Lock,
  RefreshCw,
  Shuffle,
  ShieldCheck,
} from 'lucide-react';
import { AsciiField } from '@/components/ascii/AsciiField';
import {
  createFlowScene,
  createGlobeScene,
  createRadarScene,
  createSignalScene,
  createWordScene,
} from '@/components/ascii/scenes';
import { StatusBadge, type BadgeVariant } from '@/components/StatusBadge';
import '@/styles/motion.css';

interface HelpScreenProps {
  onRescan?: () => void;
  onExportDiagnostics?: () => void | Promise<void>;
}

const SECTION_IDS = [
  'start',
  'modes',
  'how',
  'statuses',
  'services',
  'vpn',
  'dns',
  'game',
  'country',
  'trouble',
  'faq',
  'privacy',
  'keys',
] as const;
type SectionId = (typeof SECTION_IDS)[number];

const GREEN = '#56D364';
const AMBER = '#E3B341';
const NEUTRAL = '#5B6069';
const BRIGHT = '#F7F8F8';

// ------------------------------------------------------------------ small building blocks

function useReveal<T extends HTMLElement>() {
  const ref = useRef<T | null>(null);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    if (typeof IntersectionObserver === 'undefined') {
      el.classList.add('is-visible');
      return;
    }
    const io = new IntersectionObserver(
      (entries) => {
        for (const e of entries) {
          if (e.isIntersecting) {
            e.target.classList.add('is-visible');
            io.unobserve(e.target);
          }
        }
      },
      { threshold: 0.12 },
    );
    el.querySelectorAll('.reveal').forEach((n) => io.observe(n));
    if (el.classList.contains('reveal')) io.observe(el);
    return () => io.disconnect();
  }, []);
  return ref;
}

const card: React.CSSProperties = {
  background: 'var(--bg-surface)',
  borderRadius: 'var(--radius-lg)',
  padding: 16,
  position: 'relative',
  overflow: 'hidden',
};

const leadStyle: React.CSSProperties = {
  margin: '6px 0 0',
  color: 'var(--text-secondary)',
  fontSize: 13.5,
  lineHeight: 1.6,
  maxWidth: 600,
};

const bodyText: React.CSSProperties = {
  margin: 0,
  color: 'var(--text-secondary)',
  fontSize: 13,
  lineHeight: 1.55,
};

const Section: React.FC<{ id: SectionId; index: number; title: string; lead?: string; children: React.ReactNode }> = ({
  id,
  index,
  title,
  lead,
  children,
}) => (
  <section id={`help-${id}`} data-section={id} style={{ scrollMarginTop: 64, paddingTop: 36 }}>
    <header className="reveal" style={{ marginBottom: 16 }}>
      <div
        style={{
          fontFamily: 'var(--font-mono)',
          fontSize: 11,
          color: 'var(--text-tertiary)',
          letterSpacing: '0.04em',
          marginBottom: 6,
        }}
      >
        {String(index).padStart(2, '0')}
      </div>
      <h2 style={{ margin: 0, fontSize: 20, fontWeight: 600, letterSpacing: '-0.3px' }}>{title}</h2>
      {lead && <p style={leadStyle}>{lead}</p>}
    </header>
    {children}
  </section>
);

const Callout: React.FC<{ tone?: 'neutral' | 'amber' | 'green'; icon?: React.ReactNode; children: React.ReactNode }> = ({
  tone = 'neutral',
  icon,
  children,
}) => {
  const bg =
    tone === 'amber' ? 'var(--badge-vpn-bg)' : tone === 'green' ? 'var(--badge-ok-bg)' : 'var(--bg-elevated)';
  const fg = tone === 'amber' ? 'var(--badge-vpn-text)' : tone === 'green' ? 'var(--badge-ok-text)' : 'var(--text-secondary)';
  return (
    <div
      className="reveal"
      style={{
        display: 'flex',
        gap: 10,
        alignItems: 'flex-start',
        background: bg,
        borderRadius: 'var(--radius-md)',
        padding: '12px 14px',
        marginTop: 12,
        color: fg,
        fontSize: 13,
        lineHeight: 1.55,
      }}
    >
      <span style={{ flexShrink: 0, marginTop: 1 }}>{icon ?? <Info size={15} strokeWidth={1.75} />}</span>
      <span>{children}</span>
    </div>
  );
};

const Bullets: React.FC<{ items: string[]; icon?: React.ReactNode }> = ({ items, icon }) => (
  <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: 10 }}>
    {items.map((text, i) => (
      <li
        key={i}
        className="reveal"
        style={{ display: 'flex', gap: 10, alignItems: 'flex-start', ['--reveal-i' as string]: i } as React.CSSProperties}
      >
        <span style={{ color: 'var(--text-tertiary)', marginTop: 2, flexShrink: 0 }}>
          {icon ?? <ArrowRight size={14} strokeWidth={1.75} />}
        </span>
        <span style={{ ...bodyText, color: 'var(--text-muted-off)' }}>{text}</span>
      </li>
    ))}
  </ul>
);

const Kbd: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  <kbd
    style={{
      fontFamily: 'var(--font-mono)',
      fontSize: 11.5,
      padding: '3px 7px',
      borderRadius: 5,
      background: 'var(--bg-elevated)',
      color: 'var(--text-primary)',
      boxShadow: 'inset 0 -1px 0 rgba(255,255,255,0.06)',
      minWidth: 22,
      textAlign: 'center',
      display: 'inline-block',
    }}
  >
    {children}
  </kbd>
);

const AsciiArt: React.FC<{ height: number; children: React.ReactElement }> = ({ height, children }) => (
  <div style={{ position: 'relative', height, overflow: 'hidden', borderRadius: 'var(--radius-md)' }}>{children}</div>
);

// ------------------------------------------------------------------ screen

export const HelpScreen: React.FC<HelpScreenProps> = ({ onRescan, onExportDiagnostics }) => {
  const { t } = useTranslation('help');
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const contentRef = useReveal<HTMLDivElement>();
  const [active, setActive] = useState<SectionId>('start');
  const [openFaq, setOpenFaq] = useState<number | null>(0);

  const scenes = useMemo(
    () => ({
      hero: createWordScene('REOPEN', { weight: 800, scale: 0.78 }),
      radar: createRadarScene({ r: 0.44 }),
      signal: createSignalScene({ cx: 0.5, cy: 0.5, on: true }),
      globe: createGlobeScene({ r: 0.46, speed: 0.4 }),
      globeSmall: createGlobeScene({ r: 0.42, speed: 0.3 }),
      signalCard: createSignalScene({ cx: 0.5, cy: 0.5, on: true }),
      flow: createFlowScene({ intensity: 0.45, speed: 0.18 }),
    }),
    [],
  );

  // Scroll-spy for the sticky chip bar: the last section whose top passed the bar.
  useEffect(() => {
    const root = scrollRef.current;
    if (!root) return;
    let raf = 0;
    const update = () => {
      raf = 0;
      const sections = Array.from(root.querySelectorAll<HTMLElement>('section[data-section]'));
      const atBottom = root.scrollTop + root.clientHeight >= root.scrollHeight - 4;
      let current = sections[0]?.dataset.section as SectionId | undefined;
      for (const s of sections) {
        if (s.offsetTop - root.scrollTop <= root.clientHeight * 0.35) current = s.dataset.section as SectionId;
      }
      if (atBottom && sections.length) current = sections[sections.length - 1].dataset.section as SectionId;
      if (current) setActive(current);
    };
    const onScroll = () => {
      if (!raf) raf = requestAnimationFrame(update);
    };
    root.addEventListener('scroll', onScroll, { passive: true });
    update();
    return () => {
      root.removeEventListener('scroll', onScroll);
      if (raf) cancelAnimationFrame(raf);
    };
  }, []);

  // Keep the active chip visible in the chip bar.
  const chipBarRef = useRef<HTMLDivElement | null>(null);
  useEffect(() => {
    const bar = chipBarRef.current;
    const chip = bar?.querySelector<HTMLElement>(`[data-chip="${active}"]`);
    if (bar && chip) {
      const left = chip.offsetLeft - bar.clientWidth / 2 + chip.clientWidth / 2;
      bar.scrollTo({ left, behavior: 'smooth' });
    }
  }, [active]);

  const jump = (id: SectionId) => {
    const root = scrollRef.current;
    const el = root?.querySelector<HTMLElement>(`#help-${id}`);
    if (root && el) root.scrollTo({ top: el.offsetTop - 40, behavior: 'smooth' });
  };

  const arr = <T,>(key: string) => {
    const v = t(key, { returnObjects: true });
    return (Array.isArray(v) ? v : []) as T[];
  };

  const steps = arr<{ title: string; text: string }>('start.steps');
  const statuses = arr<{ variant: BadgeVariant; label: string; text: string }>('statuses.items');
  const howPoints = arr<{ title: string; text: string }>('how.points');
  const routing = arr<{ title: string; text: string }>('vpn.routing');
  const dnsModes = arr<{ title: string; text: string }>('dns.modes');
  const trouble = arr<{ title: string; text: string }>('trouble.steps');
  const faq = arr<{ q: string; a: string }>('faq.items');
  const keys = arr<{ keys: string[]; text: string }>('keys.items');
  const howIcons = [<Shuffle key="a" size={16} strokeWidth={1.75} />, <ShieldCheck key="b" size={16} strokeWidth={1.75} />, <Feather key="c" size={16} strokeWidth={1.75} />];
  const stepArt = [scenes.radar, scenes.signal, scenes.globeSmall];
  const stepPalettes = [['#7A808A', GREEN], [NEUTRAL, GREEN], ['#7A808A', BRIGHT]];

  return (
    <div ref={scrollRef} className="scroll-area screen-enter" style={{ height: '100%', overflowY: 'auto', position: 'relative' }}>
      {/* ------------------------------------------------ hero */}
      <div style={{ padding: '22px 40px 20px', position: 'relative' }}>
        <div
          style={{
            position: 'relative',
            height: 124,
            WebkitMaskImage: 'linear-gradient(90deg, transparent 0%, #000 10%, #000 90%, transparent 100%)',
            maskImage: 'linear-gradient(90deg, transparent 0%, #000 10%, #000 90%, transparent 100%)',
          }}
        >
          <AsciiField
            scene={scenes.hero}
            palette={['#2E3238', BRIGHT]}
            fontSize={7.5}
            lineHeight={1.15}
            interactive
            ariaLabel="Reopen"
          />
        </div>
        <div style={{ marginTop: 18 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10 }}>
            <StatusBadge variant="idle" label={t('hero.eyebrow')} showIcon={false} compact />
            <span style={{ fontSize: 12, color: 'var(--text-tertiary)', display: 'inline-flex', gap: 5, alignItems: 'center' }}>
              <BookOpen size={12} strokeWidth={1.75} /> {t('hero.readTime')}
            </span>
          </div>
          <h1 style={{ margin: 0, fontSize: 30, fontWeight: 600, letterSpacing: '-0.8px', lineHeight: 1.15 }}>
            {t('hero.title')}
          </h1>
          <p style={{ ...leadStyle, marginTop: 8 }}>{t('hero.subtitle')}</p>
        </div>
      </div>

      {/* ------------------------------------------------ sticky chip bar */}
      <div
        style={{
          position: 'sticky',
          top: 0,
          zIndex: 5,
          background: 'rgba(8, 9, 10, 0.82)',
          backdropFilter: 'blur(12px)',
          WebkitBackdropFilter: 'blur(12px)',
          borderBottom: '1px solid var(--border-subtle)',
        }}
      >
        <div
          ref={chipBarRef}
          aria-label={t('toc.title')}
          role="navigation"
          style={{ display: 'flex', gap: 4, padding: '8px 36px', overflowX: 'auto', scrollbarWidth: 'none' }}
        >
          {SECTION_IDS.map((id) => {
            const on = id === active;
            return (
              <button
                key={id}
                type="button"
                data-chip={id}
                onClick={() => jump(id)}
                style={{
                  flexShrink: 0,
                  padding: '5px 10px',
                  borderRadius: 'var(--radius-full)',
                  fontSize: 12,
                  fontWeight: 500,
                  color: on ? 'var(--accent-fg)' : 'var(--text-secondary)',
                  background: on ? 'var(--accent)' : 'transparent',
                  transition: 'background-color 200ms var(--ease-out), color 200ms var(--ease-out)',
                }}
              >
                {t(`${id}.title`)}
              </button>
            );
          })}
        </div>
      </div>

      {/* ------------------------------------------------ content */}
      <div ref={contentRef} style={{ padding: '4px 40px 48px', maxWidth: 860 }}>
        {/* 01 quick start */}
        <Section id="start" index={1} title={t('start.title')} lead={t('start.lead')}>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, minmax(0, 1fr))', gap: 12 }}>
            {steps.map((s, i) => (
              <div key={i} className="reveal lift" style={{ ...card, padding: 0, ['--reveal-i' as string]: i } as React.CSSProperties}>
                <AsciiArt height={112}>
                  <AsciiField scene={stepArt[i % 3]} palette={stepPalettes[i % 3]} fontSize={7} lineHeight={1.15} />
                </AsciiArt>
                <div style={{ padding: '12px 14px 14px' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 6 }}>
                    <span
                      style={{
                        fontFamily: 'var(--font-mono)',
                        fontSize: 11,
                        color: 'var(--accent-fg)',
                        background: 'var(--accent)',
                        borderRadius: 4,
                        padding: '1px 6px',
                      }}
                    >
                      {i + 1}
                    </span>
                    <strong style={{ fontSize: 14, fontWeight: 600 }}>{s.title}</strong>
                  </div>
                  <p style={bodyText}>{s.text}</p>
                </div>
              </div>
            ))}
          </div>
        </Section>

        {/* 02 bypass vs vpn */}
        <Section id="modes" index={2} title={t('modes.title')} lead={t('modes.lead')}>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 12 }}>
            {(['bypass', 'vpn'] as const).map((m, i) => (
              <div key={m} className="reveal lift" style={{ ...card, padding: 0, ['--reveal-i' as string]: i } as React.CSSProperties}>
                <AsciiArt height={136}>
                  <AsciiField
                    scene={m === 'bypass' ? scenes.signalCard : scenes.globe}
                    palette={m === 'bypass' ? [NEUTRAL, GREEN] : ['#7A808A', AMBER]}
                    fontSize={7}
                    lineHeight={1.15}
                  />
                </AsciiArt>
                <div style={{ padding: '12px 16px 16px' }}>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 10 }}>
                    <strong style={{ fontSize: 15, fontWeight: 600 }}>{t(`modes.${m}.title`)}</strong>
                    <StatusBadge variant={m === 'bypass' ? 'ok' : 'vpn'} label={t(`modes.${m}.tag`)} showIcon={m === 'vpn'} compact />
                  </div>
                  <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: 8 }}>
                    {arr<string>(`modes.${m}.points`).map((p, j) => (
                      <li key={j} style={{ display: 'flex', gap: 8, alignItems: 'flex-start' }}>
                        <Check
                          size={14}
                          strokeWidth={2}
                          style={{ marginTop: 2, flexShrink: 0, color: m === 'bypass' ? 'var(--badge-ok-text)' : 'var(--badge-vpn-text)' }}
                        />
                        <span style={{ ...bodyText, color: 'var(--text-muted-off)' }}>{p}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            ))}
          </div>
          <Callout icon={<Lightbulb size={15} strokeWidth={1.75} />}>{t('modes.together')}</Callout>
        </Section>

        {/* 03 how it works */}
        <Section id="how" index={3} title={t('how.title')} lead={t('how.lead')}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {howPoints.map((p, i) => (
              <div
                key={i}
                className="reveal"
                style={{ ...card, display: 'flex', gap: 14, alignItems: 'flex-start', ['--reveal-i' as string]: i } as React.CSSProperties}
              >
                <span
                  style={{
                    width: 32,
                    height: 32,
                    borderRadius: 'var(--radius-md)',
                    background: 'var(--bg-elevated)',
                    display: 'inline-flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    flexShrink: 0,
                    color: 'var(--text-primary)',
                  }}
                >
                  {howIcons[i % howIcons.length]}
                </span>
                <div>
                  <strong style={{ fontSize: 14, fontWeight: 600 }}>{p.title}</strong>
                  <p style={{ ...bodyText, marginTop: 3 }}>{p.text}</p>
                </div>
              </div>
            ))}
          </div>
        </Section>

        {/* 04 statuses */}
        <Section id="statuses" index={4} title={t('statuses.title')} lead={t('statuses.lead')}>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 8 }}>
            {statuses.map((s, i) => (
              <div
                key={i}
                className="reveal"
                style={{ ...card, padding: '12px 14px', ['--reveal-i' as string]: i } as React.CSSProperties}
              >
                <StatusBadge variant={s.variant} label={s.label} iconType={s.variant === 'scan' ? 'spinner' : 'auto'} />
                <p style={{ ...bodyText, marginTop: 8 }}>{s.text}</p>
              </div>
            ))}
          </div>
        </Section>

        {/* 05 services */}
        <Section id="services" index={5} title={t('services.title')}>
          <div className="reveal" style={card}>
            <Bullets items={arr<string>('services.points')} />
          </div>
        </Section>

        {/* 06 vpn */}
        <Section id="vpn" index={6} title={t('vpn.title')} lead={t('vpn.lead')}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {arr<string>('vpn.steps').map((s, i) => (
              <div
                key={i}
                className="reveal"
                style={{ ...card, display: 'flex', gap: 12, alignItems: 'center', padding: '12px 14px', ['--reveal-i' as string]: i } as React.CSSProperties}
              >
                <span style={{ fontFamily: 'var(--font-mono)', fontSize: 12, color: 'var(--text-tertiary)', width: 18 }}>
                  {i + 1}.
                </span>
                <span style={{ ...bodyText, color: 'var(--text-muted-off)' }}>{s}</span>
              </div>
            ))}
          </div>
          <div className="reveal" style={{ marginTop: 16 }}>
            <div style={{ fontSize: 12, color: 'var(--text-tertiary)', marginBottom: 8 }}>{t('vpn.formatsTitle')}</div>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
              {arr<string>('vpn.formats').map((f) => (
                <span
                  key={f}
                  style={{
                    fontFamily: 'var(--font-mono)',
                    fontSize: 11.5,
                    padding: '4px 8px',
                    borderRadius: 'var(--radius-sm)',
                    background: 'var(--bg-elevated)',
                    color: 'var(--text-muted-off)',
                  }}
                >
                  {f}
                </span>
              ))}
            </div>
          </div>
          <div className="reveal" style={{ marginTop: 18 }}>
            <div style={{ fontSize: 12, color: 'var(--text-tertiary)', marginBottom: 8 }}>{t('vpn.routingTitle')}</div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 8 }}>
              {routing.map((r, i) => (
                <div key={i} className="lift" style={{ ...card, padding: '12px 14px' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <Globe2 size={14} strokeWidth={1.75} style={{ color: i === 0 ? 'var(--badge-vpn-text)' : 'var(--text-secondary)' }} />
                    <strong style={{ fontSize: 13.5, fontWeight: 600 }}>{r.title}</strong>
                  </div>
                  <p style={{ ...bodyText, marginTop: 6 }}>{r.text}</p>
                </div>
              ))}
            </div>
          </div>
          <Callout tone="amber" icon={<Lightbulb size={15} strokeWidth={1.75} />}>
            {t('vpn.tip')}
          </Callout>
          <Callout>{t('vpn.happ')}</Callout>
        </Section>

        {/* 07 dns */}
        <Section id="dns" index={7} title={t('dns.title')} lead={t('dns.lead')}>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, minmax(0, 1fr))', gap: 8 }}>
            {dnsModes.map((m, i) => (
              <div key={i} className="reveal" style={{ ...card, padding: '12px 14px', ['--reveal-i' as string]: i } as React.CSSProperties}>
                <strong style={{ fontSize: 13.5, fontWeight: 600 }}>{m.title}</strong>
                <p style={{ ...bodyText, marginTop: 6 }}>{m.text}</p>
              </div>
            ))}
          </div>
          <Callout tone="green" icon={<ShieldCheck size={15} strokeWidth={1.75} />}>
            {t('dns.note')}
          </Callout>
        </Section>

        {/* 08 game mode */}
        <Section id="game" index={8} title={t('game.title')}>
          <div className="reveal" style={{ ...card, display: 'flex', gap: 14, alignItems: 'flex-start' }}>
            <span
              style={{
                width: 32,
                height: 32,
                borderRadius: 'var(--radius-md)',
                background: 'var(--bg-elevated)',
                display: 'inline-flex',
                alignItems: 'center',
                justifyContent: 'center',
                flexShrink: 0,
              }}
            >
              <Gamepad2 size={16} strokeWidth={1.75} />
            </span>
            <p style={{ ...bodyText, color: 'var(--text-muted-off)' }}>{t('game.text')}</p>
          </div>
        </Section>

        {/* 09 country */}
        <Section id="country" index={9} title={t('country.title')}>
          <div className="reveal" style={card}>
            <Bullets items={arr<string>('country.points')} icon={<Globe2 size={14} strokeWidth={1.75} />} />
          </div>
        </Section>

        {/* 10 troubleshooting */}
        <Section id="trouble" index={10} title={t('trouble.title')} lead={t('trouble.lead')}>
          <ol style={{ listStyle: 'none', margin: 0, padding: 0, position: 'relative' }}>
            <span
              aria-hidden="true"
              style={{
                position: 'absolute',
                left: 13,
                top: 14,
                bottom: 14,
                width: 1,
                background: 'var(--border-default)',
              }}
            />
            {trouble.map((s, i) => (
              <li
                key={i}
                className="reveal"
                style={{ display: 'flex', gap: 14, padding: '8px 0', position: 'relative', ['--reveal-i' as string]: i } as React.CSSProperties}
              >
                <span
                  style={{
                    width: 27,
                    height: 27,
                    borderRadius: '50%',
                    background: i === 0 ? 'var(--accent)' : 'var(--bg-elevated)',
                    color: i === 0 ? 'var(--accent-fg)' : 'var(--text-secondary)',
                    display: 'inline-flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    fontFamily: 'var(--font-mono)',
                    fontSize: 11.5,
                    flexShrink: 0,
                    zIndex: 1,
                  }}
                >
                  {i + 1}
                </span>
                <div style={{ paddingTop: 3 }}>
                  <strong style={{ fontSize: 13.5, fontWeight: 600 }}>{s.title}</strong>
                  <p style={{ ...bodyText, marginTop: 3 }}>{s.text}</p>
                </div>
              </li>
            ))}
          </ol>
        </Section>

        {/* 11 faq */}
        <Section id="faq" index={11} title={t('faq.title')}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            {faq.map((item, i) => {
              const open = openFaq === i;
              return (
                <div key={i} className="reveal" style={{ ...card, padding: 0, ['--reveal-i' as string]: i } as React.CSSProperties}>
                  <button
                    type="button"
                    aria-expanded={open}
                    onClick={() => setOpenFaq(open ? null : i)}
                    style={{
                      width: '100%',
                      display: 'flex',
                      alignItems: 'center',
                      gap: 10,
                      padding: '13px 14px',
                      textAlign: 'left',
                      fontSize: 13.5,
                      fontWeight: 500,
                    }}
                  >
                    <ChevronRight size={15} strokeWidth={1.75} className={`chevron${open ? ' open' : ''}`} style={{ color: 'var(--text-tertiary)' }} />
                    {item.q}
                  </button>
                  <div className={`accordion-body${open ? ' open' : ''}`}>
                    <div>
                      <p style={{ ...bodyText, padding: '0 14px 14px 39px' }}>{item.a}</p>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </Section>

        {/* 12 privacy */}
        <Section id="privacy" index={12} title={t('privacy.title')}>
          <div className="reveal" style={card}>
            <Bullets items={arr<string>('privacy.points')} icon={<Lock size={14} strokeWidth={1.75} />} />
          </div>
        </Section>

        {/* 13 keyboard */}
        <Section id="keys" index={13} title={t('keys.title')}>
          <div className="reveal" style={{ ...card, padding: '6px 14px' }}>
            {keys.map((k, i) => (
              <div
                key={i}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  padding: '10px 0',
                  borderTop: i ? '1px solid var(--border-subtle)' : 'none',
                }}
              >
                <span style={{ ...bodyText, color: 'var(--text-muted-off)' }}>{k.text}</span>
                <span style={{ display: 'inline-flex', gap: 4, alignItems: 'center' }}>
                  {k.keys.map((key, j) => (
                    <React.Fragment key={j}>
                      {j > 0 && <span style={{ color: 'var(--text-tertiary)', fontSize: 11 }}>+</span>}
                      <Kbd>{key}</Kbd>
                    </React.Fragment>
                  ))}
                </span>
              </div>
            ))}
          </div>
        </Section>

        {/* footer CTA */}
        <div className="reveal" style={{ ...card, marginTop: 40, padding: 0, minHeight: 150 }}>
          <div style={{ position: 'absolute', inset: 0, opacity: 0.7 }}>
            <AsciiField scene={scenes.flow} palette={['#2A2E35']} fontSize={10} lineHeight={1.3} />
          </div>
          <div style={{ position: 'relative', padding: '22px 22px 20px' }}>
            <h3 style={{ margin: 0, fontSize: 17, fontWeight: 600 }}>{t('footer.title')}</h3>
            <p style={{ ...bodyText, marginTop: 6, maxWidth: 460 }}>{t('footer.text')}</p>
            <div style={{ display: 'flex', gap: 8, marginTop: 16 }}>
              {onRescan && (
                <button
                  type="button"
                  className="press"
                  onClick={onRescan}
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: 7,
                    height: 34,
                    padding: '0 14px',
                    borderRadius: 'var(--radius-md)',
                    background: 'var(--accent)',
                    color: 'var(--accent-fg)',
                    fontWeight: 600,
                    fontSize: 13,
                  }}
                >
                  <RefreshCw size={14} strokeWidth={2} /> {t('footer.rescan')}
                </button>
              )}
              {onExportDiagnostics && (
                <button
                  type="button"
                  className="press"
                  onClick={() => void onExportDiagnostics()}
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: 7,
                    height: 34,
                    padding: '0 14px',
                    borderRadius: 'var(--radius-md)',
                    background: 'var(--bg-elevated)',
                    color: 'var(--text-primary)',
                    fontWeight: 500,
                    fontSize: 13,
                  }}
                >
                  <Download size={14} strokeWidth={1.75} /> {t('footer.diagnostics')}
                </button>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default HelpScreen;

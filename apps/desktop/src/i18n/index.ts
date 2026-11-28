import i18n from 'i18next';
import { initReactI18next } from 'react-i18next';
import ru from '@locales/ru.json';
import en from '@locales/en.json';
import helpRu from '@locales/help.ru.json';
import helpEn from '@locales/help.en.json';

export function resolveInitialLanguage(override?: string): 'ru' | 'en' {
  if (override === 'ru' || override === 'en') return override;
  const navLang = typeof navigator !== 'undefined' ? navigator.language.toLowerCase() : 'en';
  return navLang.startsWith('ru') ? 'ru' : 'en';
}

i18n.use(initReactI18next).init({
  resources: {
    ru: { translation: ru, help: helpRu },
    en: { translation: en, help: helpEn },
  },
  lng: resolveInitialLanguage(),
  fallbackLng: 'en',
  interpolation: {
    escapeValue: false,
  },
});

export function formatRelativeTime(isoDate: string | null | undefined, lang: 'ru' | 'en'): string {
  if (!isoDate) return '';
  const diffSec = Math.round((new Date(isoDate).getTime() - Date.now()) / 1000);
  const abs = Math.abs(diffSec);
  const rtf = new Intl.RelativeTimeFormat(lang, { numeric: 'auto', style: 'short' });
  if (abs < 60) return rtf.format(diffSec, 'second');
  const diffMin = Math.round(diffSec / 60);
  if (Math.abs(diffMin) < 60) return rtf.format(diffMin, 'minute');
  const diffHr = Math.round(diffMin / 60);
  if (Math.abs(diffHr) < 24) return rtf.format(diffHr, 'hour');
  return rtf.format(Math.round(diffHr / 24), 'day');
}

export default i18n;

// Dev-only visual preview of the Help screen inside a 960×640 app frame (not bundled into the app).
import ReactDOM from 'react-dom/client';
import '@fontsource/inter/400.css';
import '@fontsource/inter/500.css';
import '@fontsource/inter/600.css';
import '@fontsource/inter/cyrillic-400.css';
import '@fontsource/inter/cyrillic-500.css';
import '@fontsource/inter/cyrillic-600.css';
import '@fontsource/jetbrains-mono/400.css';
import '@/styles/tokens.css';
import '@/styles/global.css';
import i18n from '@/i18n';
import helpRu from '@locales/help.ru.json';
import helpEn from '@locales/help.en.json';
import { HelpScreen } from '@/screens/HelpScreen';

i18n.addResourceBundle('ru', 'help', helpRu, true, true);
i18n.addResourceBundle('en', 'help', helpEn, true, true);
const lang = new URLSearchParams(location.search).get('lang') === 'en' ? 'en' : 'ru';
void i18n.changeLanguage(lang);

const scale = Number(new URLSearchParams(location.search).get('scale') || '1');

ReactDOM.createRoot(document.getElementById('root')!).render(
  <div style={{ display: 'flex', width: 960, height: 640, background: 'var(--bg-canvas)', overflow: 'hidden', transform: `scale(${scale})`, transformOrigin: '0 0' }}>
    <div style={{ width: 192, background: 'var(--bg-sidebar)', borderRight: '1px solid var(--border-subtle)' }} />
    <div style={{ flex: 1, minWidth: 0 }}>
      <HelpScreen onRescan={() => {}} onExportDiagnostics={() => {}} />
    </div>
  </div>,
);

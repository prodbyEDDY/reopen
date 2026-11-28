import React from 'react';
import ReactDOM from 'react-dom/client';
import '@fontsource/inter/400.css';
import '@fontsource/inter/500.css';
import '@fontsource/inter/600.css';
import '@fontsource/inter/cyrillic-400.css';
import '@fontsource/inter/cyrillic-500.css';
import '@fontsource/inter/cyrillic-600.css';
import '@fontsource/jetbrains-mono/400.css';
import '@fontsource/jetbrains-mono/500.css';
import '@fontsource/jetbrains-mono/600.css';
import './styles/tokens.css';
import './styles/global.css';
import './styles/motion.css';
import './i18n';
import { App } from './App';
import { useAppStore, CatalogService } from './store/useAppStore';
import catalogData from '@catalogs/services.json';

// Hydrate built-in signed catalog immediately on startup (Section 6.7 fallback)
const parsedCatalog = catalogData as unknown as { services?: CatalogService[] };
if (Array.isArray(parsedCatalog.services)) {
  useAppStore.getState().setCatalog(parsedCatalog.services);
}

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);

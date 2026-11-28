# Reopen — Design-to-Code Handoff (`zapret.pen`)

Источник: `file:///C:/Users/PC/.pencil/documents/7aabeee7-d393-4552-bef4-5dc112af7cc8/zapret.pen`
Экспорт всех 24 фреймов (scale 2x PNG): `docs/design/*.png`

## 1. Индекс фреймов

| Фрейм | Node ID | Размер | PNG |
|---|---|---|---|
| 00 — Компоненты и токены | `M9os5e` | 1040×252 | `docs/design/M9os5e.png` |
| 01 — Главный (Выключено) | `JU9pE` | 960×640 | `docs/design/JU9pE.png` |
| 02 — Главный (Обход вкл, VPN выкл) | `vrCxQ` | 960×640 | `docs/design/vrCxQ.png` |
| 02b — Главный (Обход + VPN) | `O6QX6B` | 960×640 | `docs/design/O6QX6B.png` |
| 03 — Мини-окно из трея | `JC7I5` | 360×480 | `docs/design/JC7I5.png` |
| 04 — Скан (В процессе) | `dDz45` | 960×640 | `docs/design/dDz45.png` |
| 05 — Скан (Готово) | `sgVi6` | 960×640 | `docs/design/sgVi6.png` |
| 06 — Сервисы | `am6T7` | 960×640 | `docs/design/am6T7.png` |
| 07 — Настройки | `PLZ0U` | 960×640 | `docs/design/PLZ0U.png` |
| 08 — VPN | `hRWoX` | 960×640 | `docs/design/hRWoX.png` |
| 08b — VPN (Пустое состояние) | `ZqNb9` | 960×640 | `docs/design/ZqNb9.png` |
| 09 — Первый запуск (VN · VNPT) | `m02SQe` | 960×640 | `docs/design/m02SQe.png` |
| 10 — Главный (Новая сеть + Обновление) | `KZ9KA` | 960×640 | `docs/design/KZ9KA.png` |
| 11 — Главный (Игровой режим · Пауза) | `C0qgjs` | 960×640 | `docs/design/C0qgjs.png` |
| 12 — Режим белых списков | `x4GuC` | 960×640 | `docs/design/x4GuC.png` |
| 13 — Конфликт (WARP / VPN) | `TuVNa` | 960×640 | `docs/design/TuVNa.png` |
| 14 — Нет интернета | `nR3xn` | 960×640 | `docs/design/nR3xn.png` |
| 15 — Служба не отвечает | `Gdgz1` | 960×640 | `docs/design/Gdgz1.png` |
| 16 — Файлы удалены антивирусом | `XXHKt` | 960×640 | `docs/design/XXHKt.png` |
| 17 — Сервисы (Большой каталог 60+) | `rMqYO` | 960×640 | `docs/design/rMqYO.png` |
| 18 — VPN (Ошибка Happ и истёкшая подписка) | `zpsJe` | 960×640 | `docs/design/zpsJe.png` |
| 19 — EN: 01 Main (Off) | `hznBr` | 960×640 | `docs/design/hznBr.png` |
| 20 — EN: 05 Scan Done | `n7URh` | 960×640 | `docs/design/n7URh.png` |
| 21 — EN: 08 VPN | `S5cMj` | 960×640 | `docs/design/S5cMj.png` |

## 2. Токены (1:1 → `apps/desktop/src/styles/tokens.css`)

```css
:root {
  --bg-canvas: #08090A;
  --bg-sidebar: #0C0D0F;
  --bg-surface: #121316;
  --bg-elevated: #16171A;
  --bg-hover: #1E2025;
  --border-subtle: rgba(255, 255, 255, 0.06);
  --border-default: rgba(255, 255, 255, 0.08);
  --border-strong: rgba(255, 255, 255, 0.13);
  --text-primary: #F7F8F8;
  --text-secondary: #8A8F98;
  --text-tertiary: #5B6069;
  --accent: #F7F8F8;
  --accent-fg: #08090A;
  --accent-soft: rgba(255, 255, 255, 0.08);
  --accent-active-bg: rgba(255, 255, 255, 0.07);
  --power-on-bg: #2EA043;
  --status-ok: #46A758;
  --status-ok-bg: rgba(70, 167, 88, 0.08);
  --status-ok-border: rgba(70, 167, 88, 0.32);
  --status-err: #D95353;
  --status-err-bg: rgba(217, 83, 83, 0.08);
  --status-err-border: rgba(217, 83, 83, 0.24);
  --status-idle: #52565E;
  --badge-ok-bg: rgba(63, 185, 80, 0.14);
  --badge-ok-text: #56D364;
  --badge-scan-bg: rgba(255, 255, 255, 0.09);
  --badge-scan-text: #E8EAEF;
  --badge-err-bg: rgba(248, 81, 73, 0.14);
  --badge-err-text: #FF7B72;
  --badge-idle-bg: rgba(255, 255, 255, 0.05);
  --badge-idle-text: #8A8F98;
  --badge-vpn-bg: rgba(210, 153, 34, 0.14);
  --badge-vpn-text: #E3B341;
  --danger-zone-bg: rgba(248, 81, 73, 0.08);
  --danger-btn-bg: rgba(248, 81, 73, 0.16);
  --font-sans: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
  --font-mono: 'JetBrains Mono', ui-monospace, SFMono-Regular, monospace;
  --radius-sm: 6px;
  --radius-md: 8px;
  --radius-lg: 10px;
  --radius-window: 12px;
}
```

## 3. Компоненты и законы вёрстки

- **Без точек статуса**: все статусы — компонент `StatusBadge` (`ok | scan | err | idle | vpn`).
- **Минимум обводок**: 1px рамки только у полей ввода, бокового разделителя сайдбара, футера и внешней кромки окна. Списки и карточки разделяются разницей заливок (`#08090A` / `#121316` / `#16171A`) и `2px` просветом фона.
- **Прямоугольная система**:
  - Главный экран (`01`, `02`, `02b`): верхняя панель `688px` разделена на `Obhod Hero Panel` (`448×276`, квадратная кнопка `124×124`, `radius: 14`, ASCII-дизеринг на `<canvas>`) + `VPN Panel` (`228×276`, прямоугольная кнопка `44px`); ниже — масштабируемая секция «Сервисы» `3×N` (`688px`).
  - Скан (`04`): полновысотная зелёная заливка (`#2EA043`, `76px`) с инверсией ASCII-символов поверх заливки (`#0416086E`) и ярким фронтом (`#FFFFFFB8`).
  - Трей (`03`, `360×480`): компактная карточка Обхода с квадратной кнопкой `88×88`, строка VPN с кнопкой `Выкл`/`Вкл` и сетка 3×2.
  - Белый + зелёный акцент: фиолетовый цвет полностью исключён.

export type ThemePresetId =
  | 'auto'
  | 'pitcher-dark'
  | 'pitcher-light'
  | 'dracula'
  | 'nord'
  | 'solarized'
  | 'custom';

export interface ThemePalette {
  bg: string;
  surface: string;
  text: string;
  accent: string;
  warn: string;
  danger: string;
}

export interface DashboardSettings {
  theme: ThemePresetId;
  customColors: ThemePalette;
  refreshIntervalSec: number; // 0 = off
  defaultWindowSec: number;
  defaultPageSize: number;
  compactTables: boolean;
  use24HourTime: boolean;
}

export const THEME_PRESETS: Record<Exclude<ThemePresetId, 'auto' | 'custom'>, { label: string; palette: ThemePalette }> = {
  'pitcher-dark': {
    label: 'Pitcher Dark',
    palette: {
      bg: '#0e1416',
      surface: '#151d20',
      text: '#e6eeed',
      accent: '#34c799',
      warn: '#d99b38',
      danger: '#e05a5a',
    },
  },
  'pitcher-light': {
    label: 'Pitcher Light',
    palette: {
      bg: '#f3f6f5',
      surface: '#ffffff',
      text: '#142124',
      accent: '#148f6b',
      warn: '#c78318',
      danger: '#c73c3c',
    },
  },
  dracula: {
    label: 'Dracula',
    palette: {
      bg: '#1e1f29',
      surface: '#282a36',
      text: '#f8f8f2',
      accent: '#bd93f9',
      warn: '#f1fa8c',
      danger: '#ff5555',
    },
  },
  nord: {
    label: 'Nord',
    palette: {
      bg: '#242933',
      surface: '#2e3440',
      text: '#eceff4',
      accent: '#88c0d0',
      warn: '#ebcb8b',
      danger: '#bf616a',
    },
  },
  solarized: {
    label: 'Solarized Dark',
    palette: {
      bg: '#00212b',
      surface: '#073642',
      text: '#93a1a1',
      accent: '#2aa198',
      warn: '#b58900',
      danger: '#dc322f',
    },
  },
};

export const DEFAULT_SETTINGS: DashboardSettings = {
  theme: 'auto',
  customColors: { ...THEME_PRESETS['pitcher-dark'].palette },
  refreshIntervalSec: 15,
  defaultWindowSec: 600,
  defaultPageSize: 10,
  compactTables: false,
  use24HourTime: false,
};

const STORAGE_KEY = 'sarr-dashboard-settings';

export function loadSettings(): DashboardSettings {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return { ...DEFAULT_SETTINGS, customColors: { ...DEFAULT_SETTINGS.customColors } };
    const parsed = JSON.parse(raw) as Partial<DashboardSettings>;
    return {
      ...DEFAULT_SETTINGS,
      ...parsed,
      customColors: {
        ...DEFAULT_SETTINGS.customColors,
        ...(parsed.customColors ?? {}),
      },
    };
  } catch {
    return { ...DEFAULT_SETTINGS, customColors: { ...DEFAULT_SETTINGS.customColors } };
  }
}

export function saveSettings(settings: DashboardSettings): void {
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(settings));
  } catch {
    // Ignore storage quota errors
  }
}

export function resolveActivePalette(settings: DashboardSettings): ThemePalette {
  if (settings.theme === 'custom') {
    return settings.customColors;
  }
  if (settings.theme === 'auto') {
    const prefersLight = window.matchMedia?.('(prefers-color-scheme: light)').matches ?? false;
    return THEME_PRESETS[prefersLight ? 'pitcher-light' : 'pitcher-dark'].palette;
  }
  return (THEME_PRESETS[settings.theme] ?? THEME_PRESETS['pitcher-dark']).palette;
}

function contrastInk(hex: string): string {
  const clean = hex.replace('#', '');
  if (clean.length !== 6) return '#ffffff';
  const r = parseInt(clean.slice(0, 2), 16) / 255;
  const g = parseInt(clean.slice(2, 4), 16) / 255;
  const b = parseInt(clean.slice(4, 6), 16) / 255;
  const lum = 0.2126 * r + 0.7152 * g + 0.0722 * b;
  return lum > 0.56 ? '#0c1517' : '#ffffff';
}

function buildFaviconDataUrl(accent: string): string {
  const c = encodeURIComponent(accent);
  return (
    `data:image/svg+xml,%3Csvg viewBox='12 4 104 122' fill='none' xmlns='http://www.w3.org/2000/svg'%3E` +
    `%3Cpath d='M64 10L19 26V62C19 92 39 110 64 120Z' fill='${c}' fill-opacity='.24'/%3E` +
    `%3Cpath d='M64 10L109 26V62C109 92 89 110 64 120Z' fill='${c}' fill-opacity='.09'/%3E` +
    `%3Cpath d='M64 10L109 26V62C109 92 89 110 64 120C39 110 19 92 19 62V26Z' stroke='${c}' stroke-width='6.5' stroke-linejoin='round'/%3E` +
    `%3Cg transform='translate(24 24) scale(.625)'%3E` +
    `%3Cpath d='M100 31C91 16 73 11 53 15 33 19 22 33 25 49 28 61 41 68 63 72L79 75C73 65 61 60 45 56 39 54 38 46 42 40 47 32 60 28 74 31 84 33 93 35 100 31Z' fill='${c}'/%3E` +
    `%3Cpath d='M28 97C37 112 55 117 75 113 95 109 106 95 103 79 100 67 87 60 65 56L49 53C55 63 67 68 83 72 89 74 90 82 86 88 81 96 68 100 54 97 44 95 35 93 28 97Z' fill='${c}' fill-opacity='.64'/%3E` +
    `%3C/g%3E%3C/svg%3E`
  );
}

export function applyThemePalette(palette: ThemePalette, compactTables: boolean): void {
  const root = document.documentElement;
  root.style.setProperty('--bg', palette.bg);
  root.style.setProperty('--surface', palette.surface);
  root.style.setProperty('--text', palette.text);
  root.style.setProperty('--accent', palette.accent);
  root.style.setProperty('--warn', palette.warn);
  root.style.setProperty('--danger', palette.danger);
  root.style.setProperty('--accent-ink', contrastInk(palette.accent));
  root.style.setProperty('--warn-ink', contrastInk(palette.warn));
  root.style.setProperty('--danger-ink', contrastInk(palette.danger));
  root.dataset.density = compactTables ? 'compact' : 'default';

  const favicon = document.getElementById('favicon') as HTMLLinkElement | null;
  if (favicon) {
    favicon.href = buildFaviconDataUrl(palette.accent);
  }
}

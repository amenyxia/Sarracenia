import { useEffect } from 'preact/hooks';
import {
  DEFAULT_SETTINGS,
  DashboardSettings,
  THEME_PRESETS,
  ThemePalette,
  ThemePresetId,
  resolveActivePalette,
} from '../settings';
import { CloseIcon } from './Icons';

interface SettingsModalProps {
  open: boolean;
  settings: DashboardSettings;
  onChange: (next: DashboardSettings) => void;
  onClose: () => void;
}

const COLOR_FIELDS: Array<{ key: keyof ThemePalette; label: string }> = [
  { key: 'bg', label: 'Background' },
  { key: 'surface', label: 'Surface' },
  { key: 'text', label: 'Text' },
  { key: 'accent', label: 'Accent' },
  { key: 'warn', label: 'Warning' },
  { key: 'danger', label: 'Danger' },
];

const REFRESH_OPTIONS = [
  { label: 'Off', value: 0 },
  { label: '5s', value: 5 },
  { label: '15s', value: 15 },
  { label: '30s', value: 30 },
  { label: '60s', value: 60 },
];

const WINDOW_OPTIONS = [
  { label: '10m', value: 600 },
  { label: '1h', value: 3600 },
  { label: '24h', value: 86400 },
];

const PAGE_SIZE_OPTIONS = [10, 25, 50, 100];

export function SettingsModal({ open, settings, onChange, onClose }: SettingsModalProps) {
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  const activePalette = resolveActivePalette(settings);

  const selectPreset = (preset: ThemePresetId) => {
    if (preset === 'custom') {
      onChange({
        ...settings,
        theme: 'custom',
        customColors: { ...activePalette },
      });
      return;
    }
    onChange({ ...settings, theme: preset });
  };

  const updateCustomColor = (key: keyof ThemePalette, value: string) => {
    onChange({
      ...settings,
      theme: 'custom',
      customColors: {
        ...activePalette,
        [key]: value,
      },
    });
  };

  return (
    <div class="modal-backdrop" onClick={onClose} role="dialog" aria-modal="true" aria-labelledby="settings-title">
      <div class="modal-panel" onClick={(e) => e.stopPropagation()}>
        <div class="panel-header">
          <h2 id="settings-title">Dashboard settings</h2>
          <button
            type="button"
            class="btn btn-ghost btn-icon-only"
            onClick={onClose}
            aria-label="Close settings"
          >
            <CloseIcon />
          </button>
        </div>

        <div class="panel-body stack-lg modal-body">
          <div class="stack-sm">
            <span class="field-label">Theme preset</span>
            <div class="preset-grid">
              <button
                type="button"
                class={`preset-chip ${settings.theme === 'auto' ? 'active' : ''}`}
                onClick={() => selectPreset('auto')}
              >
                <span class="preset-swatch preset-swatch-auto" />
                <span>Auto (System)</span>
              </button>

              {Object.entries(THEME_PRESETS).map(([id, item]) => (
                <button
                  key={id}
                  type="button"
                  class={`preset-chip ${settings.theme === id ? 'active' : ''}`}
                  onClick={() => selectPreset(id as ThemePresetId)}
                >
                  <span
                    class="preset-swatch"
                    style={{
                      background: `linear-gradient(135deg, ${item.palette.bg} 45%, ${item.palette.accent} 45%)`,
                    }}
                  />
                  <span>{item.label}</span>
                </button>
              ))}

              <button
                type="button"
                class={`preset-chip ${settings.theme === 'custom' ? 'active' : ''}`}
                onClick={() => selectPreset('custom')}
              >
                <span
                  class="preset-swatch"
                  style={{
                    background: `linear-gradient(135deg, ${activePalette.bg} 45%, ${activePalette.accent} 45%)`,
                  }}
                />
                <span>Custom</span>
              </button>
            </div>
          </div>

          <div class="stack-sm">
            <div class="btn-row spread">
              <span class="field-label">Colors (derived automatically)</span>
              {settings.theme === 'custom' && (
                <button
                  type="button"
                  class="link-btn"
                  onClick={() =>
                    onChange({
                      ...settings,
                      theme: 'auto',
                      customColors: { ...DEFAULT_SETTINGS.customColors },
                    })
                  }
                >
                  Reset
                </button>
              )}
            </div>
            <div class="color-picker-grid">
              {COLOR_FIELDS.map(({ key, label }) => (
                <label key={key} class="color-picker-item">
                  <input
                    type="color"
                    value={activePalette[key]}
                    onInput={(e) =>
                      updateCustomColor(key, (e.currentTarget as HTMLInputElement).value)
                    }
                  />
                  <span class="color-picker-meta">
                    <span>{label}</span>
                    <span class="mono text-sm muted">{activePalette[key]}</span>
                  </span>
                </label>
              ))}
            </div>
          </div>

          <hr class="section-divider" />

          <div class="settings-row-grid">
            <div class="field">
              <label for="setting-refresh">Stats auto-refresh</label>
              <select
                id="setting-refresh"
                value={settings.refreshIntervalSec}
                onChange={(e) =>
                  onChange({
                    ...settings,
                    refreshIntervalSec: parseInt((e.currentTarget as HTMLSelectElement).value, 10),
                  })
                }
              >
                {REFRESH_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            <div class="field">
              <label for="setting-window">Default active window</label>
              <select
                id="setting-window"
                value={settings.defaultWindowSec}
                onChange={(e) =>
                  onChange({
                    ...settings,
                    defaultWindowSec: parseInt((e.currentTarget as HTMLSelectElement).value, 10),
                  })
                }
              >
                {WINDOW_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            <div class="field">
              <label for="setting-page-size">Default rows per page</label>
              <select
                id="setting-page-size"
                value={settings.defaultPageSize}
                onChange={(e) =>
                  onChange({
                    ...settings,
                    defaultPageSize: parseInt((e.currentTarget as HTMLSelectElement).value, 10),
                  })
                }
              >
                {PAGE_SIZE_OPTIONS.map((n) => (
                  <option key={n} value={n}>
                    {n}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div class="stack-xs">
            <label class="checkbox-row">
              <span>Compact table rows</span>
              <input
                type="checkbox"
                checked={settings.compactTables}
                onChange={(e) =>
                  onChange({
                    ...settings,
                    compactTables: (e.currentTarget as HTMLInputElement).checked,
                  })
                }
              />
            </label>
            <label class="checkbox-row">
              <span>24-hour timestamps</span>
              <input
                type="checkbox"
                checked={settings.use24HourTime}
                onChange={(e) =>
                  onChange({
                    ...settings,
                    use24HourTime: (e.currentTarget as HTMLInputElement).checked,
                  })
                }
              />
            </label>
          </div>
        </div>

        <div class="table-footer">
          <button
            type="button"
            class="btn btn-ghost btn-sm"
            onClick={() =>
              onChange({
                ...DEFAULT_SETTINGS,
                customColors: { ...DEFAULT_SETTINGS.customColors },
              })
            }
          >
            Reset defaults
          </button>
          <button type="button" class="btn btn-primary btn-sm" onClick={onClose}>
            Done
          </button>
        </div>
      </div>
    </div>
  );
}

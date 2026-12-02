import { ComponentChildren } from 'preact';
import { useCallback, useEffect, useMemo, useRef, useState } from 'preact/hooks';
import { ApiClient } from '../api';
import { CloseIcon, GripIcon } from '../components/Icons';
import { AppConfig, JsonValue, ToastKind } from '../types';

interface ConfigPageProps {
  api: ApiClient;
  notify: (text: string, kind?: ToastKind) => void;
}

type ConfigTab = 'server' | 'tarpit' | 'stats_logs' | 'templates' | 'threat';

interface FieldMeta {
  label: string;
  unit?: string;
  options?: string[];
  wide?: boolean;
  placeholder?: string;
}

const FIELD_META: Record<string, FieldMeta> = {
  // Server
  server_addr: { label: 'Tarpit listen address' },
  api_addr: { label: 'API / Dashboard address' },
  log_level: { label: 'Log level', options: ['debug', 'info', 'warn', 'error'] },
  blacklist_status_code: { label: 'Blacklist HTTP status' },
  data_dir: { label: 'Data directory' },
  dashboard_path: { label: 'Dashboard directory' },
  markov_database_path: { label: 'Markov database', wide: true },
  auth_database_path: { label: 'Auth & access database', wide: true },
  stats_database_path: { label: 'Stats database', wide: true },
  trusted_proxies: { label: 'Trusted proxies', placeholder: 'e.g., 127.0.0.1/32 or 10.0.0.0/8' },
  enabled_templates: { label: 'Enabled templates', placeholder: 'e.g., page.tmpl.html' },

  // Tarpit
  enable_drip_feed: { label: 'Enable drip-feed', wide: true },
  min_initial_delay_ms: { label: 'Min initial delay', unit: 'ms' },
  max_initial_delay_ms: { label: 'Max initial delay', unit: 'ms' },
  min_drip_feed_delay_ms: { label: 'Min chunk delay', unit: 'ms' },
  max_drip_feed_delay_ms: { label: 'Max chunk delay', unit: 'ms' },
  min_drip_feed_chunks: { label: 'Min chunks' },
  max_drip_feed_chunks: { label: 'Max chunks' },

  // Stats
  sync_interval_sec: { label: 'DB sync interval', unit: 'sec' },
  forget_threshold: { label: 'Forget below hits' },
  forget_delay_hours: { label: 'Forget idle after', unit: 'hrs' },
  max_unique_ips: { label: 'Max unique IPs' },
  max_user_agent_bytes: { label: 'Max UA length', unit: 'B' },
  max_unique_user_agents: { label: 'Max unique UAs' },

  // Logs
  filename: { label: 'Log file path' },
  max_size: { label: 'Max file size', unit: 'MB' },
  max_age: { label: 'Retention age', unit: 'days' },
  max_backups: { label: 'Max backups' },
  local_time: { label: 'Use local time' },
  compression: { label: 'Backup compression', options: ['none', 'gzip', 'zstd'] },
  rotation_interval: { label: 'Rotation interval', unit: 'hrs' },
  backup_time_format: { label: 'Backup time layout' },
  append_time_after_ext: { label: 'Timestamp after ext' },
  file_mode: { label: 'File mode (dec)' },
  rotate_at_minutes: { label: 'Rotate at minutes', placeholder: 'e.g., 0 or 30' },
  rotate_at: { label: 'Rotate at clock times', placeholder: 'e.g., 00:00' },

  // Templates
  markov_enabled: { label: 'Enable Markov generation', wide: true },
  markov_separator: { label: 'Token separator' },
  markov_eoc: { label: 'End-of-chain marker' },
  markov_split_regex: { label: 'Token split regex', wide: true },
  markov_eoc_regex: { label: 'EOC detection regex', wide: true },
  markov_separator_exc_regex: { label: 'Separator exception regex', wide: true },
  markov_eoc_exc_regex: { label: 'EOC exception regex', wide: true },
  path_whitelist: { label: 'Safe path exclusions', placeholder: 'e.g., /robots.txt' },
  min_subpaths: { label: 'Min subpaths' },
  max_subpaths: { label: 'Max subpaths' },
  max_json_depth: { label: 'Max JSON depth' },
  max_nest_divs: { label: 'Max nested divs' },
  max_table_rows: { label: 'Max table rows' },
  max_table_cols: { label: 'Max table cols' },
  max_form_fields: { label: 'Max form fields' },
  max_style_rules: { label: 'Max CSS rules' },
  max_css_vars: { label: 'Max CSS vars' },
  max_svg_elements: { label: 'Max SVG elements' },
  max_js_content_size: { label: 'Max JS size', unit: 'B' },
  max_js_waste_cycles: { label: 'Max JS loops' },

  // Threat
  base_threat: { label: 'Base threat' },
  ip_hit_factor: { label: 'IP hit factor' },
  ua_hit_factor: { label: 'UA hit factor' },
  ip_hit_rate_factor: { label: 'IP rate factor' },
  ua_hit_rate_factor: { label: 'UA rate factor' },
  max_threat: { label: 'Max threat' },
  fallback_level: { label: 'Fallback stage' },
};

const TABS: Array<{ id: ConfigTab; label: string }> = [
  { id: 'server', label: 'Server' },
  { id: 'tarpit', label: 'Tarpit' },
  { id: 'stats_logs', label: 'Stats & logs' },
  { id: 'templates', label: 'Templates' },
  { id: 'threat', label: 'Threat' },
];

const SERVER_SUBSECTIONS = new Set(['tarpit_config', 'stats_config', 'logs_config']);
const MARKOV_KEYS = new Set([
  'markov_enabled',
  'markov_separator',
  'markov_eoc',
  'markov_split_regex',
  'markov_eoc_regex',
  'markov_separator_exc_regex',
  'markov_eoc_exc_regex',
  'path_whitelist',
]);

export function ConfigPage({ api, notify }: ConfigPageProps) {
  const [config, setConfig] = useState<AppConfig | null>(null);
  const [savedConfig, setSavedConfig] = useState<AppConfig | null>(null);
  const [activeTab, setActiveTab] = useState<ConfigTab>('server');
  const [rawMode, setRawMode] = useState(false);
  const [rawText, setRawText] = useState('');
  const [rawError, setRawError] = useState('');
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);

  const loadConfig = useCallback(async () => {
    setLoading(true);
    try {
      const cfg = await api.getConfig();
      const snapshot = JSON.parse(JSON.stringify(cfg)) as AppConfig;
      setConfig(cfg);
      setSavedConfig(snapshot);
      setRawText(JSON.stringify(cfg, null, 2));
      setRawError('');
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to load configuration', 'error');
    } finally {
      setLoading(false);
    }
  }, [api, notify]);

  useEffect(() => {
    void loadConfig();
  }, [loadConfig]);

  const savedJson = useMemo(
    () => (savedConfig ? JSON.stringify(savedConfig, null, 2) : ''),
    [savedConfig]
  );

  const isDirty = useMemo(() => {
    if (!savedConfig || !config) return false;
    if (rawMode) return rawText !== savedJson;
    return JSON.stringify(config, null, 2) !== savedJson;
  }, [savedConfig, config, rawMode, rawText, savedJson]);

  const dirtyTabs = useMemo(() => {
    const dirty = new Set<ConfigTab>();
    if (!config || !savedConfig) return dirty;
    const sc = config.server_config;
    const savedSc = savedConfig.server_config;

    const serverGeneral = Object.fromEntries(
      Object.entries(sc).filter(([k]) => !SERVER_SUBSECTIONS.has(k))
    );
    const savedServerGeneral = Object.fromEntries(
      Object.entries(savedSc).filter(([k]) => !SERVER_SUBSECTIONS.has(k))
    );
    if (JSON.stringify(serverGeneral) !== JSON.stringify(savedServerGeneral)) {
      dirty.add('server');
    }
    if (JSON.stringify(sc.tarpit_config) !== JSON.stringify(savedSc.tarpit_config)) {
      dirty.add('tarpit');
    }
    if (
      JSON.stringify(sc.stats_config) !== JSON.stringify(savedSc.stats_config) ||
      JSON.stringify(sc.logs_config) !== JSON.stringify(savedSc.logs_config)
    ) {
      dirty.add('stats_logs');
    }
    if (JSON.stringify(config.template_config) !== JSON.stringify(savedConfig.template_config)) {
      dirty.add('templates');
    }
    if (JSON.stringify(config.threat_config) !== JSON.stringify(savedConfig.threat_config)) {
      dirty.add('threat');
    }
    return dirty;
  }, [config, savedConfig]);

  const saveConfig = useCallback(
    async (nextConfig: AppConfig) => {
      setSaving(true);
      try {
        const updated = await api.updateConfig(nextConfig);
        const snapshot = JSON.parse(JSON.stringify(updated)) as AppConfig;
        setConfig(updated);
        setSavedConfig(snapshot);
        setRawText(JSON.stringify(updated, null, 2));
        setRawError('');
        notify('Configuration saved');
      } catch (err) {
        notify(err instanceof Error ? err.message : 'Failed to save configuration', 'error');
      } finally {
        setSaving(false);
      }
    },
    [api, notify]
  );

  const handleRevert = () => {
    if (!savedConfig) return;
    const restored = JSON.parse(JSON.stringify(savedConfig)) as AppConfig;
    setConfig(restored);
    setRawText(JSON.stringify(restored, null, 2));
    setRawError('');
  };

  const handleToggleMode = () => {
    if (!rawMode) {
      if (config) {
        setRawText(JSON.stringify(config, null, 2));
        setRawError('');
      }
      setRawMode(true);
      return;
    }

    try {
      const parsed = JSON.parse(rawText) as AppConfig;
      setConfig(parsed);
      setRawError('');
      setRawMode(false);
    } catch (err) {
      setRawError(err instanceof Error ? err.message : 'Invalid JSON');
      notify('Fix JSON syntax errors before switching to visual editor', 'error');
    }
  };

  const handleSave = useCallback(
    async (e?: Event) => {
      e?.preventDefault();
      if (!isDirty) return;
      if (rawMode) {
        try {
          const parsed = JSON.parse(rawText) as AppConfig;
          setRawError('');
          await saveConfig(parsed);
        } catch (err) {
          setRawError(err instanceof Error ? err.message : 'Invalid JSON');
          notify('Invalid JSON configuration', 'error');
        }
      } else if (config) {
        await saveConfig(config);
      }
    },
    [isDirty, rawMode, rawText, config, saveConfig, notify]
  );

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
        e.preventDefault();
        void handleSave();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [handleSave]);

  if (loading || !config) {
    return <p class="muted text-sm">Loading configuration...</p>;
  }

  const updateServer = (patch: Record<string, JsonValue>) =>
    setConfig({ ...config, server_config: { ...config.server_config, ...patch } });

  const updateServerSub = (subKey: string, nextSub: Record<string, JsonValue>) =>
    setConfig({
      ...config,
      server_config: { ...config.server_config, [subKey]: nextSub },
    });

  const tarpitCfg = asObject(config.server_config.tarpit_config);
  const statsCfg = asObject(config.server_config.stats_config);
  const logsCfg = asObject(config.server_config.logs_config);
  const templateCfg = config.template_config;
  const threatCfg = config.threat_config;

  const filterLower = filter.trim().toLowerCase();
  const isSearching = !rawMode && filterLower !== '';

  const serverGeneralEntries = Object.entries(config.server_config).filter(
    ([k]) => !SERVER_SUBSECTIONS.has(k)
  );
  const serverGeneralObj = Object.fromEntries(serverGeneralEntries);

  return (
    <div class="page-stack">
      <div class="page-toolbar">
        <div class="toolbar-meta">
          <p class="muted text-sm">
            Saved directly to <code class="mono">config.json</code>. Some changes require a server restart.
          </p>
          {isDirty && <span class="status-pill status-pill-warn">Unsaved changes</span>}
        </div>
        <div class="toolbar-actions">
          {!rawMode && (
            <input
              type="search"
              class="table-search"
              placeholder="Search all settings..."
              value={filter}
              onInput={(e) => setFilter((e.currentTarget as HTMLInputElement).value)}
            />
          )}
          <button type="button" class="btn btn-secondary" onClick={handleToggleMode}>
            {rawMode ? 'Visual editor' : 'Raw JSON'}
          </button>
          {isDirty && (
            <button type="button" class="btn btn-ghost" onClick={handleRevert}>
              Revert
            </button>
          )}
          <button
            type="button"
            class="btn btn-primary"
            disabled={saving || !isDirty || (rawMode && rawError !== '')}
            onClick={() => handleSave()}
          >
            {saving ? 'Saving...' : 'Save changes'}
          </button>
        </div>
      </div>

      {rawMode ? (
        <div class="stack-sm">
          <textarea
            class={`code-area ${rawError ? 'input-invalid' : ''}`}
            rows={28}
            value={rawText}
            onInput={(e) => {
              const text = (e.currentTarget as HTMLTextAreaElement).value;
              setRawText(text);
              try {
                JSON.parse(text);
                setRawError('');
              } catch (err) {
                setRawError(err instanceof Error ? err.message : 'Invalid JSON');
              }
            }}
          />
          {rawError && <p class="form-error mono text-sm">{rawError}</p>}
        </div>
      ) : (
        <form class="stack-lg" onSubmit={handleSave}>
          {!isSearching && (
            <nav class="tab-bar" role="tablist" aria-label="Configuration sections">
              {TABS.map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={activeTab === tab.id}
                  class={`tab-btn ${activeTab === tab.id ? 'active' : ''}`}
                  onClick={() => setActiveTab(tab.id)}
                >
                  <span>{tab.label}</span>
                  {dirtyTabs.has(tab.id) && <span class="tab-dirty-dot" title="Unsaved changes" />}
                </button>
              ))}
            </nav>
          )}

          {isSearching ? (
            <GlobalSearchResults
              filter={filterLower}
              serverGeneral={serverGeneralObj}
              tarpit={tarpitCfg}
              stats={statsCfg}
              logs={logsCfg}
              templates={templateCfg}
              threat={threatCfg}
              onUpdateServer={(next) => updateServer(next)}
              onUpdateTarpit={(next) => updateServerSub('tarpit_config', next)}
              onUpdateStats={(next) => updateServerSub('stats_config', next)}
              onUpdateLogs={(next) => updateServerSub('logs_config', next)}
              onUpdateTemplates={(next) => setConfig({ ...config, template_config: next })}
              onUpdateThreat={(next) => setConfig({ ...config, threat_config: next })}
            />
          ) : (
            <>
              {activeTab === 'server' && (
                <ServerTab
                  value={serverGeneralObj}
                  onChange={(next) => updateServer(next)}
                />
              )}

              {activeTab === 'tarpit' && (
                <TarpitTab
                  value={tarpitCfg}
                  onChange={(next) => updateServerSub('tarpit_config', next)}
                />
              )}

              {activeTab === 'stats_logs' && (
                <StatsLogsTab
                  stats={statsCfg}
                  logs={logsCfg}
                  onChangeStats={(next) => updateServerSub('stats_config', next)}
                  onChangeLogs={(next) => updateServerSub('logs_config', next)}
                />
              )}

              {activeTab === 'templates' && (
                <TemplatesTab
                  value={templateCfg}
                  onChange={(next) => setConfig({ ...config, template_config: next })}
                />
              )}

              {activeTab === 'threat' && (
                <ThreatTab
                  value={threatCfg}
                  onChange={(next) => setConfig({ ...config, threat_config: next })}
                />
              )}
            </>
          )}
        </form>
      )}
    </div>
  );
}

/* --- Tab Views --- */

function ServerTab({
  value,
  onChange,
}: {
  value: Record<string, JsonValue>;
  onChange: (next: Record<string, JsonValue>) => void;
}) {
  const scalars: Array<[string, JsonValue]> = [];
  const lists: Array<[string, JsonValue[]]> = [];

  for (const [k, v] of Object.entries(value)) {
    if (Array.isArray(v)) {
      lists.push([k, v]);
    } else if (!isPlainObject(v)) {
      scalars.push([k, v]);
    }
  }

  return (
    <div class="stack-lg">
      <ConfigSection title="General & paths">
        <SettingGrid
          entries={scalars}
          columns={2}
          onChange={(k, v) => onChange({ ...value, [k]: v })}
        />
      </ConfigSection>

      {lists.length > 0 && (
        <ConfigSection title="Templates & proxies">
          <div class="two-col-grid">
            {lists.map(([k, arr]) => (
              <TagListField
                key={k}
                fieldKey={k}
                value={arr}
                onChange={(next) => onChange({ ...value, [k]: next })}
              />
            ))}
          </div>
        </ConfigSection>
      )}
    </div>
  );
}

function TarpitTab({
  value,
  onChange,
}: {
  value: Record<string, JsonValue>;
  onChange: (next: Record<string, JsonValue>) => void;
}) {
  const scalars = Object.entries(value).filter(
    ([k, v]) => k !== 'headers' && !isPlainObject(v) && !Array.isArray(v)
  );
  const headers = isPlainObject(value.headers)
    ? (value.headers as Record<string, string>)
    : {};

  return (
    <div class="stack-lg">
      <ConfigSection title="Timing & drip-feed">
        <SettingGrid
          entries={scalars}
          columns={2}
          onChange={(k, v) => onChange({ ...value, [k]: v })}
        />
      </ConfigSection>

      <ConfigSection title="Response headers">
        <HeadersTable
          value={headers}
          onChange={(next) => onChange({ ...value, headers: next })}
        />
      </ConfigSection>
    </div>
  );
}

function StatsLogsTab({
  stats,
  logs,
  onChangeStats,
  onChangeLogs,
}: {
  stats: Record<string, JsonValue>;
  logs: Record<string, JsonValue>;
  onChangeStats: (next: Record<string, JsonValue>) => void;
  onChangeLogs: (next: Record<string, JsonValue>) => void;
}) {
  const statsScalars = Object.entries(stats).filter(
    ([, v]) => !isPlainObject(v) && !Array.isArray(v)
  );
  const logScalars = Object.entries(logs).filter(
    ([, v]) => !isPlainObject(v) && !Array.isArray(v)
  );
  const logLists = Object.entries(logs).filter(([, v]) => Array.isArray(v)) as Array<
    [string, JsonValue[]]
  >;

  return (
    <div class="stack-lg">
      <ConfigSection title="Statistics & retention">
        <SettingGrid
          entries={statsScalars}
          columns={3}
          onChange={(k, v) => onChangeStats({ ...stats, [k]: v })}
        />
      </ConfigSection>

      <ConfigSection title="Log rotation">
        <SettingGrid
          entries={logScalars}
          columns={2}
          onChange={(k, v) => onChangeLogs({ ...logs, [k]: v })}
        />
        {logLists.length > 0 && (
          <div class="two-col-grid config-sublists">
            {logLists.map(([k, arr]) => (
              <TagListField
                key={k}
                fieldKey={k}
                value={arr}
                onChange={(next) => onChangeLogs({ ...logs, [k]: next })}
              />
            ))}
          </div>
        )}
      </ConfigSection>
    </div>
  );
}

function TemplatesTab({
  value,
  onChange,
}: {
  value: Record<string, JsonValue>;
  onChange: (next: Record<string, JsonValue>) => void;
}) {
  const markovScalars: Array<[string, JsonValue]> = [];
  const limitScalars: Array<[string, JsonValue]> = [];
  const listFields: Array<[string, JsonValue[]]> = [];

  for (const [k, v] of Object.entries(value)) {
    if (Array.isArray(v)) {
      listFields.push([k, v]);
    } else if (!isPlainObject(v)) {
      if (MARKOV_KEYS.has(k)) {
        markovScalars.push([k, v]);
      } else {
        limitScalars.push([k, v]);
      }
    }
  }

  return (
    <div class="stack-lg">
      <ConfigSection title="Generation limits">
        <SettingGrid
          entries={limitScalars}
          columns={3}
          onChange={(k, v) => onChange({ ...value, [k]: v })}
        />
      </ConfigSection>

      <ConfigSection title="Markov tokenizer & path exclusions">
        <SettingGrid
          entries={markovScalars}
          columns={2}
          onChange={(k, v) => onChange({ ...value, [k]: v })}
        />
        {listFields.length > 0 && (
          <div class="config-sublists">
            {listFields.map(([k, arr]) => (
              <TagListField
                key={k}
                fieldKey={k}
                value={arr}
                onChange={(next) => onChange({ ...value, [k]: next })}
              />
            ))}
          </div>
        )}
      </ConfigSection>
    </div>
  );
}

function ThreatTab({
  value,
  onChange,
}: {
  value: Record<string, JsonValue>;
  onChange: (next: Record<string, JsonValue>) => void;
}) {
  const scalars = Object.entries(value).filter(
    ([k, v]) => k !== 'stages' && !isPlainObject(v) && !Array.isArray(v)
  );
  const stages = Array.isArray(value.stages)
    ? (value.stages.filter((s) => isPlainObject(s)) as Array<Record<string, JsonValue>>)
    : [];

  return (
    <div class="stack-lg">
      <ConfigSection title="Scoring weights">
        <SettingGrid
          entries={scalars}
          columns={3}
          onChange={(k, v) => onChange({ ...value, [k]: v })}
        />
      </ConfigSection>

      <ConfigSection
        title="Threat stages"
        badge={stages.length}
        subtitle="Highest enabled stage whose threshold is reached applies. Auto-blacklist stages cut off matching clients immediately."
      >
        <StagesTable
          value={stages}
          onChange={(next) => onChange({ ...value, stages: next })}
        />
      </ConfigSection>
    </div>
  );
}

/* --- Cross-Tab Global Search --- */

function GlobalSearchResults({
  filter,
  serverGeneral,
  tarpit,
  stats,
  logs,
  templates,
  threat,
  onUpdateServer,
  onUpdateTarpit,
  onUpdateStats,
  onUpdateLogs,
  onUpdateTemplates,
  onUpdateThreat,
}: {
  filter: string;
  serverGeneral: Record<string, JsonValue>;
  tarpit: Record<string, JsonValue>;
  stats: Record<string, JsonValue>;
  logs: Record<string, JsonValue>;
  templates: Record<string, JsonValue>;
  threat: Record<string, JsonValue>;
  onUpdateServer: (next: Record<string, JsonValue>) => void;
  onUpdateTarpit: (next: Record<string, JsonValue>) => void;
  onUpdateStats: (next: Record<string, JsonValue>) => void;
  onUpdateLogs: (next: Record<string, JsonValue>) => void;
  onUpdateTemplates: (next: Record<string, JsonValue>) => void;
  onUpdateThreat: (next: Record<string, JsonValue>) => void;
}) {
  const sections: Array<{
    title: string;
    obj: Record<string, JsonValue>;
    onChange: (next: Record<string, JsonValue>) => void;
  }> = [
    { title: 'Server', obj: serverGeneral, onChange: onUpdateServer },
    { title: 'Tarpit', obj: tarpit, onChange: onUpdateTarpit },
    { title: 'Statistics', obj: stats, onChange: onUpdateStats },
    { title: 'Logging', obj: logs, onChange: onUpdateLogs },
    { title: 'Templates', obj: templates, onChange: onUpdateTemplates },
    { title: 'Threat assessment', obj: threat, onChange: onUpdateThreat },
  ];

  const matchedBlocks: ComponentChildren[] = [];

  for (const sec of sections) {
    const matchedScalars: Array<[string, JsonValue]> = [];
    const matchedLists: Array<[string, JsonValue[]]> = [];
    let matchHeaders = false;
    let matchStages = false;

    for (const [k, v] of Object.entries(sec.obj)) {
      if (k === 'headers' && isPlainObject(v)) {
        if (
          keyMatchesFilter(k, filter) ||
          Object.entries(v).some(
            ([hk, hv]) =>
              hk.toLowerCase().includes(filter) || String(hv).toLowerCase().includes(filter)
          )
        ) {
          matchHeaders = true;
        }
        continue;
      }
      if (k === 'stages' && Array.isArray(v)) {
        if (
          keyMatchesFilter(k, filter) ||
          'auto_blacklist_ip auto_blacklist_ua threshold stage'.includes(filter)
        ) {
          matchStages = true;
        }
        continue;
      }
      if (!keyMatchesFilter(k, filter)) continue;
      if (Array.isArray(v)) {
        matchedLists.push([k, v]);
      } else if (!isPlainObject(v)) {
        matchedScalars.push([k, v]);
      }
    }

    if (matchedScalars.length === 0 && matchedLists.length === 0 && !matchHeaders && !matchStages) {
      continue;
    }

    matchedBlocks.push(
      <ConfigSection key={sec.title} title={sec.title}>
        {matchedScalars.length > 0 && (
          <SettingGrid
            entries={matchedScalars}
            columns={2}
            onChange={(k, v) => sec.onChange({ ...sec.obj, [k]: v })}
          />
        )}
        {matchedLists.length > 0 && (
          <div class="two-col-grid config-sublists">
            {matchedLists.map(([k, arr]) => (
              <TagListField
                key={k}
                fieldKey={k}
                value={arr}
                onChange={(next) => sec.onChange({ ...sec.obj, [k]: next })}
              />
            ))}
          </div>
        )}
        {matchHeaders && isPlainObject(sec.obj.headers) && (
          <HeadersTable
            value={sec.obj.headers as Record<string, string>}
            onChange={(next) => sec.onChange({ ...sec.obj, headers: next })}
          />
        )}
        {matchStages && Array.isArray(sec.obj.stages) && (
          <StagesTable
            value={
              sec.obj.stages.filter((s) => isPlainObject(s)) as Array<Record<string, JsonValue>>
            }
            onChange={(next) => sec.onChange({ ...sec.obj, stages: next })}
          />
        )}
      </ConfigSection>
    );
  }

  if (matchedBlocks.length === 0) {
    return <p class="empty-note">No settings match "{filter}".</p>;
  }

  return <div class="stack-lg">{matchedBlocks}</div>;
}

/* --- Reusable Building Blocks --- */

function ConfigSection({
  title,
  badge,
  subtitle,
  children,
}: {
  title: string;
  badge?: number;
  subtitle?: string;
  children: ComponentChildren;
}) {
  return (
    <section class="config-section">
      <div class="config-section-head">
        <div class="table-title-group">
          <h2>{title}</h2>
          {badge !== undefined && <span class="count-badge mono">{badge}</span>}
        </div>
        {subtitle && <p class="muted text-sm">{subtitle}</p>}
      </div>
      <div class="config-section-body">{children}</div>
    </section>
  );
}

function SettingGrid({
  entries,
  columns,
  onChange,
}: {
  entries: Array<[string, JsonValue]>;
  columns: 2 | 3;
  onChange: (key: string, val: JsonValue) => void;
}) {
  return (
    <div class={`setting-grid setting-grid-${columns}`}>
      {entries.map(([key, val]) => {
        const meta = FIELD_META[key];
        const label = meta?.label ?? formatKeyName(key);
        const isWide = Boolean(meta?.wide);

        return (
          <div key={key} class={`setting-item ${isWide ? 'setting-wide' : ''}`}>
            <div class="setting-label-col">
              <label class="setting-label" for={`cfg-${key}`}>
                {label}
              </label>
              <span class="setting-key mono">{key}</span>
            </div>

            <div class="setting-control-col">
              {typeof val === 'boolean' ? (
                <label class="switch">
                  <input
                    id={`cfg-${key}`}
                    type="checkbox"
                    checked={val}
                    onChange={(e) =>
                      onChange(key, (e.currentTarget as HTMLInputElement).checked)
                    }
                  />
                  <span class="switch-track" />
                </label>
              ) : meta?.options ? (
                <select
                  id={`cfg-${key}`}
                  class="setting-input-sm"
                  value={String(val ?? '')}
                  onChange={(e) => onChange(key, (e.currentTarget as HTMLSelectElement).value)}
                >
                  {meta.options.map((opt) => (
                    <option key={opt} value={opt}>
                      {opt}
                    </option>
                  ))}
                </select>
              ) : typeof val === 'number' ? (
                <div class="input-with-unit">
                  <input
                    id={`cfg-${key}`}
                    type="number"
                    step="any"
                    class="mono setting-input-num"
                    value={val}
                    onInput={(e) => {
                      const num = parseFloat((e.currentTarget as HTMLInputElement).value);
                      onChange(key, Number.isNaN(num) ? 0 : num);
                    }}
                  />
                  {meta?.unit && <span class="input-unit mono">{meta.unit}</span>}
                </div>
              ) : (
                <input
                  id={`cfg-${key}`}
                  type="text"
                  class={`mono ${isWide ? 'setting-input-wide' : 'setting-input-md'}`}
                  value={val === null ? '' : String(val)}
                  onInput={(e) => onChange(key, (e.currentTarget as HTMLInputElement).value)}
                />
              )}
            </div>
          </div>
        );
      })}
    </div>
  );
}

function TagListField({
  fieldKey,
  value,
  onChange,
}: {
  fieldKey: string;
  value: JsonValue[];
  onChange: (next: JsonValue[]) => void;
}) {
  const [draft, setDraft] = useState('');
  const meta = FIELD_META[fieldKey];
  const isNumeric =
    fieldKey === 'rotate_at_minutes' ||
    (value.length > 0 && value.every((v) => typeof v === 'number'));

  const addDraft = () => {
    const trimmed = draft.trim();
    if (!trimmed) return;
    const item: JsonValue = isNumeric ? parseFloat(trimmed) || 0 : trimmed;
    onChange([...value, item]);
    setDraft('');
  };

  return (
    <div class="tag-field">
      <div class="tag-field-head">
        <span class="setting-label">{meta?.label ?? formatKeyName(fieldKey)}</span>
        <span class="setting-key mono">{fieldKey}</span>
      </div>

      <div class="tag-chips">
        {value.length === 0 ? (
          <span class="muted text-sm">None configured</span>
        ) : (
          value.map((item, idx) => (
            <span key={`${item}-${idx}`} class="tag-chip mono">
              <span>{String(item)}</span>
              <button
                type="button"
                class="tag-chip-remove"
                onClick={() => onChange(value.filter((_, i) => i !== idx))}
                aria-label={`Remove ${String(item)}`}
              >
                <CloseIcon />
              </button>
            </span>
          ))
        )}
      </div>

      <div class="inline-form">
        <input
          type={isNumeric ? 'number' : 'text'}
          class="mono"
          placeholder={meta?.placeholder ?? 'Add value...'}
          value={draft}
          onInput={(e) => setDraft((e.currentTarget as HTMLInputElement).value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') {
              e.preventDefault();
              addDraft();
            }
          }}
        />
        <button type="button" class="btn btn-secondary btn-sm" onClick={addDraft}>
          Add
        </button>
      </div>
    </div>
  );
}

function HeadersTable({
  value,
  onChange,
}: {
  value: Record<string, string>;
  onChange: (next: Record<string, string>) => void;
}) {
  const [entries, setEntries] = useState<Array<[string, string]>>(() => Object.entries(value));
  const lastCommittedRef = useRef<Record<string, string>>(value);

  useEffect(() => {
    if (value !== lastCommittedRef.current) {
      lastCommittedRef.current = value;
      setEntries(Object.entries(value));
    }
  }, [value]);

  const commit = (nextEntries: Array<[string, string]>) => {
    setEntries(nextEntries);
    const obj: Record<string, string> = {};
    for (const [k, v] of nextEntries) {
      if (k.trim()) obj[k.trim()] = v;
    }
    lastCommittedRef.current = obj;
    onChange(obj);
  };

  return (
    <div class="stack-sm">
      <div class="table-scroll">
        <table class="data-table compact-edit-table">
          <thead>
            <tr>
              <th style={{ width: '240px' }}>Header</th>
              <th>Value</th>
              <th style={{ width: '44px' }} />
            </tr>
          </thead>
          <tbody>
            {entries.length === 0 ? (
              <tr>
                <td colSpan={3} class="table-empty">
                  No custom headers configured.
                </td>
              </tr>
            ) : (
              entries.map(([k, v], idx) => (
                <tr key={idx}>
                  <td>
                    <input
                      type="text"
                      class="mono"
                      placeholder="Header-Name"
                      value={k}
                      onInput={(e) => {
                        const next = [...entries];
                        next[idx] = [(e.currentTarget as HTMLInputElement).value, v];
                        commit(next);
                      }}
                    />
                  </td>
                  <td>
                    <input
                      type="text"
                      class="mono"
                      placeholder="Header value"
                      value={v}
                      onInput={(e) => {
                        const next = [...entries];
                        next[idx] = [k, (e.currentTarget as HTMLInputElement).value];
                        commit(next);
                      }}
                    />
                  </td>
                  <td class="text-right">
                    <button
                      type="button"
                      class="btn btn-danger-ghost btn-icon-only"
                      onClick={() => commit(entries.filter((_, i) => i !== idx))}
                      title="Remove header"
                      aria-label="Remove header"
                    >
                      <CloseIcon />
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
      <div>
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          onClick={() => setEntries([...entries, ['', '']])}
        >
          Add header
        </button>
      </div>
    </div>
  );
}

function StagesTable({
  value,
  onChange,
}: {
  value: Array<Record<string, JsonValue>>;
  onChange: (next: Array<Record<string, JsonValue>>) => void;
}) {
  const [armedIdx, setArmedIdx] = useState<number | null>(null);
  const [dragIdx, setDragIdx] = useState<number | null>(null);
  const [overIdx, setOverIdx] = useState<number | null>(null);

  const updateStage = (idx: number, patch: Record<string, JsonValue>) => {
    onChange(value.map((st, i) => (i === idx ? { ...st, ...patch } : st)));
  };

  const moveStage = (from: number, to: number) => {
    if (from === to || from < 0 || to < 0 || from >= value.length || to >= value.length) {
      return;
    }
    const next = [...value];
    const [moved] = next.splice(from, 1);
    next.splice(to, 0, moved);
    onChange(next);
  };

  const addStage = () => {
    const last = value[value.length - 1];
    const lastThreshold = last && typeof last.threshold === 'number' ? last.threshold : -25;
    onChange([
      ...value,
      {
        enabled: false,
        threshold: Math.max(0, lastThreshold + 25),
        auto_blacklist_ip: false,
        auto_blacklist_ua: false,
      },
    ]);
  };

  const resetDrag = () => {
    setArmedIdx(null);
    setDragIdx(null);
    setOverIdx(null);
  };

  return (
    <div class="stack-sm">
      <div class="table-scroll">
        <table class="data-table compact-edit-table">
          <thead>
            <tr>
              <th style={{ width: '32px' }} aria-label="Reorder" />
              <th style={{ width: '96px' }}>Stage</th>
              <th style={{ width: '96px' }}>Enabled</th>
              <th>Threshold</th>
              <th class="text-right" style={{ width: '145px' }}>Auto-blacklist IP</th>
              <th class="text-right" style={{ width: '145px' }}>Auto-blacklist UA</th>
              <th style={{ width: '44px' }} />
            </tr>
          </thead>
          <tbody>
            {value.length === 0 ? (
              <tr>
                <td colSpan={7} class="table-empty">
                  No threat stages configured. Fallback level will always be used.
                </td>
              </tr>
            ) : (
              value.map((stage, idx) => {
                const enabled = Boolean(stage.enabled);
                const threshold = typeof stage.threshold === 'number' ? stage.threshold : 0;
                const autoIP = Boolean(stage.auto_blacklist_ip);
                const autoUA = Boolean(stage.auto_blacklist_ua);

                const isDragging = dragIdx === idx;
                const isOverAbove =
                  dragIdx !== null && overIdx === idx && dragIdx > idx;
                const isOverBelow =
                  dragIdx !== null && overIdx === idx && dragIdx < idx;

                const rowClasses = [
                  enabled ? '' : 'row-muted',
                  isDragging ? 'row-dragging' : '',
                  isOverAbove ? 'row-drop-above' : '',
                  isOverBelow ? 'row-drop-below' : '',
                ]
                  .filter(Boolean)
                  .join(' ');

                return (
                  <tr
                    key={idx}
                    class={rowClasses}
                    draggable={armedIdx === idx}
                    onDragStart={(e) => {
                      setDragIdx(idx);
                      if (e.dataTransfer) {
                        e.dataTransfer.effectAllowed = 'move';
                        e.dataTransfer.setData('text/plain', String(idx));
                      }
                    }}
                    onDragOver={(e) => {
                      if (dragIdx === null) return;
                      e.preventDefault();
                      if (e.dataTransfer) e.dataTransfer.dropEffect = 'move';
                      if (overIdx !== idx) setOverIdx(idx);
                    }}
                    onDrop={(e) => {
                      e.preventDefault();
                      if (dragIdx !== null && dragIdx !== idx) {
                        moveStage(dragIdx, idx);
                      }
                      resetDrag();
                    }}
                    onDragEnd={resetDrag}
                  >
                    <td class="drag-cell">
                      <button
                        type="button"
                        class="drag-handle"
                        title="Drag to reorder (or press Up/Down arrow)"
                        aria-label={`Reorder stage ${idx}`}
                        onPointerDown={() => setArmedIdx(idx)}
                        onPointerUp={() => setArmedIdx(null)}
                        onKeyDown={(e) => {
                          if (e.key === 'ArrowUp' && idx > 0) {
                            e.preventDefault();
                            moveStage(idx, idx - 1);
                          } else if (e.key === 'ArrowDown' && idx < value.length - 1) {
                            e.preventDefault();
                            moveStage(idx, idx + 1);
                          }
                        }}
                      >
                        <GripIcon />
                      </button>
                    </td>
                    <td class="mono stage-index">Stage {idx}</td>
                    <td>
                      <label class="switch">
                        <input
                          type="checkbox"
                          checked={enabled}
                          onChange={(e) =>
                            updateStage(idx, {
                              enabled: (e.currentTarget as HTMLInputElement).checked,
                            })
                          }
                        />
                        <span class="switch-track" />
                      </label>
                    </td>
                    <td>
                      <input
                        type="number"
                        step="any"
                        class="mono setting-input-num"
                        value={threshold}
                        onInput={(e) => {
                          const num = parseFloat((e.currentTarget as HTMLInputElement).value);
                          updateStage(idx, { threshold: Number.isNaN(num) ? 0 : num });
                        }}
                      />
                    </td>
                    <td class="text-right">
                      <label class="checkbox-label text-sm">
                        <input
                          type="checkbox"
                          checked={autoIP}
                          onChange={(e) =>
                            updateStage(idx, {
                              auto_blacklist_ip: (e.currentTarget as HTMLInputElement).checked,
                            })
                          }
                        />
                        <span>Block IP</span>
                      </label>
                    </td>
                    <td class="text-right">
                      <label class="checkbox-label text-sm">
                        <input
                          type="checkbox"
                          checked={autoUA}
                          onChange={(e) =>
                            updateStage(idx, {
                              auto_blacklist_ua: (e.currentTarget as HTMLInputElement).checked,
                            })
                          }
                        />
                        <span>Block UA</span>
                      </label>
                    </td>
                    <td class="text-right">
                      <button
                        type="button"
                        class="btn btn-danger-ghost btn-icon-only"
                        onClick={() => onChange(value.filter((_, i) => i !== idx))}
                        title={`Remove stage ${idx}`}
                        aria-label={`Remove stage ${idx}`}
                      >
                        <CloseIcon />
                      </button>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      <div>
        <button type="button" class="btn btn-secondary btn-sm" onClick={addStage}>
          Add stage
        </button>
      </div>
    </div>
  );
}

/* --- Helpers --- */

function isPlainObject(val: JsonValue | undefined): val is Record<string, JsonValue> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

function asObject(val: JsonValue | undefined): Record<string, JsonValue> {
  return isPlainObject(val) ? val : {};
}

function formatKeyName(key: string): string {
  return key
    .split('_')
    .map((part, idx) => (idx === 0 ? part.charAt(0).toUpperCase() + part.slice(1) : part))
    .join(' ');
}

function keyMatchesFilter(key: string, filter: string): boolean {
  if (key.toLowerCase().includes(filter)) return true;
  const meta = FIELD_META[key];
  return Boolean(meta && meta.label.toLowerCase().includes(filter));
}

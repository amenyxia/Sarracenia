import { useCallback, useEffect, useRef, useState } from 'preact/hooks';
import { ApiClient } from '../api';
import { ContextMenu, ContextMenuItem } from '../components/ContextMenu';
import {
  BanIcon,
  CheckIcon,
  CopyIcon,
  ExternalIcon,
  MoreIcon,
  RefreshIcon,
  SearchIcon,
  WhitelistNavIcon,
} from '../components/Icons';
import { DashboardSettings } from '../settings';
import {
  GlobalStatsSummary,
  IPStatEntry,
  SortDir,
  ToastKind,
  UAStatEntry,
  VersionInfo,
} from '../types';
import {
  copyToClipboard,
  formatCompactNumber,
  formatDateTime,
  formatHitRate,
  getRecencyInfo,
} from '../utils';

interface StatsPageProps {
  api: ApiClient;
  settings: DashboardSettings;
  canReadAccess: boolean;
  canWriteAccess: boolean;
  notify: (text: string, kind?: ToastKind) => void;
}

const ACTIVE_WINDOWS = [
  { label: '10m', seconds: 600 },
  { label: '1h', seconds: 3600 },
  { label: '24h', seconds: 86400 },
];

const PAGE_SIZES = [10, 25, 50, 100];

interface TableQueryState {
  sort: string;
  dir: SortDir;
  search: string;
  debouncedSearch: string;
  activeOnly: boolean;
  pageSize: number;
  page: number;
}

interface RowMenuState {
  x: number;
  y: number;
  kind: 'ip' | 'useragent';
  value: string;
}

export function StatsPage({
  api,
  settings,
  canReadAccess,
  canWriteAccess,
  notify,
}: StatsPageProps) {
  const [windowSec, setWindowSec] = useState(settings.defaultWindowSec);
  const [summary, setSummary] = useState<GlobalStatsSummary | null>(null);
  const [version, setVersion] = useState<VersionInfo | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [fetchError, setFetchError] = useState(false);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [rowMenu, setRowMenu] = useState<RowMenuState | null>(null);

  const [whitelistedIPs, setWhitelistedIPs] = useState<Set<string>>(new Set());
  const [whitelistedUAs, setWhitelistedUAs] = useState<Set<string>>(new Set());
  const [blacklistedIPs, setBlacklistedIPs] = useState<Set<string>>(new Set());
  const [blacklistedUAs, setBlacklistedUAs] = useState<Set<string>>(new Set());

  const [ipState, setIpState] = useState<TableQueryState>({
    sort: 'last_seen',
    dir: 'desc',
    search: '',
    debouncedSearch: '',
    activeOnly: false,
    pageSize: settings.defaultPageSize,
    page: 0,
  });
  const [ipRows, setIpRows] = useState<IPStatEntry[]>([]);
  const [ipTotal, setIpTotal] = useState(0);
  const [ipLoading, setIpLoading] = useState(true);

  const [uaState, setUaState] = useState<TableQueryState>({
    sort: 'total_hits',
    dir: 'desc',
    search: '',
    debouncedSearch: '',
    activeOnly: false,
    pageSize: settings.defaultPageSize,
    page: 0,
  });
  const [uaRows, setUaRows] = useState<UAStatEntry[]>([]);
  const [uaTotal, setUaTotal] = useState(0);
  const [uaLoading, setUaLoading] = useState(true);

  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    };
  }, []);

  // Load current access lists if permitted so rows & context menu reflect list state.
  useEffect(() => {
    if (!canReadAccess) return;
    let cancelled = false;
    (async () => {
      try {
        const [wlIps, wlUas, blIps, blUas] = await Promise.all([
          api.getWhitelist('ip'),
          api.getWhitelist('useragent'),
          api.getBlacklist('ip'),
          api.getBlacklist('useragent'),
        ]);
        if (cancelled) return;
        setWhitelistedIPs(new Set(wlIps));
        setWhitelistedUAs(new Set(wlUas));
        setBlacklistedIPs(new Set(blIps));
        setBlacklistedUAs(new Set(blUas));
      } catch {
        // Non-critical enrichment; ignore silently
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [api, canReadAccess]);

  // Debounce search inputs so we don't fire a request on every keystroke.
  useEffect(() => {
    const t = window.setTimeout(() => {
      setIpState((prev) =>
        prev.debouncedSearch === prev.search
          ? prev
          : { ...prev, debouncedSearch: prev.search, page: 0 }
      );
    }, 220);
    return () => window.clearTimeout(t);
  }, [ipState.search]);

  useEffect(() => {
    const t = window.setTimeout(() => {
      setUaState((prev) =>
        prev.debouncedSearch === prev.search
          ? prev
          : { ...prev, debouncedSearch: prev.search, page: 0 }
      );
    }, 220);
    return () => window.clearTimeout(t);
  }, [uaState.search]);

  const fetchSummaryAndVersion = useCallback(async () => {
    try {
      const [s, v] = await Promise.all([
        api.getStatsSummary(windowSec),
        version ? Promise.resolve(version) : api.getVersion(),
      ]);
      setSummary(s);
      if (!version) setVersion(v);
      setFetchError(false);
      setLastUpdated(new Date());
    } catch (err) {
      setFetchError(true);
      notify(err instanceof Error ? err.message : 'Failed to load summary', 'error');
    }
  }, [api, windowSec, version, notify]);

  const fetchIPs = useCallback(async () => {
    try {
      const res = await api.getIPStats({
        sort: ipState.sort,
        dir: ipState.dir,
        q: ipState.debouncedSearch,
        activeWithin: ipState.activeOnly ? windowSec : undefined,
        limit: ipState.pageSize,
        offset: ipState.page * ipState.pageSize,
      });
      setIpRows(res.items);
      setIpTotal(res.total);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to load IP stats', 'error');
    } finally {
      setIpLoading(false);
    }
  }, [
    api,
    ipState.sort,
    ipState.dir,
    ipState.debouncedSearch,
    ipState.activeOnly,
    ipState.pageSize,
    ipState.page,
    windowSec,
    notify,
  ]);

  const fetchUAs = useCallback(async () => {
    try {
      const res = await api.getUAStats({
        sort: uaState.sort,
        dir: uaState.dir,
        q: uaState.debouncedSearch,
        activeWithin: uaState.activeOnly ? windowSec : undefined,
        limit: uaState.pageSize,
        offset: uaState.page * uaState.pageSize,
      });
      setUaRows(res.items);
      setUaTotal(res.total);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to load user agent stats', 'error');
    } finally {
      setUaLoading(false);
    }
  }, [
    api,
    uaState.sort,
    uaState.dir,
    uaState.debouncedSearch,
    uaState.activeOnly,
    uaState.pageSize,
    uaState.page,
    windowSec,
    notify,
  ]);

  useEffect(() => {
    void fetchSummaryAndVersion();
  }, [fetchSummaryAndVersion]);

  useEffect(() => {
    void fetchIPs();
  }, [fetchIPs]);

  useEffect(() => {
    void fetchUAs();
  }, [fetchUAs]);

  const refreshAllRef = useRef<() => Promise<void>>();
  refreshAllRef.current = async () => {
    await Promise.all([fetchSummaryAndVersion(), fetchIPs(), fetchUAs()]);
  };

  useEffect(() => {
    if (settings.refreshIntervalSec <= 0) return;
    const id = window.setInterval(() => {
      void refreshAllRef.current?.();
    }, settings.refreshIntervalSec * 1000);
    return () => window.clearInterval(id);
  }, [settings.refreshIntervalSec]);

  const handleManualRefresh = async () => {
    setRefreshing(true);
    try {
      await refreshAllRef.current?.();
    } finally {
      setRefreshing(false);
    }
  };

  const handleCopy = async (text: string, idKey?: string) => {
    const ok = await copyToClipboard(text);
    if (ok && idKey) {
      setCopiedKey(idKey);
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = window.setTimeout(() => setCopiedKey(null), 1400);
    }
    notify(ok ? 'Copied to clipboard' : 'Could not copy to clipboard', ok ? 'success' : 'error');
  };

  const handleToggleWhitelist = async (kind: 'ip' | 'useragent', value: string) => {
    const label = kind === 'ip' ? 'IP address' : 'User agent';
    const isWhitelisted = kind === 'ip' ? whitelistedIPs.has(value) : whitelistedUAs.has(value);
    try {
      if (isWhitelisted) {
        await api.removeWhitelist(kind, value);
        if (kind === 'ip') {
          setWhitelistedIPs((prev) => {
            const next = new Set(prev);
            next.delete(value);
            return next;
          });
        } else {
          setWhitelistedUAs((prev) => {
            const next = new Set(prev);
            next.delete(value);
            return next;
          });
        }
        notify(`${label} removed from whitelist`);
      } else {
        await api.addWhitelist(kind, value);
        if (kind === 'ip') {
          setWhitelistedIPs((prev) => new Set(prev).add(value));
        } else {
          setWhitelistedUAs((prev) => new Set(prev).add(value));
        }
        notify(`${label} added to whitelist`);
      }
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Whitelist update failed', 'error');
    }
  };

  const handleToggleBlacklist = async (kind: 'ip' | 'useragent', value: string) => {
    const label = kind === 'ip' ? 'IP address' : 'User agent';
    const isBlacklisted = kind === 'ip' ? blacklistedIPs.has(value) : blacklistedUAs.has(value);
    try {
      if (isBlacklisted) {
        await api.removeBlacklist(kind, value);
        if (kind === 'ip') {
          setBlacklistedIPs((prev) => {
            const next = new Set(prev);
            next.delete(value);
            return next;
          });
        } else {
          setBlacklistedUAs((prev) => {
            const next = new Set(prev);
            next.delete(value);
            return next;
          });
        }
        notify(`${label} removed from blacklist`);
      } else {
        await api.addBlacklist(kind, value);
        if (kind === 'ip') {
          setBlacklistedIPs((prev) => new Set(prev).add(value));
        } else {
          setBlacklistedUAs((prev) => new Set(prev).add(value));
        }
        notify(`${label} added to blacklist`);
      }
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Blacklist update failed', 'error');
    }
  };

  const buildMenuItems = (menu: RowMenuState): ContextMenuItem[] => {
    const isIP = menu.kind === 'ip';
    const isWhitelisted = isIP ? whitelistedIPs.has(menu.value) : whitelistedUAs.has(menu.value);
    const isBlacklisted = isIP ? blacklistedIPs.has(menu.value) : blacklistedUAs.has(menu.value);
    const ipv4Match = isIP ? /^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}$/.exec(menu.value) : null;

    const items: ContextMenuItem[] = [
      {
        id: 'copy',
        label: isIP ? 'Copy IP address' : 'Copy user agent',
        icon: <CopyIcon />,
        onSelect: () => void handleCopy(menu.value, `${menu.kind}:${menu.value}`),
      },
    ];

    if (ipv4Match) {
      const subnetPrefix = `${ipv4Match[1]}.`;
      items.push({
        id: 'subnet',
        label: `Filter ${ipv4Match[1]}.0/24`,
        icon: <SearchIcon />,
        onSelect: () =>
          setIpState((prev) => ({
            ...prev,
            search: subnetPrefix,
            debouncedSearch: subnetPrefix,
            page: 0,
          })),
      });
    }

    if (canWriteAccess && menu.value) {
      items.push({
        id: 'whitelist',
        label: isWhitelisted ? 'Remove from whitelist' : 'Add to whitelist',
        icon: <WhitelistNavIcon />,
        danger: isWhitelisted,
        onSelect: () => void handleToggleWhitelist(menu.kind, menu.value),
      });
      items.push({
        id: 'blacklist',
        label: isBlacklisted ? 'Remove from blacklist' : 'Add to blacklist',
        icon: <BanIcon />,
        danger: !isBlacklisted,
        onSelect: () => void handleToggleBlacklist(menu.kind, menu.value),
      });
    }

    if (isIP && menu.value) {
      items.push({
        id: 'lookup',
        label: 'Lookup IP (ipinfo.io)',
        icon: <ExternalIcon />,
        onSelect: () =>
          window.open(
            `https://ipinfo.io/${encodeURIComponent(menu.value)}`,
            '_blank',
            'noopener,noreferrer'
          ),
      });
    }

    return items;
  };

  const activeLabel = ACTIVE_WINDOWS.find((w) => w.seconds === windowSec)?.label ?? '10m';
  const updatedTimeText = lastUpdated
    ? lastUpdated.toLocaleTimeString(undefined, settings.use24HourTime ? { hour12: false } : undefined)
    : '';

  return (
    <div class="page-stack">
      <div class="page-toolbar">
        <div class="toolbar-meta">
          {fetchError && (
            <span class="status-pill status-pill-danger">
              <span class="status-dot" />
              Offline
            </span>
          )}
          {version && (
            <span
              class="mono muted text-sm"
              title={`Built ${formatDateTime(version.build_date, settings.use24HourTime)}`}
            >
              {version.version} ({version.commit.slice(0, 7)})
            </span>
          )}
          {updatedTimeText && (
            <span class="muted text-sm mono">
              Updated {updatedTimeText}
              {settings.refreshIntervalSec > 0 ? ` (${settings.refreshIntervalSec}s)` : ''}
            </span>
          )}
        </div>

        <div class="toolbar-actions">
          <span class="toolbar-label text-sm muted">Active window</span>
          <div class="segmented" role="group" aria-label="Active window">
            {ACTIVE_WINDOWS.map((w) => (
              <button
                key={w.seconds}
                type="button"
                class={`segmented-btn ${windowSec === w.seconds ? 'active' : ''}`}
                onClick={() => {
                  setWindowSec(w.seconds);
                  setIpState((prev) => ({ ...prev, page: 0 }));
                  setUaState((prev) => ({ ...prev, page: 0 }));
                }}
              >
                {w.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            class="btn btn-secondary btn-icon-only"
            onClick={handleManualRefresh}
            disabled={refreshing}
            title="Refresh statistics"
            aria-label="Refresh statistics"
          >
            <span class={refreshing ? 'icon-spin' : ''}>
              <RefreshIcon />
            </span>
          </button>
        </div>
      </div>

      <section class="metrics-strip" aria-label="Summary metrics">
        <div class="metric-cell">
          <span class="metric-label">Total hits</span>
          <strong class="metric-value mono" title={summary?.total_requests.toLocaleString()}>
            {formatCompactNumber(summary?.total_requests)}
          </strong>
        </div>
        <div class="metric-cell metric-highlight">
          <span class="metric-label">Active IPs ({activeLabel})</span>
          <strong class="metric-value mono" title={summary?.active_ips.toLocaleString()}>
            {formatCompactNumber(summary?.active_ips)}
          </strong>
        </div>
        <div class="metric-cell metric-highlight">
          <span class="metric-label">Active agents ({activeLabel})</span>
          <strong class="metric-value mono" title={summary?.active_user_agents.toLocaleString()}>
            {formatCompactNumber(summary?.active_user_agents)}
          </strong>
        </div>
        <div class="metric-cell">
          <span class="metric-label">Stored IPs</span>
          <strong class="metric-value mono" title={summary?.unique_ips.toLocaleString()}>
            {formatCompactNumber(summary?.unique_ips)}
          </strong>
        </div>
        <div class="metric-cell">
          <span class="metric-label">Stored agents</span>
          <strong class="metric-value mono" title={summary?.unique_user_agents.toLocaleString()}>
            {formatCompactNumber(summary?.unique_user_agents)}
          </strong>
        </div>
      </section>

      <StatsTable
        title="IP addresses"
        kind="ip"
        keyColumn="ip_address"
        keyLabel="IP address"
        searchPlaceholder="Filter IPs..."
        activeLabel={activeLabel}
        state={ipState}
        total={ipTotal}
        loading={ipLoading}
        use24HourTime={settings.use24HourTime}
        whitelistedSet={whitelistedIPs}
        blacklistedSet={blacklistedIPs}
        copiedKey={copiedKey}
        rows={ipRows.map((r) => ({
          identity: r.ip_address,
          totalHits: r.total_hits,
          firstSeen: r.first_seen,
          lastSeen: r.last_seen,
        }))}
        onChange={setIpState}
        onCopy={(val) => void handleCopy(val, `ip:${val}`)}
        onOpenMenu={(x, y, val) => setRowMenu({ x, y, kind: 'ip', value: val })}
      />

      <StatsTable
        title="User agents"
        kind="useragent"
        keyColumn="user_agent"
        keyLabel="User agent"
        searchPlaceholder="Filter user agents..."
        activeLabel={activeLabel}
        state={uaState}
        total={uaTotal}
        loading={uaLoading}
        use24HourTime={settings.use24HourTime}
        whitelistedSet={whitelistedUAs}
        blacklistedSet={blacklistedUAs}
        copiedKey={copiedKey}
        rows={uaRows.map((r) => ({
          identity: r.user_agent,
          totalHits: r.total_hits,
          firstSeen: r.first_seen,
          lastSeen: r.last_seen,
        }))}
        onChange={setUaState}
        onCopy={(val) => void handleCopy(val, `useragent:${val}`)}
        onOpenMenu={(x, y, val) => setRowMenu({ x, y, kind: 'useragent', value: val })}
      />

      {rowMenu && (
        <ContextMenu
          x={rowMenu.x}
          y={rowMenu.y}
          header={rowMenu.value || '(empty)'}
          items={buildMenuItems(rowMenu)}
          onClose={() => setRowMenu(null)}
        />
      )}
    </div>
  );
}

interface NormalizedRow {
  identity: string;
  totalHits: number;
  firstSeen: string;
  lastSeen: string;
}

interface StatsTableProps {
  title: string;
  kind: 'ip' | 'useragent';
  keyColumn: 'ip_address' | 'user_agent';
  keyLabel: string;
  searchPlaceholder: string;
  activeLabel: string;
  state: TableQueryState;
  total: number;
  loading: boolean;
  use24HourTime: boolean;
  whitelistedSet: Set<string>;
  blacklistedSet: Set<string>;
  copiedKey: string | null;
  rows: NormalizedRow[];
  onChange: (updater: (prev: TableQueryState) => TableQueryState) => void;
  onCopy: (text: string) => void;
  onOpenMenu: (x: number, y: number, value: string) => void;
}

function StatsTable({
  title,
  kind,
  keyColumn,
  keyLabel,
  searchPlaceholder,
  activeLabel,
  state,
  total,
  loading,
  use24HourTime,
  whitelistedSet,
  blacklistedSet,
  copiedKey,
  rows,
  onChange,
  onCopy,
  onOpenMenu,
}: StatsTableProps) {
  const totalPages = Math.max(1, Math.ceil(total / state.pageSize));
  const currentPage = Math.min(state.page, totalPages - 1);
  const rangeStart = total === 0 ? 0 : currentPage * state.pageSize + 1;
  const rangeEnd = Math.min(total, (currentPage + 1) * state.pageSize);

  const toggleSort = (col: string) => {
    onChange((prev) => {
      if (prev.sort === col) {
        return { ...prev, dir: prev.dir === 'desc' ? 'asc' : 'desc', page: 0 };
      }
      return { ...prev, sort: col, dir: 'desc', page: 0 };
    });
  };

  const sortIndicator = (col: string) => {
    if (state.sort !== col) return '';
    return state.dir === 'asc' ? ' ↑' : ' ↓';
  };

  const sortClass = (col: string, extra = '') =>
    `th-sort ${extra} ${state.sort === col ? 'active' : ''}`.trim();

  return (
    <section class="panel">
      <div class="panel-header table-header">
        <div class="table-title-group">
          <h2>{title}</h2>
          <span class="count-badge mono">{total.toLocaleString()}</span>
        </div>

        <div class="table-controls">
          <div class="segmented" role="group" aria-label={`Filter ${title} by activity`}>
            <button
              type="button"
              class={`segmented-btn ${!state.activeOnly ? 'active' : ''}`}
              onClick={() => onChange((prev) => ({ ...prev, activeOnly: false, page: 0 }))}
            >
              All
            </button>
            <button
              type="button"
              class={`segmented-btn ${state.activeOnly ? 'active' : ''}`}
              onClick={() => onChange((prev) => ({ ...prev, activeOnly: true, page: 0 }))}
            >
              Active ({activeLabel})
            </button>
          </div>

          <input
            type="search"
            class="table-search"
            placeholder={searchPlaceholder}
            value={state.search}
            onInput={(e) => {
              const val = (e.currentTarget as HTMLInputElement).value;
              onChange((prev) => ({ ...prev, search: val }));
            }}
          />
        </div>
      </div>

      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th class="col-status">
                <button type="button" class={sortClass('last_seen')} onClick={() => toggleSort('last_seen')}>
                  Activity{sortIndicator('last_seen')}
                </button>
              </th>
              <th class="col-identity">
                <button type="button" class={sortClass(keyColumn)} onClick={() => toggleSort(keyColumn)}>
                  {keyLabel}
                  {sortIndicator(keyColumn)}
                </button>
              </th>
              <th class="col-num">
                <button
                  type="button"
                  class={sortClass('total_hits', 'th-right')}
                  onClick={() => toggleSort('total_hits')}
                >
                  Hits{sortIndicator('total_hits')}
                </button>
              </th>
              <th class="col-num">
                <button
                  type="button"
                  class={sortClass('hit_rate', 'th-right')}
                  onClick={() => toggleSort('hit_rate')}
                >
                  Rate{sortIndicator('hit_rate')}
                </button>
              </th>
              <th class="col-time">
                <button type="button" class={sortClass('last_seen')} onClick={() => toggleSort('last_seen')}>
                  Last seen{sortIndicator('last_seen')}
                </button>
              </th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr>
                <td colSpan={5} class="table-empty">
                  Loading...
                </td>
              </tr>
            ) : rows.length === 0 ? (
              <tr>
                <td colSpan={5} class="table-empty">
                  {state.search || state.activeOnly
                    ? 'No entries match the current filter.'
                    : 'No traffic recorded yet.'}
                </td>
              </tr>
            ) : (
              rows.map((row) => {
                const recency = getRecencyInfo(row.lastSeen);
                const isWhitelisted = whitelistedSet.has(row.identity);
                const isBlacklisted = blacklistedSet.has(row.identity);
                const isCopied = copiedKey === `${kind}:${row.identity}`;
                return (
                  <tr
                    key={row.identity}
                    class="row-interactive"
                    onContextMenu={(e) => {
                      e.preventDefault();
                      onOpenMenu(e.clientX, e.clientY, row.identity);
                    }}
                  >
                    <td data-label="Activity">
                      <span class="recency-cell">
                        <span class={`recency-dot recency-${recency.level}`} />
                        <span class="mono text-sm">{recency.label}</span>
                      </span>
                    </td>
                    <td data-label={keyLabel} class="identity-cell">
                      <div class="identity-wrap">
                        <div class="identity-main">
                          <span class="mono identity-text" title={row.identity}>
                            {row.identity || '(empty)'}
                          </span>
                          {isWhitelisted && <span class="mini-tag">Whitelisted</span>}
                          {isBlacklisted && <span class="mini-tag mini-tag-danger">Blacklisted</span>}
                        </div>
                        <div class="row-inline-actions">
                          <button
                            type="button"
                            class={`copy-inline ${isCopied ? 'copied' : ''}`}
                            onClick={() => onCopy(row.identity)}
                            title={isCopied ? 'Copied' : `Copy ${keyLabel.toLowerCase()}`}
                            aria-label={`Copy ${row.identity}`}
                          >
                            {isCopied ? <CheckIcon /> : <CopyIcon />}
                          </button>
                          <button
                            type="button"
                            class="copy-inline"
                            onClick={(e) => {
                              const rect = (e.currentTarget as HTMLButtonElement).getBoundingClientRect();
                              onOpenMenu(rect.left, rect.bottom + 4, row.identity);
                            }}
                            title="Row actions (or right-click row)"
                            aria-label={`Actions for ${row.identity}`}
                          >
                            <MoreIcon />
                          </button>
                        </div>
                      </div>
                    </td>
                    <td data-label="Hits" class="text-right mono">
                      {row.totalHits.toLocaleString()}
                    </td>
                    <td data-label="Rate" class="text-right mono muted">
                      {formatHitRate(row.totalHits, row.firstSeen, row.lastSeen)}
                    </td>
                    <td data-label="Last seen" class="mono text-sm muted time-cell">
                      {formatDateTime(row.lastSeen, use24HourTime)}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      <div class="table-footer">
        <span class="text-sm muted mono">
          {total === 0 ? '0 entries' : `Showing ${rangeStart}–${rangeEnd} of ${total.toLocaleString()}`}
        </span>

        <div class="pagination-controls">
          <label class="page-size-label text-sm muted">
            Rows
            <select
              value={state.pageSize}
              onChange={(e) => {
                const size = parseInt((e.currentTarget as HTMLSelectElement).value, 10);
                onChange((prev) => ({ ...prev, pageSize: size, page: 0 }));
              }}
            >
              {PAGE_SIZES.map((n) => (
                <option key={n} value={n}>
                  {n}
                </option>
              ))}
            </select>
          </label>

          <button
            type="button"
            class="btn btn-secondary btn-sm"
            disabled={currentPage <= 0}
            onClick={() => onChange((prev) => ({ ...prev, page: Math.max(0, prev.page - 1) }))}
          >
            Previous
          </button>
          <span class="text-sm mono muted">
            {currentPage + 1} / {totalPages}
          </span>
          <button
            type="button"
            class="btn btn-secondary btn-sm"
            disabled={currentPage + 1 >= totalPages}
            onClick={() =>
              onChange((prev) => ({ ...prev, page: Math.min(totalPages - 1, prev.page + 1) }))
            }
          >
            Next
          </button>
        </div>
      </div>
    </section>
  );
}

import { useCallback, useEffect, useRef, useState } from 'preact/hooks';
import { ApiClient } from '../api';
import { ConfirmFn } from '../components/ConfirmDialog';
import { CloseIcon, RefreshIcon } from '../components/Icons';
import { ToastKind } from '../types';

interface AccessListsPageProps {
  api: ApiClient;
  canWrite: boolean;
  confirm: ConfirmFn;
  notify: (text: string, kind?: ToastKind) => void;
}

type ListMode = 'whitelist' | 'blacklist';
type EntryKind = 'ip' | 'useragent';

export function AccessListsPage({ api, canWrite, confirm, notify }: AccessListsPageProps) {
  const [mode, setMode] = useState<ListMode>('whitelist');
  const [tab, setTab] = useState<EntryKind>('ip');

  const [wlIps, setWlIps] = useState<string[]>([]);
  const [wlAgents, setWlAgents] = useState<string[]>([]);
  const [blIps, setBlIps] = useState<string[]>([]);
  const [blAgents, setBlAgents] = useState<string[]>([]);

  const [loading, setLoading] = useState(true);
  const [inputValue, setInputValue] = useState('');
  const [filter, setFilter] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [wIps, wUas, bIps, bUas] = await Promise.all([
        api.getWhitelist('ip'),
        api.getWhitelist('useragent'),
        api.getBlacklist('ip'),
        api.getBlacklist('useragent'),
      ]);
      setWlIps(wIps);
      setWlAgents(wUas);
      setBlIps(bIps);
      setBlAgents(bUas);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to load access lists', 'error');
    } finally {
      setLoading(false);
    }
  }, [api, notify]);

  useEffect(() => {
    void load();
  }, [load]);

  const listLabel = mode === 'whitelist' ? 'whitelist' : 'blacklist';
  const currentIps = mode === 'whitelist' ? wlIps : blIps;
  const currentAgents = mode === 'whitelist' ? wlAgents : blAgents;

  const addEntry = (kind: EntryKind, val: string) =>
    mode === 'whitelist' ? api.addWhitelist(kind, val) : api.addBlacklist(kind, val);

  const removeEntry = (kind: EntryKind, val: string) =>
    mode === 'whitelist' ? api.removeWhitelist(kind, val) : api.removeBlacklist(kind, val);

  const handleAdd = async (e: Event) => {
    e.preventDefault();
    const trimmed = inputValue.trim();
    if (!trimmed) return;

    setSubmitting(true);
    try {
      await addEntry(tab, trimmed);
      setInputValue('');
      notify(`${tab === 'ip' ? 'IP address' : 'User agent'} added to ${listLabel}`);
      await load();
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to add entry', 'error');
    } finally {
      setSubmitting(false);
    }
  };

  const handleRemove = async (value: string) => {
    const ok = await confirm({
      title: `Remove ${listLabel} entry`,
      message: `Remove "${value}" from the ${tab === 'ip' ? 'IP address' : 'user agent'} ${listLabel}?`,
      confirmLabel: 'Remove',
      tone: 'danger',
    });
    if (!ok) return;
    try {
      await removeEntry(tab, value);
      notify(`${tab === 'ip' ? 'IP address' : 'User agent'} removed from ${listLabel}`);
      await load();
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to remove entry', 'error');
    }
  };

  const handleImport = async (e: Event) => {
    const input = e.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    input.value = '';
    if (!file) return;

    const text = await file.text();
    const lines = text
      .split('\n')
      .map((line) => line.trim())
      .filter((line) => line.length > 0);
    if (lines.length === 0) {
      notify('File contains no entries', 'error');
      return;
    }

    let added = 0;
    let failed = 0;
    for (const line of lines) {
      try {
        await addEntry(tab, line);
        added++;
      } catch {
        failed++;
      }
    }
    notify(
      `Import finished: ${added} added${failed > 0 ? `, ${failed} skipped` : ''}`,
      failed > 0 && added === 0 ? 'error' : 'success'
    );
    await load();
  };

  const activeList = tab === 'ip' ? currentIps : currentAgents;
  const filtered = filter.trim()
    ? activeList.filter((item) => item.toLowerCase().includes(filter.trim().toLowerCase()))
    : activeList;

  const wlTotal = wlIps.length + wlAgents.length;
  const blTotal = blIps.length + blAgents.length;

  return (
    <div class="page-stack narrow-page">
      <div class="page-toolbar">
        <div class="toolbar-meta">
          <div class="segmented" role="tablist" aria-label="Access list type">
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'whitelist'}
              class={`segmented-btn ${mode === 'whitelist' ? 'active' : ''}`}
              onClick={() => {
                setMode('whitelist');
                setFilter('');
              }}
            >
              Whitelist ({wlTotal})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'blacklist'}
              class={`segmented-btn ${mode === 'blacklist' ? 'active' : ''}`}
              onClick={() => {
                setMode('blacklist');
                setFilter('');
              }}
            >
              Blacklist ({blTotal})
            </button>
          </div>
        </div>

        <button
          type="button"
          class="btn btn-secondary btn-icon-only"
          onClick={load}
          disabled={loading}
          title="Refresh access lists"
          aria-label="Refresh access lists"
        >
          <RefreshIcon />
        </button>
      </div>

      <p class="muted text-sm">
        {mode === 'whitelist' ? (
          <>Whitelisted clients bypass the tarpit and receive a standard 404 response. Exact match only.</>
        ) : (
          <>
            Blacklisted clients are cut off immediately before stats or tarpit generation using your configured{' '}
            <code class="mono">blacklist_status_code</code>. Exact match only.
          </>
        )}
      </p>

      <section class="panel">
        <div class="panel-header table-header">
          <div class="segmented" role="tablist">
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'ip'}
              class={`segmented-btn ${tab === 'ip' ? 'active' : ''}`}
              onClick={() => {
                setTab('ip');
                setFilter('');
              }}
            >
              IP addresses ({currentIps.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'useragent'}
              class={`segmented-btn ${tab === 'useragent' ? 'active' : ''}`}
              onClick={() => {
                setTab('useragent');
                setFilter('');
              }}
            >
              User agents ({currentAgents.length})
            </button>
          </div>

          <input
            type="search"
            class="table-search"
            placeholder="Filter entries..."
            value={filter}
            onInput={(e) => setFilter((e.currentTarget as HTMLInputElement).value)}
          />
        </div>

        <div class="panel-body stack-md">
          {canWrite && (
            <form class="inline-form" onSubmit={handleAdd}>
              <input
                type="text"
                value={inputValue}
                onInput={(e) => setInputValue((e.currentTarget as HTMLInputElement).value)}
                placeholder={
                  tab === 'ip'
                    ? mode === 'whitelist'
                      ? 'e.g., 192.0.2.10'
                      : 'e.g., 198.51.100.42'
                    : mode === 'whitelist'
                      ? 'e.g., Googlebot/2.1'
                      : 'e.g., AggressiveScraper/1.0'
                }
                required
              />
              <button
                type="submit"
                class={`btn ${mode === 'blacklist' ? 'btn-danger' : 'btn-primary'}`}
                disabled={submitting}
              >
                {tab === 'ip' ? 'Add IP' : 'Add user agent'}
              </button>
              <button
                type="button"
                class="btn btn-secondary"
                onClick={() => fileRef.current?.click()}
              >
                Import .txt
              </button>
              <input
                ref={fileRef}
                type="file"
                accept=".txt"
                class="sr-only"
                onChange={handleImport}
              />
            </form>
          )}

          {loading ? (
            <p class="muted text-sm">Loading...</p>
          ) : filtered.length === 0 ? (
            <p class="empty-note">
              {filter
                ? `No matching ${listLabel} entries.`
                : `No ${tab === 'ip' ? 'IP addresses' : 'user agents'} in the ${listLabel} yet.`}
            </p>
          ) : (
            <ul class="item-list">
              {filtered.map((item) => (
                <li key={item} class="item-row">
                  <span class="mono item-value">{item}</span>
                  {canWrite && (
                    <button
                      type="button"
                      class="btn btn-danger-ghost btn-icon-only"
                      onClick={() => handleRemove(item)}
                      title="Remove entry"
                      aria-label={`Remove ${item}`}
                    >
                      <CloseIcon />
                    </button>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>
      </section>
    </div>
  );
}

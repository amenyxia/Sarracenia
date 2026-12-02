import { useCallback, useEffect, useState } from 'preact/hooks';
import { ApiClient } from '../api';
import { ConfirmFn } from '../components/ConfirmDialog';
import { CloseIcon, CopyIcon, RefreshIcon } from '../components/Icons';
import { APIKeyInfo, ToastKind } from '../types';
import { copyToClipboard } from '../utils';

interface ApiKeysPageProps {
  api: ApiClient;
  confirm: ConfirmFn;
  notify: (text: string, kind?: ToastKind) => void;
}

const SCOPE_GROUPS: Array<{ category: string; scopes: string[] }> = [
  { category: 'Master', scopes: ['*'] },
  { category: 'Authentication', scopes: ['auth:manage'] },
  { category: 'Server', scopes: ['server:config', 'server:control'] },
  { category: 'Statistics', scopes: ['stats:read'] },
  { category: 'Access lists', scopes: ['access:read', 'access:write'] },
  { category: 'Templates', scopes: ['templates:read', 'templates:write'] },
  { category: 'Markov models', scopes: ['markov:read', 'markov:write'] },
];

const ALL_NON_MASTER_SCOPES = SCOPE_GROUPS.flatMap((g) => g.scopes).filter((s) => s !== '*');

export function ApiKeysPage({ api, confirm, notify }: ApiKeysPageProps) {
  const [keys, setKeys] = useState<APIKeyInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [description, setDescription] = useState('');
  const [selectedScopes, setSelectedScopes] = useState<Set<string>>(new Set());
  const [creating, setCreating] = useState(false);
  const [createdKey, setCreatedKey] = useState('');

  const loadKeys = useCallback(async () => {
    setLoading(true);
    try {
      setKeys(await api.getAPIKeys());
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to load API keys', 'error');
    } finally {
      setLoading(false);
    }
  }, [api, notify]);

  useEffect(() => {
    void loadKeys();
  }, [loadKeys]);

  const hasMaster = selectedScopes.has('*');

  const toggleScope = (scope: string) => {
    setSelectedScopes((prev) => {
      const next = new Set(prev);
      if (scope === '*') {
        if (next.has('*')) {
          next.delete('*');
        } else {
          next.clear();
          next.add('*');
        }
        return next;
      }
      if (next.has(scope)) {
        next.delete(scope);
      } else {
        next.add(scope);
      }
      return next;
    });
  };

  const handleCreate = async (e: Event) => {
    e.preventDefault();
    if (!description.trim()) return;
    if (selectedScopes.size === 0) {
      notify('Select at least one scope', 'error');
      return;
    }

    setCreating(true);
    try {
      const created = await api.createAPIKey(description.trim(), Array.from(selectedScopes));
      setCreatedKey(created.raw_key);
      setDescription('');
      setSelectedScopes(new Set());
      notify('API key created');
      await loadKeys();
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to create API key', 'error');
    } finally {
      setCreating(false);
    }
  };

  const handleDelete = async (key: APIKeyInfo) => {
    const ok = await confirm({
      title: 'Delete API key',
      message: `Revoke API key #${key.id} (${key.description})? Clients using this key will immediately lose access.`,
      confirmLabel: 'Delete key',
      tone: 'danger',
    });
    if (!ok) return;
    try {
      await api.deleteAPIKey(key.id);
      notify(`Deleted key #${key.id}`);
      await loadKeys();
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to delete key', 'error');
    }
  };

  const handleCopy = async () => {
    const ok = await copyToClipboard(createdKey);
    notify(ok ? 'Copied key to clipboard' : 'Failed to copy key', ok ? 'success' : 'error');
  };

  return (
    <div class="two-col-grid">
      <section class="panel">
        <div class="panel-header">
          <h2>Existing keys</h2>
          <button
            type="button"
            class="btn btn-secondary btn-icon-only"
            onClick={loadKeys}
            disabled={loading}
            title="Refresh API keys"
            aria-label="Refresh API keys"
          >
            <RefreshIcon />
          </button>
        </div>

        <div class="table-scroll">
          <table class="data-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Description</th>
                <th>Scopes</th>
                <th class="text-right">Action</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={4} class="table-empty">
                    Loading...
                  </td>
                </tr>
              ) : keys.length === 0 ? (
                <tr>
                  <td colSpan={4} class="table-empty">
                    No API keys found.
                  </td>
                </tr>
              ) : (
                keys.map((key) => (
                  <tr key={key.id}>
                    <td data-label="ID" class="mono">
                      {key.id}
                    </td>
                    <td data-label="Description">{key.description}</td>
                    <td data-label="Scopes" class="mono text-sm muted">
                      {key.scopes.join(', ')}
                    </td>
                    <td data-label="Action" class="text-right">
                      <button
                        type="button"
                        class="btn btn-danger-ghost btn-icon-only"
                        disabled={key.id === 1}
                        title={key.id === 1 ? 'Master key cannot be deleted' : 'Delete key'}
                        aria-label={`Delete key ${key.id}`}
                        onClick={() => handleDelete(key)}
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
      </section>

      <section class="panel">
        <div class="panel-header">
          <h2>Create key</h2>
        </div>
        <div class="panel-body stack-md">
          <form class="stack-md" onSubmit={handleCreate}>
            <div class="field">
              <label for="key-desc">Description</label>
              <input
                id="key-desc"
                type="text"
                placeholder="e.g., Monitoring read-only"
                value={description}
                onInput={(e) => setDescription((e.currentTarget as HTMLInputElement).value)}
                required
              />
            </div>

            <div class="stack-sm">
              <div class="btn-row spread">
                <span class="field-label">Scopes</span>
                <div class="btn-row">
                  <button
                    type="button"
                    class="link-btn"
                    disabled={hasMaster}
                    onClick={() => setSelectedScopes(new Set(ALL_NON_MASTER_SCOPES))}
                  >
                    Select all
                  </button>
                  <button
                    type="button"
                    class="link-btn"
                    onClick={() => setSelectedScopes(new Set())}
                  >
                    Clear
                  </button>
                </div>
              </div>

              <div class="scope-groups">
                {SCOPE_GROUPS.map((group) => (
                  <fieldset key={group.category} class="scope-fieldset">
                    <legend>{group.category}</legend>
                    <div class="scope-grid">
                      {group.scopes.map((scope) => (
                        <label key={scope} class="checkbox-label">
                          <input
                            type="checkbox"
                            checked={selectedScopes.has(scope)}
                            disabled={scope !== '*' && hasMaster}
                            onChange={() => toggleScope(scope)}
                          />
                          <span class="mono text-sm">{scope}</span>
                        </label>
                      ))}
                    </div>
                  </fieldset>
                ))}
              </div>
            </div>

            <button type="submit" class="btn btn-primary" disabled={creating}>
              {creating ? 'Creating...' : 'Create key'}
            </button>
          </form>

          {createdKey && (
            <div class="callout callout-success stack-sm">
              <strong>Copy this key now. It will not be shown again.</strong>
              <div class="inline-form">
                <input type="text" class="mono" readOnly value={createdKey} />
                <button type="button" class="btn btn-secondary" onClick={handleCopy}>
                  <CopyIcon />
                  Copy
                </button>
              </div>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}

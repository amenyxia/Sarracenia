import { useCallback, useEffect, useRef, useState } from 'preact/hooks';
import { ApiClient } from '../api';
import { ConfirmFn } from '../components/ConfirmDialog';
import { ExternalIcon, RefreshIcon } from '../components/Icons';
import { ToastKind } from '../types';

interface TemplatesPageProps {
  api: ApiClient;
  canWrite: boolean;
  confirm: ConfirmFn;
  notify: (text: string, kind?: ToastKind) => void;
}

const CREATE_OPTION = '__new__';

export function TemplatesPage({ api, canWrite, confirm, notify }: TemplatesPageProps) {
  const [templates, setTemplates] = useState<string[]>([]);
  const [selected, setSelected] = useState('');
  const [content, setContent] = useState('');
  const [savedContent, setSavedContent] = useState('');
  const [newName, setNewName] = useState('');
  const [newExt, setNewExt] = useState<'.tmpl.html' | '.part.html'>('.tmpl.html');
  const [newContent, setNewContent] = useState('');
  const [threat, setThreat] = useState(1);
  const [previewUrl, setPreviewUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);

  const previewUrlRef = useRef('');
  const setAndRevokePreview = useCallback((url: string) => {
    if (previewUrlRef.current) {
      URL.revokeObjectURL(previewUrlRef.current);
    }
    previewUrlRef.current = url;
    setPreviewUrl(url);
  }, []);

  useEffect(() => {
    return () => {
      if (previewUrlRef.current) {
        URL.revokeObjectURL(previewUrlRef.current);
      }
    };
  }, []);

  const loadList = useCallback(async () => {
    setLoading(true);
    try {
      const list = await api.getTemplates();
      setTemplates(list);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to load templates', 'error');
    } finally {
      setLoading(false);
    }
  }, [api, notify]);

  useEffect(() => {
    void loadList();
  }, [loadList]);

  const renderPreview = useCallback(
    async (name: string, threatValue: number, unsavedContent?: string) => {
      try {
        const blob =
          unsavedContent !== undefined
            ? await api.testTemplate(unsavedContent, threatValue)
            : await api.previewTemplate(name, threatValue);
        setAndRevokePreview(URL.createObjectURL(blob));
      } catch (err) {
        setAndRevokePreview('');
        notify(err instanceof Error ? err.message : 'Template preview failed', 'error');
      }
    },
    [api, notify, setAndRevokePreview]
  );

  // Load template content when selection changes.
  useEffect(() => {
    if (!selected || selected === CREATE_OPTION) {
      setContent('');
      setSavedContent('');
      setAndRevokePreview('');
      return;
    }

    let cancelled = false;
    (async () => {
      try {
        const text = await api.getTemplateContent(selected);
        if (cancelled) return;
        setContent(text);
        setSavedContent(text);
        await renderPreview(selected, threat);
      } catch (err) {
        if (!cancelled) {
          notify(err instanceof Error ? err.message : 'Failed to load template', 'error');
        }
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [selected, api, notify]);

  // Debounce threat slider preview updates.
  const firstThreatRender = useRef(true);
  useEffect(() => {
    if (firstThreatRender.current) {
      firstThreatRender.current = false;
      return;
    }
    if (!selected || selected === CREATE_OPTION) return;
    const t = window.setTimeout(() => {
      void renderPreview(selected, threat);
    }, 250);
    return () => window.clearTimeout(t);
  }, [threat, selected, renderPreview]);

  const isCreating = selected === CREATE_OPTION;
  const isEditing = selected !== '' && !isCreating;
  const isDirty = isEditing && content !== savedContent;

  const handleSave = useCallback(
    async (e?: Event) => {
      e?.preventDefault();
      if (!selected || selected === CREATE_OPTION || !canWrite || !isDirty) return;
      setSaving(true);
      try {
        await api.saveTemplate(selected, content);
        setSavedContent(content);
        notify(`Saved ${selected}`);
        await renderPreview(selected, threat);
      } catch (err) {
        notify(err instanceof Error ? err.message : 'Failed to save template', 'error');
      } finally {
        setSaving(false);
      }
    },
    [api, canWrite, content, isDirty, notify, renderPreview, selected, threat]
  );

  const handleCreate = async (e: Event) => {
    e.preventDefault();
    const base = newName.trim().replace(/\.tmpl\.html$|\.part\.html$/, '');
    if (!base) {
      notify('Template name is required', 'error');
      return;
    }
    const fullName = `${base}${newExt}`;
    setSaving(true);
    try {
      await api.saveTemplate(fullName, newContent);
      notify(`Created ${fullName}`);
      setNewName('');
      setNewContent('');
      await loadList();
      setSelected(fullName);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to create template', 'error');
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async () => {
    if (!selected || selected === CREATE_OPTION) return;
    const ok = await confirm({
      title: 'Delete template',
      message: `Permanently delete "${selected}"? This removes the file from disk.`,
      confirmLabel: 'Delete template',
      tone: 'danger',
    });
    if (!ok) return;
    try {
      await api.deleteTemplate(selected);
      notify(`Deleted ${selected}`);
      setSelected('');
      await loadList();
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to delete template', 'error');
    }
  };

  // Ctrl/Cmd+S shortcut for active template edit.
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
        if (selected && selected !== CREATE_OPTION && canWrite) {
          e.preventDefault();
          void handleSave();
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [selected, canWrite, handleSave]);

  return (
    <div class="split-grid">
      <section class="panel">
        <div class="panel-header">
          <div class="table-title-group">
            <h2>Template editor</h2>
            {isDirty && <span class="status-pill status-pill-warn">Unsaved changes</span>}
          </div>
          <button
            type="button"
            class="btn btn-secondary btn-icon-only"
            onClick={loadList}
            disabled={loading}
            title="Refresh templates"
            aria-label="Refresh templates"
          >
            <RefreshIcon />
          </button>
        </div>

        <div class="panel-body stack-md">
          <div class="field">
            <label for="template-select">Template</label>
            <select
              id="template-select"
              value={selected}
              onChange={(e) => setSelected((e.currentTarget as HTMLSelectElement).value)}
            >
              <option value="">Select a template...</option>
              {canWrite && <option value={CREATE_OPTION}>+ Create new template</option>}
              {templates.map((name) => (
                <option key={name} value={name}>
                  {name}
                </option>
              ))}
            </select>
          </div>

          {isCreating && canWrite && (
            <form class="stack-md" onSubmit={handleCreate}>
              <div class="field">
                <label for="new-template-name">Base name</label>
                <input
                  id="new-template-name"
                  type="text"
                  value={newName}
                  onInput={(e) => setNewName((e.currentTarget as HTMLInputElement).value)}
                  placeholder="my-page"
                  required
                />
              </div>

              <div class="field">
                <label>Type</label>
                <div class="radio-row">
                  <label class="radio-option">
                    <input
                      type="radio"
                      name="template-ext"
                      checked={newExt === '.tmpl.html'}
                      onChange={() => setNewExt('.tmpl.html')}
                    />
                    <span>
                      Full template <code class="mono">.tmpl.html</code>
                    </span>
                  </label>
                  <label class="radio-option">
                    <input
                      type="radio"
                      name="template-ext"
                      checked={newExt === '.part.html'}
                      onChange={() => setNewExt('.part.html')}
                    />
                    <span>
                      Partial <code class="mono">.part.html</code>
                    </span>
                  </label>
                </div>
              </div>

              <div class="field">
                <label for="new-template-body">Content</label>
                <textarea
                  id="new-template-body"
                  class="code-area"
                  value={newContent}
                  onInput={(e) => setNewContent((e.currentTarget as HTMLTextAreaElement).value)}
                  rows={14}
                />
              </div>

              <div class="btn-row">
                <button type="submit" class="btn btn-primary" disabled={saving}>
                  {saving ? 'Creating...' : 'Create template'}
                </button>
                <button
                  type="button"
                  class="btn btn-secondary"
                  disabled={!newContent.trim()}
                  onClick={() => renderPreview('test.tmpl.html', threat, newContent)}
                >
                  Test unsaved
                </button>
              </div>
            </form>
          )}

          {isEditing && (
            <form class="stack-md" onSubmit={handleSave}>
              <div class="field">
                <label for="edit-template-body">Content</label>
                <textarea
                  id="edit-template-body"
                  class="code-area"
                  value={content}
                  readOnly={!canWrite}
                  onInput={(e) => setContent((e.currentTarget as HTMLTextAreaElement).value)}
                  rows={16}
                />
              </div>

              <div class="btn-row spread">
                <div class="btn-row">
                  {canWrite && (
                    <button type="submit" class="btn btn-primary" disabled={saving || !isDirty}>
                      {saving ? 'Saving...' : 'Save changes'}
                    </button>
                  )}
                  {isDirty && (
                    <button
                      type="button"
                      class="btn btn-ghost"
                      onClick={() => setContent(savedContent)}
                    >
                      Revert
                    </button>
                  )}
                  <button
                    type="button"
                    class="btn btn-secondary"
                    onClick={() => renderPreview(selected, threat, content)}
                  >
                    Test unsaved
                  </button>
                </div>
                {canWrite && (
                  <button type="button" class="btn btn-danger" onClick={handleDelete}>
                    Delete
                  </button>
                )}
              </div>
            </form>
          )}
        </div>
      </section>

      <section class="panel preview-panel">
        <div class="panel-header">
          <h2>Preview</h2>
          <button
            type="button"
            class="btn btn-secondary btn-icon-only"
            disabled={!previewUrl}
            onClick={() => previewUrl && window.open(previewUrl, '_blank', 'noopener,noreferrer')}
            title="Open preview in new tab"
            aria-label="Open preview in new tab"
          >
            <ExternalIcon />
          </button>
        </div>

        <div class="panel-body stack-md preview-body">
          {previewUrl ? (
            <iframe
              title="Template preview"
              class="preview-frame"
              sandbox="allow-scripts"
              src={previewUrl}
            />
          ) : (
            <div class="preview-placeholder">
              <p class="muted text-sm">Select a template or click Test unsaved to render a preview.</p>
            </div>
          )}

          <div class="range-bar">
            <label for="preview-threat" class="text-sm muted">
              Simulated threat
            </label>
            <input
              id="preview-threat"
              type="range"
              min={0}
              max={1000}
              value={threat}
              onInput={(e) => setThreat(parseInt((e.currentTarget as HTMLInputElement).value, 10))}
            />
            <span class="mono text-sm range-value">{threat}</span>
          </div>
        </div>
      </section>
    </div>
  );
}

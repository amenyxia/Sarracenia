import { useState } from 'preact/hooks';
import { ApiClient } from '../api';
import { ConfirmFn } from '../components/ConfirmDialog';
import { ToastKind } from '../types';

interface ApplicationPageProps {
  api: ApiClient;
  confirm: ConfirmFn;
  notify: (text: string, kind?: ToastKind) => void;
}

export function ApplicationPage({ api, confirm, notify }: ApplicationPageProps) {
  const [busy, setBusy] = useState<'restart' | 'shutdown' | 'reset' | null>(null);

  const handleRestart = async () => {
    const ok = await confirm({
      title: 'Restart server',
      message: 'Gracefully restart Sarracenia, flush pending stats, and reload config.json from disk?',
      confirmLabel: 'Restart server',
      tone: 'warn',
    });
    if (!ok) return;
    setBusy('restart');
    try {
      await api.restartServer();
      notify('Restart command sent. Reloading shortly...');
      window.setTimeout(() => window.location.reload(), 2000);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Restart failed', 'error');
      setBusy(null);
    }
  };

  const handleShutdown = async () => {
    const ok = await confirm({
      title: 'Shut down server',
      message: 'Stop Sarracenia cleanly? You will need to start it again from your CLI or service manager.',
      confirmLabel: 'Shut down',
      tone: 'danger',
    });
    if (!ok) return;
    setBusy('shutdown');
    try {
      await api.shutdownServer();
      notify('Shutdown command sent');
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Shutdown failed', 'error');
    } finally {
      setBusy(null);
    }
  };

  const handleResetStats = async () => {
    const ok = await confirm({
      title: 'Reset all statistics',
      message: 'Permanently delete all recorded IP addresses and user agents from memory and SQLite? This cannot be undone.',
      confirmLabel: 'Reset statistics',
      tone: 'danger',
    });
    if (!ok) return;
    setBusy('reset');
    try {
      await api.resetAllStats();
      notify('All statistics cleared');
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to reset statistics', 'error');
    } finally {
      setBusy(null);
    }
  };

  return (
    <div class="page-stack narrow-page">
      <section class="panel panel-danger">
        <div class="panel-header">
          <h2>Server control</h2>
        </div>
        <div class="panel-body stack-lg">
          <div class="action-row">
            <div>
              <h3>Restart server</h3>
              <p class="muted text-sm">
                Gracefully restarts the tarpit and API servers, flushing pending stats and reloading{' '}
                <code class="mono">config.json</code>.
              </p>
            </div>
            <button
              type="button"
              class="btn btn-warn action-btn"
              disabled={busy !== null}
              onClick={handleRestart}
            >
              {busy === 'restart' ? 'Restarting...' : 'Restart server'}
            </button>
          </div>

          <hr class="section-divider" />

          <div class="action-row">
            <div>
              <h3>Shut down server</h3>
              <p class="muted text-sm">
                Flushes stats and stops the process cleanly. Must be started again from your service
                manager or CLI.
              </p>
            </div>
            <button
              type="button"
              class="btn btn-danger action-btn"
              disabled={busy !== null}
              onClick={handleShutdown}
            >
              {busy === 'shutdown' ? 'Shutting down...' : 'Shut down'}
            </button>
          </div>

          <hr class="section-divider" />

          <div class="action-row">
            <div>
              <h3>Reset all statistics</h3>
              <p class="muted text-sm">
                Permanently deletes all recorded IP addresses and user agents from memory and SQLite.
              </p>
            </div>
            <button
              type="button"
              class="btn btn-danger action-btn"
              disabled={busy !== null}
              onClick={handleResetStats}
            >
              {busy === 'reset' ? 'Clearing...' : 'Reset statistics'}
            </button>
          </div>
        </div>
      </section>
    </div>
  );
}

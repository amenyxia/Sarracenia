import { useEffect } from 'preact/hooks';

export interface ConfirmOptions {
  title: string;
  message: string;
  confirmLabel?: string;
  tone?: 'danger' | 'warn' | 'primary';
}

export type ConfirmFn = (options: ConfirmOptions) => Promise<boolean>;

interface ConfirmDialogProps {
  request: ConfirmOptions | null;
  onResolve: (accepted: boolean) => void;
}

export function ConfirmDialog({ request, onResolve }: ConfirmDialogProps) {
  useEffect(() => {
    if (!request) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onResolve(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [request, onResolve]);

  if (!request) return null;

  const tone = request.tone ?? 'danger';
  const btnClass =
    tone === 'warn' ? 'btn-warn' : tone === 'primary' ? 'btn-primary' : 'btn-danger';

  return (
    <div
      class="modal-backdrop"
      onClick={() => onResolve(false)}
      role="alertdialog"
      aria-modal="true"
      aria-labelledby="confirm-dialog-title"
      aria-describedby="confirm-dialog-desc"
    >
      <div class="modal-panel confirm-modal" onClick={(e) => e.stopPropagation()}>
        <div class="panel-header">
          <h2 id="confirm-dialog-title">{request.title}</h2>
        </div>
        <div class="panel-body">
          <p id="confirm-dialog-desc" class="muted">
            {request.message}
          </p>
        </div>
        <div class="table-footer">
          <button
            type="button"
            class="btn btn-secondary btn-sm"
            onClick={() => onResolve(false)}
          >
            Cancel
          </button>
          <button
            type="button"
            class={`btn btn-sm ${btnClass}`}
            autoFocus
            onClick={() => onResolve(true)}
          >
            {request.confirmLabel ?? 'Confirm'}
          </button>
        </div>
      </div>
    </div>
  );
}

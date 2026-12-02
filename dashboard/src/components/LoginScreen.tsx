import { useState } from 'preact/hooks';
import { LogoIcon } from './Icons';

interface LoginScreenProps {
  onLogin: (apiKey: string) => Promise<void>;
  error: string;
  loading: boolean;
}

export function LoginScreen({ onLogin, error, loading }: LoginScreenProps) {
  const [apiKey, setApiKey] = useState('');

  const handleSubmit = async (e: Event) => {
    e.preventDefault();
    if (!apiKey.trim() || loading) return;
    await onLogin(apiKey.trim());
  };

  return (
    <div class="login-shell">
      <div class="login-panel">
        <div class="login-brand">
          <LogoIcon className="login-logo" />
          <div>
            <h1>Sarracenia</h1>
            <p class="muted">Enter your API key to continue.</p>
          </div>
        </div>
        <form onSubmit={handleSubmit} class="stack-md">
          <div class="field">
            <label for="api-key-input">API key</label>
            <input
              id="api-key-input"
              type="password"
              value={apiKey}
              onInput={(e) => setApiKey((e.currentTarget as HTMLInputElement).value)}
              placeholder="sarr_..."
              autoComplete="current-password"
              required
              autoFocus
            />
          </div>
          {error && <p class="form-error">{error}</p>}
          <button type="submit" class="btn btn-primary" disabled={loading}>
            {loading ? 'Signing in...' : 'Sign in'}
          </button>
        </form>
      </div>
    </div>
  );
}

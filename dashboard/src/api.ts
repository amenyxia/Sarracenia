import {
  APIKeyInfo,
  AppConfig,
  AuthMeResponse,
  CreateKeyResponse,
  GlobalStatsSummary,
  IPStatEntry,
  MarkovModel,
  SortDir,
  StatsListResult,
  TrainingStatus,
  UAStatEntry,
  VersionInfo,
} from './types';

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export interface StatsQueryOptions {
  sort: string;
  dir: SortDir;
  q: string;
  activeWithin?: number;
  limit: number;
  offset: number;
}

export class ApiClient {
  private apiKey: string;
  private onUnauthorized: () => void;

  constructor(apiKey: string, onUnauthorized: () => void) {
    this.apiKey = apiKey;
    this.onUnauthorized = onUnauthorized;
  }

  private async requestRaw(endpoint: string, options: RequestInit = {}): Promise<Response> {
    const headers = new Headers(options.headers);
    headers.set('sarr-auth', this.apiKey);
    if (
      options.body !== undefined &&
      !(options.body instanceof FormData) &&
      !headers.has('Content-Type')
    ) {
      headers.set('Content-Type', 'application/json');
    }

    const response = await fetch(endpoint, { ...options, headers });
    if (!response.ok) {
      if (response.status === 401) {
        this.onUnauthorized();
        throw new ApiError(401, 'Session expired. Sign in again.');
      }
      let message = `Request failed (${response.status})`;
      try {
        const data = (await response.json()) as { error?: string };
        if (data.error) message = data.error;
      } catch {
        // Non-JSON error body
      }
      throw new ApiError(response.status, message);
    }
    return response;
  }

  private async requestJSON<T>(endpoint: string, options: RequestInit = {}): Promise<T> {
    const res = await this.requestRaw(endpoint, options);
    return (await res.json()) as T;
  }

  // Stats
  getVersion(): Promise<VersionInfo> {
    return this.requestJSON<VersionInfo>('/api/server/version');
  }

  getStatsSummary(activeWithinSec: number): Promise<GlobalStatsSummary> {
    const qs = new URLSearchParams({ active_within: String(activeWithinSec) });
    return this.requestJSON<GlobalStatsSummary>(`/api/stats/summary?${qs}`);
  }

  async getIPStats(opts: StatsQueryOptions): Promise<StatsListResult<IPStatEntry>> {
    const qs = buildStatsParams(opts);
    const res = await this.requestRaw(`/api/stats/top_ips?${qs}`);
    const total = parseInt(res.headers.get('X-Total-Count') || '0', 10);
    const items = ((await res.json()) as IPStatEntry[] | null) ?? [];
    return { items, total: Number.isNaN(total) ? items.length : total };
  }

  async getUAStats(opts: StatsQueryOptions): Promise<StatsListResult<UAStatEntry>> {
    const qs = buildStatsParams(opts);
    const res = await this.requestRaw(`/api/stats/top_user_agents?${qs}`);
    const total = parseInt(res.headers.get('X-Total-Count') || '0', 10);
    const items = ((await res.json()) as UAStatEntry[] | null) ?? [];
    return { items, total: Number.isNaN(total) ? items.length : total };
  }

  async resetAllStats(): Promise<void> {
    await this.requestRaw('/api/stats/all', { method: 'DELETE' });
  }

  // Whitelist
  async getWhitelist(type: 'ip' | 'useragent'): Promise<string[]> {
    const data = await this.requestJSON<string[] | null>(`/api/whitelist/${type}`);
    return data ?? [];
  }

  async addWhitelist(type: 'ip' | 'useragent', value: string): Promise<void> {
    await this.requestRaw(`/api/whitelist/${type}`, {
      method: 'POST',
      body: JSON.stringify({ value }),
    });
  }

  async removeWhitelist(type: 'ip' | 'useragent', value: string): Promise<void> {
    await this.requestRaw(`/api/whitelist/${type}`, {
      method: 'DELETE',
      body: JSON.stringify({ value }),
    });
  }

  // Blacklist
  async getBlacklist(type: 'ip' | 'useragent'): Promise<string[]> {
    const data = await this.requestJSON<string[] | null>(`/api/blacklist/${type}`);
    return data ?? [];
  }

  async addBlacklist(type: 'ip' | 'useragent', value: string): Promise<void> {
    await this.requestRaw(`/api/blacklist/${type}`, {
      method: 'POST',
      body: JSON.stringify({ value }),
    });
  }

  async removeBlacklist(type: 'ip' | 'useragent', value: string): Promise<void> {
    await this.requestRaw(`/api/blacklist/${type}`, {
      method: 'DELETE',
      body: JSON.stringify({ value }),
    });
  }

  // Templates
  async getTemplates(): Promise<string[]> {
    const data = await this.requestJSON<string[] | null>('/api/templates');
    return data ?? [];
  }

  async getTemplateContent(name: string): Promise<string> {
    const res = await this.requestRaw(`/api/templates/${encodeURIComponent(name)}`, {
      headers: { 'Content-Type': 'text/plain' },
    });
    return res.text();
  }

  async saveTemplate(name: string, content: string): Promise<void> {
    await this.requestRaw(`/api/templates/${encodeURIComponent(name)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'text/plain' },
      body: content,
    });
  }

  async deleteTemplate(name: string): Promise<void> {
    await this.requestRaw(`/api/templates/${encodeURIComponent(name)}`, {
      method: 'DELETE',
    });
  }

  async previewTemplate(name: string, threat: number): Promise<Blob> {
    const qs = new URLSearchParams({ name, threat: String(threat) });
    const res = await this.requestRaw(`/api/templates/preview?${qs}`);
    return res.blob();
  }

  async testTemplate(content: string, threat: number): Promise<Blob> {
    const qs = new URLSearchParams({ threat: String(threat) });
    const res = await this.requestRaw(`/api/templates/test?${qs}`, {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain' },
      body: content,
    });
    return res.blob();
  }

  // Markov
  async getModels(): Promise<MarkovModel[]> {
    const data = await this.requestJSON<MarkovModel[] | null>('/api/markov/models');
    return data ?? [];
  }

  createModel(name: string, order: number): Promise<MarkovModel> {
    return this.requestJSON<MarkovModel>('/api/markov/models', {
      method: 'POST',
      body: JSON.stringify({ name, order }),
    });
  }

  async deleteModel(name: string): Promise<void> {
    await this.requestRaw(`/api/markov/models/${encodeURIComponent(name)}`, {
      method: 'DELETE',
    });
  }

  async trainModel(name: string, file: File): Promise<void> {
    await this.requestRaw(`/api/markov/models/${encodeURIComponent(name)}/train`, {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain' },
      body: file,
    });
  }

  async pruneModel(name: string, minFreq: number): Promise<void> {
    await this.requestRaw(`/api/markov/models/${encodeURIComponent(name)}/prune`, {
      method: 'POST',
      body: JSON.stringify({ minFreq }),
    });
  }

  async exportModel(name: string): Promise<Blob> {
    const res = await this.requestRaw(`/api/markov/models/${encodeURIComponent(name)}/export`);
    return res.blob();
  }

  generateText(
    name: string,
    payload: { maxLength: number; temperature: number; topK: number; startText: string }
  ): Promise<{ text: string }> {
    return this.requestJSON<{ text: string }>(
      `/api/markov/models/${encodeURIComponent(name)}/generate`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      }
    );
  }

  async importModel(file: File): Promise<void> {
    await this.requestRaw('/api/markov/import', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: file,
    });
  }

  async pruneVocabulary(minFreq: number): Promise<void> {
    await this.requestRaw('/api/markov/vocabulary/prune', {
      method: 'POST',
      body: JSON.stringify({ minFreq }),
    });
  }

  getTrainingStatus(): Promise<TrainingStatus> {
    return this.requestJSON<TrainingStatus>('/api/markov/training/status');
  }

  // Auth / API Keys
  async getAPIKeys(): Promise<APIKeyInfo[]> {
    const data = await this.requestJSON<APIKeyInfo[] | null>('/api/auth/keys');
    return data ?? [];
  }

  createAPIKey(description: string, scopes: string[]): Promise<CreateKeyResponse> {
    return this.requestJSON<CreateKeyResponse>('/api/auth/keys', {
      method: 'POST',
      body: JSON.stringify({ description, scopes }),
    });
  }

  async deleteAPIKey(id: number): Promise<void> {
    await this.requestRaw(`/api/auth/keys/${id}`, { method: 'DELETE' });
  }

  // Server config & control
  getConfig(): Promise<AppConfig> {
    return this.requestJSON<AppConfig>('/api/server/config');
  }

  updateConfig(config: AppConfig): Promise<AppConfig> {
    return this.requestJSON<AppConfig>('/api/server/config', {
      method: 'PUT',
      body: JSON.stringify(config),
    });
  }

  async restartServer(): Promise<void> {
    await this.requestRaw('/api/server/restart', { method: 'POST' });
  }

  async shutdownServer(): Promise<void> {
    await this.requestRaw('/api/server/shutdown', { method: 'POST' });
  }
}

export async function verifyApiKey(apiKey: string): Promise<AuthMeResponse> {
  const response = await fetch('/api/auth/me', {
    headers: { 'sarr-auth': apiKey },
  });
  if (!response.ok) {
    throw new Error(`Authentication failed (HTTP ${response.status})`);
  }
  return (await response.json()) as AuthMeResponse;
}

function buildStatsParams(opts: StatsQueryOptions): URLSearchParams {
  const qs = new URLSearchParams({
    sort: opts.sort,
    dir: opts.dir,
    limit: String(opts.limit),
    offset: String(opts.offset),
  });
  if (opts.q.trim()) {
    qs.set('q', opts.q.trim());
  }
  if (opts.activeWithin && opts.activeWithin > 0) {
    qs.set('active_within', String(opts.activeWithin));
  }
  return qs;
}

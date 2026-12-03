export type PageId =
  | 'stats'
  | 'access'
  | 'templates'
  | 'markov'
  | 'keys'
  | 'config'
  | 'application';

export type ToastKind = 'success' | 'error';

export interface ToastMessage {
  id: number;
  text: string;
  kind: ToastKind;
}

export interface AuthMeResponse {
  scopes: string[];
}

export interface VersionInfo {
  version: string;
  commit: string;
  build_date: string;
}

export interface GlobalStatsSummary {
  total_requests: number;
  unique_ips: number;
  unique_user_agents: number;
  active_ips: number;
  active_user_agents: number;
}

export interface IPStatEntry {
  ip_address: string;
  total_hits: number;
  first_seen: string;
  last_seen: string;
}

export interface UAStatEntry {
  user_agent: string;
  total_hits: number;
  first_seen: string;
  last_seen: string;
}

export interface StatsListResult<T> {
  items: T[];
  total: number;
}

export type SortDir = 'asc' | 'desc';

export interface MarkovModel {
  Name: string;
  Order: number;
}

export interface TrainingStatus {
  is_training: boolean;
  model_name: string;
}

export interface APIKeyInfo {
  id: number;
  description: string;
  scopes: string[];
}

export interface CreateKeyResponse {
  id: number;
  raw_key: string;
  scopes: string[];
}

export type JsonValue =
  | string
  | number
  | boolean
  | null
  | JsonValue[]
  | { [key: string]: JsonValue };

export interface AppConfig {
  config_version?: number;
  server_config: Record<string, JsonValue>;
  template_config: Record<string, JsonValue>;
  threat_config: Record<string, JsonValue>;
}

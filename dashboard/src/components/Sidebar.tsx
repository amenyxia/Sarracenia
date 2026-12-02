import { ComponentChildren } from 'preact';
import { PageId } from '../types';
import {
  ConfigNavIcon,
  KeysNavIcon,
  LogoIcon,
  LogoutIcon,
  MarkovNavIcon,
  ServerNavIcon,
  SettingsIcon,
  StatsNavIcon,
  TemplatesNavIcon,
  WhitelistNavIcon,
} from './Icons';

export interface NavItem {
  id: PageId;
  label: string;
  scope: string;
  section: 'monitor' | 'admin';
  icon: () => ComponentChildren;
}

export const NAV_ITEMS: NavItem[] = [
  { id: 'stats', label: 'Statistics', scope: 'stats:read', section: 'monitor', icon: StatsNavIcon },
  { id: 'access', label: 'Access lists', scope: 'access:read', section: 'monitor', icon: WhitelistNavIcon },
  { id: 'templates', label: 'Templates', scope: 'templates:read', section: 'monitor', icon: TemplatesNavIcon },
  { id: 'markov', label: 'Markov models', scope: 'markov:read', section: 'monitor', icon: MarkovNavIcon },
  { id: 'keys', label: 'API keys', scope: 'auth:manage', section: 'admin', icon: KeysNavIcon },
  { id: 'config', label: 'Configuration', scope: 'server:config', section: 'admin', icon: ConfigNavIcon },
  { id: 'application', label: 'Server', scope: 'server:control', section: 'admin', icon: ServerNavIcon },
];

interface SidebarProps {
  activePage: PageId | null;
  visibleItems: NavItem[];
  mobileOpen: boolean;
  onSelect: (page: PageId) => void;
  onCloseMobile: () => void;
  onOpenSettings: () => void;
  onLogout: () => void;
}

export function Sidebar({
  activePage,
  visibleItems,
  mobileOpen,
  onSelect,
  onCloseMobile,
  onOpenSettings,
  onLogout,
}: SidebarProps) {
  const monitorItems = visibleItems.filter((i) => i.section === 'monitor');
  const adminItems = visibleItems.filter((i) => i.section === 'admin');

  return (
    <>
      {mobileOpen && <div class="mobile-backdrop" onClick={onCloseMobile} />}
      <aside class={`sidebar ${mobileOpen ? 'open' : ''}`}>
        <div class="sidebar-brand">
          <LogoIcon className="sidebar-logo" />
          <span class="sidebar-title">Sarracenia</span>
        </div>

        <nav class="sidebar-nav" aria-label="Primary">
          {monitorItems.map((item) => (
            <button
              key={item.id}
              type="button"
              class={`nav-item ${activePage === item.id ? 'active' : ''}`}
              onClick={() => onSelect(item.id)}
            >
              {item.icon()}
              <span>{item.label}</span>
            </button>
          ))}

          {monitorItems.length > 0 && adminItems.length > 0 && <hr class="sidebar-divider" />}

          {adminItems.map((item) => (
            <button
              key={item.id}
              type="button"
              class={`nav-item ${activePage === item.id ? 'active' : ''}`}
              onClick={() => onSelect(item.id)}
            >
              {item.icon()}
              <span>{item.label}</span>
            </button>
          ))}
        </nav>

        <div class="sidebar-footer">
          <button
            type="button"
            class="btn btn-ghost btn-sm sidebar-footer-btn"
            onClick={onOpenSettings}
          >
            <SettingsIcon />
            <span>Settings</span>
          </button>
          <button
            type="button"
            class="btn btn-ghost btn-sm sidebar-footer-btn"
            onClick={onLogout}
          >
            <LogoutIcon />
            <span>Sign out</span>
          </button>
        </div>
      </aside>
    </>
  );
}

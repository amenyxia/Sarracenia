export function LogoIcon({ className = 'icon-logo' }: { className?: string }) {
  return (
    <svg class={className} viewBox="12 4 104 122" fill="none" aria-hidden="true">
      <path d="M 64 10 L 19 26 V 62 C 19 92, 39 110, 64 120 Z" fill="currentColor" fill-opacity="0.24" />
      <path d="M 64 10 L 109 26 V 62 C 109 92, 89 110, 64 120 Z" fill="currentColor" fill-opacity="0.09" />
      <path
        d="M 64 10 L 109 26 V 62 C 109 92, 89 110, 64 120 C 39 110, 19 92, 19 62 V 26 Z"
        stroke="currentColor"
        stroke-width="6.5"
        stroke-linejoin="round"
      />
      <g transform="translate(24, 24) scale(0.625)">
        <path
          d="M 100 31 C 91 16, 73 11, 53 15 C 33 19, 22 33, 25 49 C 28 61, 41 68, 63 72 L 79 75 C 73 65, 61 60, 45 56 C 39 54, 38 46, 42 40 C 47 32, 60 28, 74 31 C 84 33, 93 35, 100 31 Z"
          fill="currentColor"
        />
        <path
          d="M 28 97 C 37 112, 55 117, 75 113 C 95 109, 106 95, 103 79 C 100 67, 87 60, 65 56 L 49 53 C 55 63, 67 68, 83 72 C 89 74, 90 82, 86 88 C 81 96, 68 100, 54 97 C 44 95, 35 93, 28 97 Z"
          fill="currentColor"
          fill-opacity="0.64"
        />
      </g>
    </svg>
  );
}

// Navigation icons — unified 24x24 grid, 1.75px stroke, rounded caps & joins.

export function StatsNavIcon() {
  return (
    <svg class="icon icon-nav" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" aria-hidden="true">
      <path stroke-linecap="round" stroke-linejoin="round" d="M4 19h16" />
      <rect x="5.5" y="12" width="3" height="7" rx="0.75" />
      <rect x="10.5" y="8" width="3" height="11" rx="0.75" />
      <rect x="15.5" y="4.5" width="3" height="14.5" rx="0.75" />
    </svg>
  );
}

export function WhitelistNavIcon() {
  return (
    <svg class="icon icon-nav" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" aria-hidden="true">
      <path stroke-linecap="round" stroke-linejoin="round" d="M12 3.5 19 6.5v5.25c0 4.2-2.9 7.5-7 8.75-4.1-1.25-7-4.55-7-8.75V6.5l7-3Z" />
      <path stroke-linecap="round" stroke-linejoin="round" d="m9.25 12 2 2 3.75-4" />
    </svg>
  );
}

export function TemplatesNavIcon() {
  return (
    <svg class="icon icon-nav" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" aria-hidden="true">
      <path stroke-linecap="round" stroke-linejoin="round" d="M7 3.75h7l4.25 4.25v11.25a1.5 1.5 0 0 1-1.5 1.5H7a1.5 1.5 0 0 1-1.5-1.5v-14a1.5 1.5 0 0 1 1.5-1.5Z" />
      <path stroke-linecap="round" stroke-linejoin="round" d="M14 3.75V8h4.25M9.5 13l-1.5 1.5L9.5 16m5-3 1.5 1.5-1.5 1.5" />
    </svg>
  );
}

export function MarkovNavIcon() {
  return (
    <svg class="icon icon-nav" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" aria-hidden="true">
      <circle cx="6" cy="7" r="2.25" />
      <circle cx="18" cy="7" r="2.25" />
      <circle cx="12" cy="17.5" r="2.25" />
      <path stroke-linecap="round" d="M8.25 7h7.5M7.2 8.95l3.6 6.6M16.8 8.95l-3.6 6.6" />
    </svg>
  );
}

export function KeysNavIcon() {
  return (
    <svg class="icon icon-nav" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" aria-hidden="true">
      <circle cx="8.5" cy="12" r="3.75" />
      <path stroke-linecap="round" stroke-linejoin="round" d="M12.25 12H20.5m-3.25 0v3m3.25-3v2.5" />
    </svg>
  );
}

export function ConfigNavIcon() {
  return (
    <svg class="icon icon-nav" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" aria-hidden="true">
      <path stroke-linecap="round" d="M4 7h4m4 0h8M4 12h10m4 0h2M4 17h6m4 0h6" />
      <circle cx="10" cy="7" r="2" />
      <circle cx="16" cy="12" r="2" />
      <circle cx="12" cy="17" r="2" />
    </svg>
  );
}

export function ServerNavIcon() {
  return (
    <svg class="icon icon-nav" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" aria-hidden="true">
      <rect x="3.75" y="3.75" width="16.5" height="6" rx="1.5" />
      <rect x="3.75" y="14.25" width="16.5" height="6" rx="1.5" />
      <circle cx="7.5" cy="6.75" r="1.1" fill="currentColor" stroke="none" />
      <circle cx="7.5" cy="17.25" r="1.1" fill="currentColor" stroke="none" />
      <path stroke-linecap="round" d="M13 6.75h3.5M13 17.25h3.5" />
    </svg>
  );
}

export function SettingsIcon() {
  return (
    <svg class="icon icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" aria-hidden="true">
      <circle cx="12" cy="12" r="3" />
      <path
        stroke-linecap="round"
        stroke-linejoin="round"
        d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.08a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.08a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z"
      />
    </svg>
  );
}

export function LogoutIcon() {
  return (
    <svg class="icon icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" aria-hidden="true">
      <path stroke-linecap="round" stroke-linejoin="round" d="M15 4.5H7.5a2 2 0 0 0-2 2v11a2 2 0 0 0 2 2H15" />
      <path stroke-linecap="round" stroke-linejoin="round" d="M11 12h9.5m0 0-3-3m3 3-3 3" />
    </svg>
  );
}

// Action icons

export function RefreshIcon() {
  return (
    <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" aria-hidden="true">
      <path stroke-linecap="round" stroke-linejoin="round" d="M20.5 12a8.5 8.5 0 1 1-8.5-8.5c2.4 0 4.6 1 6.2 2.6L20.5 8" />
      <path stroke-linecap="round" stroke-linejoin="round" d="M20.5 3.5V8H16" />
    </svg>
  );
}

export function CopyIcon() {
  return (
    <svg class="icon icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" aria-hidden="true">
      <rect x="9" y="9" width="11" height="11" rx="2" />
      <path stroke-linecap="round" d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
    </svg>
  );
}

export function CloseIcon() {
  return (
    <svg class="icon icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" aria-hidden="true">
      <path stroke-linecap="round" d="M6 18 18 6M6 6l12 12" />
    </svg>
  );
}

export function MenuIcon() {
  return (
    <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" aria-hidden="true">
      <path stroke-linecap="round" d="M4 7h16M4 12h16M4 17h16" />
    </svg>
  );
}

export function ExternalIcon() {
  return (
    <svg class="icon icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" aria-hidden="true">
      <path stroke-linecap="round" stroke-linejoin="round" d="M13.5 6H6a2 2 0 0 0-2 2v10a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-7.5M14 4h6v6m0-6-8.5 8.5" />
    </svg>
  );
}

export function CheckIcon() {
  return (
    <svg class="icon icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
      <path stroke-linecap="round" stroke-linejoin="round" d="m5 13 4 4L19 7" />
    </svg>
  );
}

export function MoreIcon() {
  return (
    <svg class="icon icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
      <circle cx="5" cy="12" r="1.25" fill="currentColor" stroke="none" />
      <circle cx="12" cy="12" r="1.25" fill="currentColor" stroke="none" />
      <circle cx="19" cy="12" r="1.25" fill="currentColor" stroke="none" />
    </svg>
  );
}

export function ChevronIcon({ open }: { open: boolean }) {
  return (
    <svg
      class={`icon icon-sm chevron-icon ${open ? 'open' : ''}`}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      stroke-width="2"
      aria-hidden="true"
    >
      <path stroke-linecap="round" stroke-linejoin="round" d="m9 6 6 6-6 6" />
    </svg>
  );
}

export function SearchIcon() {
  return (
    <svg class="icon icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" aria-hidden="true">
      <circle cx="11" cy="11" r="6.5" />
      <path stroke-linecap="round" d="m16 16 4 4" />
    </svg>
  );
}

export function BanIcon() {
  return (
    <svg class="icon icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" aria-hidden="true">
      <circle cx="12" cy="12" r="8.5" />
      <path stroke-linecap="round" d="m6 6 12 12" />
    </svg>
  );
}

export function GripIcon() {
  return (
    <svg class="icon icon-sm" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
      <circle cx="9" cy="6.5" r="1.5" />
      <circle cx="15" cy="6.5" r="1.5" />
      <circle cx="9" cy="12" r="1.5" />
      <circle cx="15" cy="12" r="1.5" />
      <circle cx="9" cy="17.5" r="1.5" />
      <circle cx="15" cy="17.5" r="1.5" />
    </svg>
  );
}

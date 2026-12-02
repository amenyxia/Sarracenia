export function setCookie(name: string, value: string, days: number): void {
  const date = new Date();
  date.setTime(date.getTime() + days * 24 * 60 * 60 * 1000);
  document.cookie = `${name}=${encodeURIComponent(value)}; expires=${date.toUTCString()}; path=/; SameSite=Strict`;
}

export function getCookie(name: string): string | null {
  const prefix = `${name}=`;
  for (const part of document.cookie.split(';')) {
    const trimmed = part.trim();
    if (trimmed.startsWith(prefix)) {
      return decodeURIComponent(trimmed.slice(prefix.length));
    }
  }
  return null;
}

export function eraseCookie(name: string): void {
  document.cookie = `${name}=; Path=/; Expires=Thu, 01 Jan 1970 00:00:01 GMT;`;
}

export function formatCompactNumber(value: number | null | undefined): string {
  if (value === undefined || value === null) return '0';
  return new Intl.NumberFormat(undefined, {
    notation: 'compact',
    compactDisplay: 'short',
    maximumFractionDigits: 1,
  }).format(value);
}

export function calculateHitRate(
  totalHits: number,
  firstSeen: string,
  lastSeen: string
): number {
  if (!firstSeen || !lastSeen || totalHits <= 1) return 0;
  const durationMs = new Date(lastSeen).getTime() - new Date(firstSeen).getTime();
  if (durationMs < 1000) return Infinity;
  return (totalHits - 1) / (durationMs / 60000);
}

export function formatHitRate(
  totalHits: number,
  firstSeen: string,
  lastSeen: string
): string {
  const rate = calculateHitRate(totalHits, firstSeen, lastSeen);
  if (!Number.isFinite(rate)) return 'Instant';
  if (rate === 0) return '—';
  return `${rate.toFixed(1)}/min`;
}

export interface RecencyInfo {
  level: 'hot' | 'warm' | 'tepid' | 'cold' | 'frozen';
  label: string;
}

export function getRecencyInfo(lastSeen: string): RecencyInfo {
  const secondsAgo = (Date.now() - new Date(lastSeen).getTime()) / 1000;
  if (secondsAgo < 600) return { level: 'hot', label: '< 10m' };
  if (secondsAgo < 3600) return { level: 'warm', label: '< 1h' };
  if (secondsAgo < 86400) return { level: 'tepid', label: '< 24h' };
  if (secondsAgo < 259200) return { level: 'cold', label: '< 3d' };
  return { level: 'frozen', label: '> 3d' };
}

export function formatDateTime(iso: string, use24Hour = false): string {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString(undefined, use24Hour ? { hour12: false } : undefined);
}

export function triggerDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.style.display = 'none';
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  URL.revokeObjectURL(url);
  document.body.removeChild(a);
}

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

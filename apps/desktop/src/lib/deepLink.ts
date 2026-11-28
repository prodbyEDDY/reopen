/** Extracts `url` from `reopen://import?url=<encoded>` (Section 7.2). Returns null if malformed. */
export function parseImportDeepLink(raw: string): string | null {
  const m = /^reopen:\/\/import\/?\?(.*)$/i.exec(raw.trim());
  if (!m) return null;
  let value: string | null = null;
  try {
    value = new URLSearchParams(m[1]).get('url');
  } catch {
    return null;
  }
  const trimmed = value?.trim();
  return trimmed ? trimmed : null;
}

/** Host part of a VPN link or subscription URL — safe to show (no uuid / password / token). */
export function describeVpnLinkHost(link: string): string | null {
  const s = link.trim();
  const http = /^https?:\/\/([^/?#:]+)/i.exec(s);
  if (http) return http[1];
  const withUser = /^[a-z0-9+.-]+:\/\/[^@/?#]*@\[?([^\]/?#:]+)\]?/i.exec(s);
  if (withUser) return withUser[1];
  return null;
}

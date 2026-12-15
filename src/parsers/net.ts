import { isIP } from 'node:net';

export function isIpAddress(value: string): boolean {
  return isIP(value) !== 0;
}

/** Find the first IPv4/IPv6 address among the whitespace- or bracket-separated tokens of free text. */
export function findIp(text: string): string | null {
  for (const token of text.split(/[\s[\]]+/)) {
    if (!token) continue;
    if (isIpAddress(token)) return token;
    const trimmed = token.replace(/[:,;]+$/, '');
    if (trimmed !== token && isIpAddress(trimmed)) return trimmed;
  }
  return null;
}

export function findPort(text: string): number | null {
  const m = /\bport (\d{1,5})\b/.exec(text);
  return m ? Number(m[1]) : null;
}

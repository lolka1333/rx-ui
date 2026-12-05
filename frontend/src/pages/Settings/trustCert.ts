/**
 * What the Root CAs tab and its add dialog both need to say about a
 * certificate: dates, expiry, a fingerprint short enough for a row, and the
 * request that saves the store. Apart from the components so react-refresh
 * keeps hot-reloading them (it rejects a module exporting both).
 */
import type { CertInfo, TrustStoreUpdate, TrustStoreView } from '@/api/types';

const DAY = 86_400;
/** Inside this many days a certificate is flagged as running out. */
export const EXPIRY_WARN_DAYS = 30;

export type Expiry =
  | { kind: 'ok' }
  | { kind: 'soon'; days: number }
  | { kind: 'expired'; days: number }
  | { kind: 'future' };

/** Where `cert` stands against the clock, in whole days. */
export function expiryOf(cert: CertInfo, now = Date.now() / 1000): Expiry {
  if (cert.not_before > now) return { kind: 'future' };
  if (cert.not_after < now) {
    return { kind: 'expired', days: Math.floor((now - cert.not_after) / DAY) };
  }
  const days = Math.ceil((cert.not_after - now) / DAY);
  return days <= EXPIRY_WARN_DAYS ? { kind: 'soon', days } : { kind: 'ok' };
}

export function isExpired(cert: CertInfo, now = Date.now() / 1000): boolean {
  return cert.not_after < now;
}

/** `17.01.2038` in Russian, `01/17/2038` in English. */
export function fmtCertDate(unix: number, locale: string): string {
  return new Intl.DateTimeFormat(locale, {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
  }).format(new Date(unix * 1000));
}

/** The first and last eight bytes: enough to tell two roots apart at a glance,
 *  short enough for a table cell. The full one is a hover away. */
export function shortFingerprint(fp: string): string {
  const parts = fp.split(':');
  if (parts.length <= 16) return fp;
  return `${parts.slice(0, 8).join(':')} … ${parts.slice(-8).join(':')}`;
}

/** The common name inside a distinguished name, or the whole name. */
export function cnOf(dn: string): string {
  const m = /(?:^|,\s*)CN=([^,]+)/.exec(dn);
  return (m?.[1] ?? dn).trim();
}

/** Lower-case haystack for the search box: name, organisation, subject and
 *  the fingerprint both with and without its colons. */
export function searchText(cert: CertInfo): string {
  return [
    cert.name,
    cert.organization ?? '',
    cert.subject,
    cert.fingerprint,
    cert.fingerprint.replaceAll(':', ''),
  ]
    .join('\n')
    .toLowerCase();
}

/** Turns what a page holds back into the request that saves it whole. */
export function toUpdate(view: TrustStoreView): TrustStoreUpdate {
  return {
    custom: view.custom.map((c) => ({ pem: c.pem, enabled: c.enabled })),
    disabled_system: view.disabled_system,
    system_roots: view.system_roots,
    for_panel: view.for_panel,
  };
}

/** A dropped or picked file as PEM text. A `.der` / binary `.cer` arrives as
 *  raw bytes, which the backend reads only as PEM, so it is wrapped here. */
export async function fileToPem(file: File): Promise<string> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  const text = new TextDecoder().decode(bytes);
  if (text.includes('-----BEGIN')) return text;
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  const body = btoa(bin).replace(/.{64}/g, '$&\n').trimEnd();
  return `-----BEGIN CERTIFICATE-----\n${body}\n-----END CERTIFICATE-----\n`;
}

/** Hands `text` to the browser as a file to save. */
export function saveText(text: string, name: string, type = 'application/x-pem-file') {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

/** A file name from a certificate's name: what a person would type. */
export function pemFileName(cert: CertInfo): string {
  const base = cert.name
    .replace(/[^\p{L}\p{N}._-]+/gu, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60);
  return `${base || 'ca'}.pem`;
}

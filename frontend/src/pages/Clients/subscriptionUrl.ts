/** The public `/sub/{token}` URL shown, QR-encoded and copied in the share
 *  modal. Kept out of the component module so it can be tested on its own. */
import type { PanelSettings } from '@/api/types';

/** `sub_link_host` holding a whole origin (`https://sub.example.com`) rather
 *  than a bare host. The backend stores it normalised: no trailing slash, no
 *  path, the scheme's default port dropped. */
export function isSubOrigin(link: string | undefined): boolean {
  return /^https?:\/\//i.test(link?.trim() ?? '');
}

/** Canonical subscription URL the operator should share with end
 *  users. Prefers panel settings over the admin's current `window.
 *  location`:
 *   * `sub_link_host` (when set) is the host of the /sub/ URL itself —
 *     the panel's public domain, which may differ from both the admin
 *     URL and the server address baked into the configs (`sub_host_
 *     override`). Empty ≡ use the current origin's host. A whole origin
 *     there is used as is, scheme and port included — the panel cannot
 *     see the proxy in front of it from here.
 *   * `sub_port` (when non-zero) is the public subscription port; the
 *     admin port may be intentionally restricted by firewall.
 *  Falls back to current origin segments when either field is empty,
 *  which works for single-host self-hosted setups. The two display switches
 *  (`sub_link_hide_port`, `sub_link_force_https`) apply last, to whatever
 *  was built. */
export function buildSubscriptionUrl(
  token: string,
  settings: PanelSettings | undefined,
  here: Pick<Location, 'protocol' | 'hostname' | 'port'> = window.location,
): string {
  const link = settings?.sub_link_host?.trim() ?? '';
  const shown = (url: string) =>
    applyLinkDisplay(url, settings?.sub_link_hide_port ?? false, settings?.sub_link_force_https ?? false);
  if (isSubOrigin(link)) return shown(`${link.replace(/\/+$/, '')}/sub/${token}`);
  // Scheme follows the subscription's OWN TLS (sub_tls_mode), not the panel's:
  // 'off' → plain HTTP (a CDN/tunnel terminates TLS upstream), 'custom' → HTTPS
  // with its own cert, 'inherit' → same as the panel, i.e. the admin's current
  // origin scheme. Deriving it from window.location alone would hand out an
  // http link to a TLS listener (or vice-versa) once the two schemes diverge.
  //
  // sub_tls_mode belongs to the dedicated listener, which only exists at a
  // non-zero sub_port. At port 0 the panel serves /sub/ itself, so its scheme —
  // the current origin's — is the only true one, whatever mode is stored.
  const ownListener = (settings?.sub_port ?? 0) > 0;
  const protocol =
    ownListener && settings?.sub_tls_mode === 'off'
      ? 'http:'
      : ownListener && settings?.sub_tls_mode === 'custom'
        ? 'https:'
        : here.protocol;
  const host = link || here.hostname;
  const port = settings && settings.sub_port > 0
    ? String(settings.sub_port)
    : here.port;
  // Hide the well-known ports (80/443) from the shown URL regardless of scheme:
  // operators publish the subscription behind a standard-port endpoint (a CDN /
  // tunnel on 443), where the client supplies the port implicitly. A non-standard
  // port is kept so a direct link still resolves.
  const portSuffix = port && port !== '80' && port !== '443' ? `:${port}` : '';
  return shown(`${protocol}//${host}${portSuffix}/sub/${token}`);
}

/** Settings → Subscription's two switches. A panel clients reach directly
 *  needs the link exactly as built; behind a reverse proxy on 443 it wants
 *  https and no port — so neither is assumed. Forcing https keeps a custom
 *  port (hiding it is the other switch's job) but drops one that becomes the
 *  scheme's default, as `URL` does. */
export function applyLinkDisplay(url: string, hidePort: boolean, forceHttps: boolean): string {
  if (!hidePort && !forceHttps) return url;
  const u = new URL(url);
  if (forceHttps) u.protocol = 'https:';
  if (hidePort) u.port = '';
  return u.toString();
}

import { describe, expect, it } from 'vitest';
import type { PanelSettings } from '@/api/types';
import { buildSubscriptionUrl, isSubOrigin } from './subscriptionUrl';

// The admin opened the panel on plain HTTP and its own port — the case where a
// guessed link is wrong for clients behind a proxy on 443.
const here = { protocol: 'http:', hostname: 'rx3.example.net', port: '8080' };
const settings = (over: Partial<PanelSettings>) =>
  ({ sub_link_host: '', sub_port: 0, sub_tls_mode: 'inherit', ...over }) as PanelSettings;

describe('subscription URL', () => {
  it('guesses from the panel address when nothing is set', () => {
    expect(buildSubscriptionUrl('tok', settings({}), here)).toBe('http://rx3.example.net:8080/sub/tok');
  });

  it('takes only the host from a bare host', () => {
    expect(buildSubscriptionUrl('tok', settings({ sub_link_host: 'sub.example.net' }), here)).toBe(
      'http://sub.example.net:8080/sub/tok',
    );
  });

  it('uses a whole origin as is: scheme and port included', () => {
    expect(buildSubscriptionUrl('tok', settings({ sub_link_host: 'https://rx3.example.net' }), here)).toBe(
      'https://rx3.example.net/sub/tok',
    );
    expect(
      buildSubscriptionUrl('tok', settings({ sub_link_host: 'https://rx3.example.net/', sub_port: 2096 }), here),
    ).toBe('https://rx3.example.net/sub/tok');
    expect(buildSubscriptionUrl('tok', settings({ sub_link_host: 'http://203.0.113.9:8443' }), here)).toBe(
      'http://203.0.113.9:8443/sub/tok',
    );
  });

  it('tells an origin from a host', () => {
    expect(isSubOrigin('https://a.example')).toBe(true);
    expect(isSubOrigin(' HTTP://a.example ')).toBe(true);
    expect(isSubOrigin('a.example')).toBe(false);
    expect(isSubOrigin(undefined)).toBe(false);
  });
});

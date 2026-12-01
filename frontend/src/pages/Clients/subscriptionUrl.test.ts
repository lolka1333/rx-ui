import { describe, expect, it } from 'vitest';
import type { PanelSettings } from '@/api/types';
import { applyLinkDisplay, buildSubscriptionUrl, isSubOrigin } from './subscriptionUrl';

// The admin opened the panel on plain HTTP and its own port — the case where a
// guessed link is wrong for clients behind a proxy on 443.
const here = { protocol: 'http:', hostname: 'rx3.example.net', port: '8080' };
const settings = (over: Partial<PanelSettings>) =>
  ({
    sub_link_host: '',
    sub_link_hide_port: false,
    sub_link_force_https: false,
    sub_port: 0,
    sub_tls_mode: 'inherit',
    ...over,
  }) as PanelSettings;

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

describe('hide port / always https', () => {
  it('leave the link as built while off', () => {
    expect(applyLinkDisplay('http://a.example:8080/sub/tok', false, false)).toBe('http://a.example:8080/sub/tok');
  });

  it('hide the port, force https, or both', () => {
    expect(applyLinkDisplay('http://a.example:8080/sub/tok', true, false)).toBe('http://a.example/sub/tok');
    expect(applyLinkDisplay('http://a.example:8080/sub/tok', false, true)).toBe('https://a.example:8080/sub/tok');
    expect(applyLinkDisplay('http://a.example:8080/sub/tok', true, true)).toBe('https://a.example/sub/tok');
  });

  it('drop a port that becomes the default with the scheme', () => {
    expect(applyLinkDisplay('http://a.example:443/sub/tok', false, true)).toBe('https://a.example/sub/tok');
  });

  it('come from the settings, on a guessed link and on an origin alike', () => {
    const both = { sub_link_hide_port: true, sub_link_force_https: true };
    expect(buildSubscriptionUrl('tok', settings(both), here)).toBe('https://rx3.example.net/sub/tok');
    expect(buildSubscriptionUrl('tok', settings({ ...both, sub_link_host: 'http://203.0.113.9:8443' }), here)).toBe(
      'https://203.0.113.9/sub/tok',
    );
    expect(buildSubscriptionUrl('tok', settings({ sub_link_hide_port: true }), here)).toBe('http://rx3.example.net/sub/tok');
  });
});

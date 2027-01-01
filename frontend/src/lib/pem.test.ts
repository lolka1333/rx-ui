import { describe, expect, it } from 'vitest';
import { firstPemCert } from './pem';

const cert = (body: string) => `-----BEGIN CERTIFICATE-----\n${body}\n-----END CERTIFICATE-----`;
const KEY = '-----BEGIN PRIVATE KEY-----\nMIGH\n-----END PRIVATE KEY-----';

describe('firstPemCert', () => {
  it('takes the leaf of a chain and leaves everything else behind', () => {
    expect(firstPemCert(`${cert('LEAF+/=')}\n${cert('CA')}\n`)).toBe(cert('LEAF+/='));
    // A combined file: the key in front must not travel with the request.
    expect(firstPemCert(`${KEY}\n${cert('LEAF')}`)).toBe(cert('LEAF'));
    expect(firstPemCert(cert('LEAF').replaceAll('\n', '\r\n'))).toContain('LEAF');
  });

  it('is null until the block is complete', () => {
    for (const text of ['', KEY, '-----BEGIN CERTIFICATE-----\nMIIB', '/etc/ssl/fullchain.pem']) {
      expect(firstPemCert(text)).toBeNull();
    }
  });
});

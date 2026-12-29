import { describe, expect, it } from 'vitest';
import { generateKeys, signJwt, verifyJwt } from '../src/crypto-utils.js';
import { encodeText } from '../src/jwt-core.js';
import {
  EC_KEYS,
  HMAC_SECRET,
  RFC_HS256,
  RFC_UNSECURED,
  RSA_KEYS,
} from './test-vectors.js';

const claims = { sub: '1234', name: 'Ada' };
const CASES = [
  ['HS256', HMAC_SECRET, HMAC_SECRET],
  ['HS384', HMAC_SECRET, HMAC_SECRET],
  ['HS512', HMAC_SECRET, HMAC_SECRET],
  ['RS256', RSA_KEYS.privateKey, RSA_KEYS.publicKey],
  ['ES256', EC_KEYS.privateKey, EC_KEYS.publicKey],
];
const sign = (alg, key) => signJwt({ alg, typ: 'JWT' }, claims, key);
const flip = (text, i) => text.slice(0, i) + (text[i] === 'A' ? 'B' : 'A') + text.slice(i + 1);

describe.each(CASES)('%s', (alg, signingKey, verifyingKey) => {
  it('verifies its own signature', async () => {
    const token = await sign(alg, signingKey);
    expect((await verifyJwt(token, verifyingKey)).verified).toBe(true);
  });

  it.each([0, 1])('fails when one character of segment %i changes', async (index) => {
    const parts = (await sign(alg, signingKey)).split('.');
    parts[index] = flip(parts[index], 5);
    expect((await verifyJwt(parts.join('.'), verifyingKey)).verified).toBe(false);
  });

  it('fails when the payload is swapped for another valid one', async () => {
    const [head, , signature] = (await sign(alg, signingKey)).split('.');
    const forged = `${head}.${encodeText('{"sub":"admin"}')}.${signature}`;
    expect((await verifyJwt(forged, verifyingKey)).verified).toBe(false);
  });
});

describe('secrets', () => {
  it('verifies the RFC 7515 A.1 vector with its Base64URL key', async () => {
    const result = await verifyJwt(RFC_HS256.token, RFC_HS256.secretBase64Url, {
      secretIsBase64Url: true,
    });
    expect(result.verified).toBe(true);
  });

  it('fails when a Base64URL secret is read as plain text', async () => {
    expect((await verifyJwt(RFC_HS256.token, RFC_HS256.secretBase64Url)).verified).toBe(false);
  });

  it('treats encoded and plain forms of one secret as the same key', async () => {
    const token = await sign('HS256', HMAC_SECRET);
    const encoded = encodeText(HMAC_SECRET);
    expect((await verifyJwt(token, encoded, { secretIsBase64Url: true })).verified).toBe(true);
    expect((await verifyJwt(token, encoded)).verified).toBe(false);
  });

  it.each(['wrong-secret', ''])('fails with secret %j', async (secret) => {
    expect((await verifyJwt(await sign('HS256', HMAC_SECRET), secret)).verified).toBe(false);
  });

  it('refuses to sign with an empty secret', async () => {
    await expect(sign('HS256', '')).rejects.toThrow('Secret is empty');
  });
});

describe('attacks and misuse', () => {
  it.each(['', HMAC_SECRET])('never verifies alg none (key %j)', async (key) => {
    expect((await verifyJwt(RFC_UNSECURED, key)).verified).toBe(false);
  });

  it.each(['none', 'None', 'NONE'])('never verifies alg %s with a signature', async (alg) => {
    const [, body, signature] = (await sign('HS256', HMAC_SECRET)).split('.');
    const token = `${encodeText(JSON.stringify({ alg }))}.${body}.${signature}`;
    expect((await verifyJwt(token, HMAC_SECRET)).verified).toBe(false);
  });

  it('blocks RS256 to HS256 algorithm confusion', async () => {
    await expect(sign('HS256', RSA_KEYS.publicKey)).rejects.toThrow('PEM key');
    const token = await sign('HS256', HMAC_SECRET);
    expect((await verifyJwt(token, RSA_KEYS.publicKey)).reason).toMatch('PEM key');
  });

  it('honours an expected algorithm', async () => {
    const token = await sign('HS256', HMAC_SECRET);
    const result = await verifyJwt(token, HMAC_SECRET, { algorithm: 'RS256' });
    expect(result.verified).toBe(false);
  });

  it.each(['HS999', 'constructor', 'PS256'])('rejects unsupported alg %s', async (alg) => {
    await expect(sign(alg, HMAC_SECRET)).rejects.toThrow('Unsupported algorithm');
  });

  it('fails with another key pair', async () => {
    const other = await generateKeys('RS256');
    const token = await sign('RS256', RSA_KEYS.privateKey);
    expect((await verifyJwt(token, other.publicKey)).verified).toBe(false);
  });

  it.each(['not a pem', EC_KEYS.publicKey])('fails cleanly on an unusable key', async (key) => {
    const token = await sign('RS256', RSA_KEYS.privateKey);
    await expect(verifyJwt(token, key)).resolves.toMatchObject({ verified: false });
  });
});

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  JwtError,
  base64UrlToBytes,
  bytesToBase64Url,
  decodeText,
  describeClaims,
  encodeText,
  findSensitiveFields,
  parseJwt,
  validateClaims,
} from '../src/jwt-core.js';
import { RFC_HS256, RFC_UNSECURED } from './test-vectors.js';

const header = encodeText('{"alg":"HS256"}');
const payload = encodeText('{"sub":"1"}');

describe('RFC vectors', () => {
  it('decodes the HS256 sample', () => {
    const parsed = parseJwt(RFC_HS256.token);
    expect(parsed.header).toEqual({ typ: 'JWT', alg: 'HS256' });
    expect(parsed.payload).toEqual(RFC_HS256.payload);
  });

  it('decodes the unsecured sample', () => {
    expect(parseJwt(RFC_UNSECURED)).toMatchObject({ header: { alg: 'none' }, signature: '' });
  });
});

describe('Base64URL', () => {
  it('uses - and _ instead of + and /', () => {
    const bytes = new Uint8Array([251, 255, 254]);
    expect(bytesToBase64Url(bytes)).toBe('-__-');
    expect(base64UrlToBytes('-__-')).toEqual(bytes);
  });

  it.each([
    ['Zg', 'f'],
    ['Zg==', 'f'],
    ['Zm8', 'fo'],
    ['Zm8=', 'fo'],
    ['Zm9v', 'foo'],
  ])('decodes %s with or without padding', (input, expected) => {
    expect(decodeText(input)).toBe(expected);
  });

  it('round-trips emojis and accented names', () => {
    const claims = { name: 'Zoë Ñúñez', mood: '🚀👩‍💻' };
    const token = `${header}.${encodeText(JSON.stringify(claims))}.c2ln`;
    expect(parseJwt(token).payload).toEqual(claims);
  });

  it.each(['a', 'ab+/', 'ab cd', 'Zg=', 'Z===', 'Zh'])('rejects malformed input %j', (input) => {
    expect(() => base64UrlToBytes(input)).toThrow(JwtError);
  });

  it('rejects bytes that are not UTF-8', () => {
    expect(() => decodeText(bytesToBase64Url(new Uint8Array([0xc3, 0x28])))).toThrow('UTF-8');
  });
});

describe('structural validation', () => {
  it.each([
    ['one segment', header, 'found 1'],
    ['two segments', `${header}.${payload}`, 'found 2'],
    ['four segments', `${header}.${payload}.c2ln.c2ln`, 'found 4'],
    ['empty header', `.${payload}.c2ln`, 'Header segment is empty'],
    ['empty payload', `${header}..c2ln`, 'Payload segment is empty'],
    ['header..signature', `${header}..signature`, 'Payload segment is empty'],
    ['empty signature', `${header}.${payload}.`, 'Signature segment is empty'],
    ['non-JSON header', `${encodeText('nope')}.${payload}.c2ln`, 'Header is not valid JSON'],
    ['non-JSON payload', `${header}.${encodeText('{x')}.c2ln`, 'Payload is not valid JSON'],
    ['array payload', `${header}.${encodeText('[1]')}.c2ln`, 'must be a JSON object'],
    ['null header', `${encodeText('null')}.${payload}.c2ln`, 'must be a JSON object'],
    ['missing alg', `${encodeText('{"typ":"JWT"}')}.${payload}.c2ln`, 'missing the "alg"'],
    ['numeric alg', `${encodeText('{"alg":1}')}.${payload}.c2ln`, 'missing the "alg"'],
    ['bad signature text', `${header}.${payload}.***`, 'Invalid Base64URL'],
    ['blank token', '   ', 'Token is empty'],
  ])('rejects %s', (_, token, message) => {
    expect(() => parseJwt(token)).toThrow(message);
  });
});

describe('time claims', () => {
  const NOW = 1_800_000_000;
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW * 1000);
  });
  afterEach(() => vi.useRealTimers());

  it('accepts a token inside its window', () => {
    expect(validateClaims({ nbf: NOW - 60, exp: NOW + 60 })).toMatchObject({ valid: true });
  });

  it('treats the exp second itself as expired', () => {
    expect(validateClaims({ exp: NOW }).expired).toBe(true);
    expect(validateClaims({ exp: NOW + 1 }).expired).toBe(false);
  });

  it('expires as the clock advances', () => {
    const claims = { exp: NOW + 10 };
    expect(validateClaims(claims).valid).toBe(true);
    vi.advanceTimersByTime(10_000);
    expect(validateClaims(claims).expired).toBe(true);
  });

  it('flags a future nbf', () => {
    expect(validateClaims({ nbf: NOW + 30 })).toMatchObject({ premature: true, valid: false });
  });

  it('applies clock skew to both bounds', () => {
    expect(validateClaims({ exp: NOW - 30 }, { clockSkew: 60 }).valid).toBe(true);
    expect(validateClaims({ nbf: NOW + 30 }, { clockSkew: 60 }).valid).toBe(true);
    expect(validateClaims({ exp: NOW - 90 }, { clockSkew: 60 }).expired).toBe(true);
  });

  it('rejects non-numeric time claims', () => {
    expect(validateClaims({ exp: '9999999999' }).valid).toBe(false);
  });

  it('describes registered claims with readable dates', () => {
    const rows = describeClaims({ iat: 0, aud: ['a', 'b'], custom: 1 });
    expect(rows).toEqual([
      { name: 'aud', label: 'Audience', value: '["a","b"]', date: null },
      { name: 'iat', label: 'Issued at', value: '0', date: '1970-01-01T00:00:00.000Z' },
    ]);
  });
});

describe('sensitive field warning', () => {
  it('finds nested names', () => {
    const claims = { user: { Password: 'x' }, list: [{ client_secret: 'y' }], ssn: 1, sub: '1' };
    expect(findSensitiveFields(claims)).toEqual(['user.Password', 'list.0.client_secret', 'ssn']);
  });
});

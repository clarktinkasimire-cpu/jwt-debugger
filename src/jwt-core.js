// Pure JWT parsing and claim validation (RFC 7515 / 7519). No DOM, no keys.

export class JwtError extends Error {}

export function bytesToBase64Url(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

// Strict on purpose: a lenient decoder accepts several spellings of one signature,
// so an edited token could still verify.
export function base64UrlToBytes(input) {
  if (typeof input !== 'string' || !/^[A-Za-z0-9_-]*={0,2}$/.test(input)) {
    throw new JwtError('Invalid Base64URL characters');
  }
  const body = input.replace(/=+$/, '');
  if (body.length % 4 === 1 || (body !== input && input.length % 4 !== 0)) {
    throw new JwtError('Invalid Base64URL length or padding');
  }
  const base64 = body.replaceAll('-', '+').replaceAll('_', '/');
  const binary = atob(base64.padEnd(Math.ceil(base64.length / 4) * 4, '='));
  const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
  if (bytesToBase64Url(bytes) !== body) throw new JwtError('Non-canonical Base64URL');
  return bytes;
}

export function encodeText(text) {
  return bytesToBase64Url(new TextEncoder().encode(text));
}

export function decodeText(segment) {
  const bytes = base64UrlToBytes(segment);
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw new JwtError('Segment is not valid UTF-8');
  }
}

export function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function decodeJsonSegment(segment, name) {
  if (!segment) throw new JwtError(`${name} segment is empty`);
  let value;
  try {
    value = JSON.parse(decodeText(segment));
  } catch (error) {
    if (error instanceof JwtError) throw new JwtError(`${name}: ${error.message}`);
    throw new JwtError(`${name} is not valid JSON`);
  }
  if (!isPlainObject(value)) throw new JwtError(`${name} must be a JSON object`);
  return value;
}

/** Decode a compact JWS. Throws JwtError; never says anything about authenticity. */
export function parseJwt(token) {
  if (typeof token !== 'string' || !token.trim()) throw new JwtError('Token is empty');
  const segments = token.trim().split('.');
  if (segments.length !== 3) {
    throw new JwtError(`Expected 3 dot-separated segments, found ${segments.length}`);
  }
  const [headerPart, payloadPart, signaturePart] = segments;
  const header = decodeJsonSegment(headerPart, 'Header');
  if (typeof header.alg !== 'string' || !header.alg) {
    throw new JwtError('Header is missing the "alg" field');
  }
  const payload = decodeJsonSegment(payloadPart, 'Payload');
  // An empty signature is only well-formed for unsecured tokens (RFC 7519 section 6).
  if (!signaturePart && header.alg.toLowerCase() !== 'none') {
    throw new JwtError('Signature segment is empty');
  }
  base64UrlToBytes(signaturePart);
  return {
    header,
    payload,
    signature: signaturePart,
    signingInput: `${headerPart}.${payloadPart}`,
    segments,
  };
}

export const REGISTERED_CLAIMS = {
  iss: 'Issuer',
  sub: 'Subject',
  aud: 'Audience',
  exp: 'Expires at',
  nbf: 'Not before',
  iat: 'Issued at',
  jti: 'JWT ID',
};
const TIME_CLAIMS = ['exp', 'nbf', 'iat'];

export function formatTimestamp(seconds) {
  const date = new Date(seconds * 1000);
  return Number.isNaN(date.getTime()) ? 'Invalid date' : date.toISOString();
}

/** Check exp / nbf / iat against the clock. Skew is in seconds. */
export function validateClaims(payload, { clockSkew = 0, now = Date.now() } = {}) {
  const current = Math.floor(now / 1000);
  const errors = [];
  for (const name of TIME_CLAIMS) {
    if (name in payload && !Number.isFinite(payload[name])) {
      errors.push(`"${name}" must be a number of seconds`);
    }
  }
  const expired = Number.isFinite(payload.exp) && current >= payload.exp + clockSkew;
  const premature = Number.isFinite(payload.nbf) && current + clockSkew < payload.nbf;
  if (expired) errors.push('Token has expired');
  if (premature) errors.push('Token is not valid yet');
  return { valid: errors.length === 0, expired, premature, errors };
}

export function describeClaims(payload) {
  return Object.entries(REGISTERED_CLAIMS)
    .filter(([name]) => Object.hasOwn(payload, name))
    .map(([name, label]) => {
      const value = payload[name];
      const isTime = TIME_CLAIMS.includes(name) && Number.isFinite(value);
      const text = typeof value === 'string' ? value : JSON.stringify(value);
      return { name, label, value: text, date: isTime ? formatTimestamp(value) : null };
    });
}

const SENSITIVE = /pass(word|wd)?$|secret|ssn/i;

/** Dotted paths of payload fields that should not travel in a readable token. */
export function findSensitiveFields(value, path = '') {
  if (value === null || typeof value !== 'object') return [];
  return Object.entries(value).flatMap(([key, child]) => {
    const here = path ? `${path}.${key}` : key;
    return [...(SENSITIVE.test(key) ? [here] : []), ...findSensitiveFields(child, here)];
  });
}

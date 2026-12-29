// Signing and verification on Web Crypto, shared by the browser and Node.
import {
  JwtError,
  base64UrlToBytes,
  bytesToBase64Url,
  encodeText,
  isPlainObject,
  parseJwt,
} from './jwt-core.js';

const hmac = (hash) => ({ type: 'hmac', params: { name: 'HMAC', hash } });

export const ALGORITHMS = {
  HS256: hmac('SHA-256'),
  HS384: hmac('SHA-384'),
  HS512: hmac('SHA-512'),
  RS256: {
    type: 'rsa',
    params: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    generate: { modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) },
  },
  ES256: {
    type: 'ec',
    params: { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' },
    generate: {},
  },
};

function getAlgorithm(alg) {
  // hasOwn: "constructor" and friends must not resolve through the prototype.
  if (!Object.hasOwn(ALGORITHMS, alg)) throw new JwtError(`Unsupported algorithm: ${alg}`);
  return ALGORITHMS[alg];
}

function pemToDer(pem, label) {
  const match = String(pem)
    .trim()
    .match(new RegExp(`^-----BEGIN ${label}-----([A-Za-z0-9+/=\\s]+)-----END ${label}-----$`));
  if (!match) throw new JwtError(`Expected a PEM "${label}" block`);
  return Uint8Array.from(atob(match[1].replace(/\s/g, '')), (c) => c.charCodeAt(0));
}

export function derToPem(der, label) {
  const lines = btoa(String.fromCharCode(...new Uint8Array(der))).match(/.{1,64}/g);
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----`;
}

async function importKey(alg, key, usage, { secretIsBase64Url = false } = {}) {
  const { type, params } = getAlgorithm(alg);
  if (!key) throw new JwtError(type === 'hmac' ? 'Secret is empty' : 'Key is empty');

  if (type === 'hmac') {
    // Algorithm confusion: a public key must never double as an HMAC secret.
    if (key.includes('-----BEGIN')) throw new JwtError('A PEM key cannot be used as an HMAC secret');
    const raw = secretIsBase64Url ? base64UrlToBytes(key) : new TextEncoder().encode(key);
    if (!raw.length) throw new JwtError('Secret is empty');
    return crypto.subtle.importKey('raw', raw, params, false, [usage]);
  }

  const [format, label] = usage === 'sign' ? ['pkcs8', 'PRIVATE KEY'] : ['spki', 'PUBLIC KEY'];
  const der = pemToDer(key, label);
  try {
    return await crypto.subtle.importKey(format, der, params, false, [usage]);
  } catch {
    throw new JwtError(`This key cannot be used for ${alg}`);
  }
}

export async function signJwt(header, payload, key, options) {
  if (!isPlainObject(header) || !isPlainObject(payload)) {
    throw new JwtError('Header and payload must be JSON objects');
  }
  const { params } = getAlgorithm(header.alg);
  const cryptoKey = await importKey(header.alg, key, 'sign', options);
  const input = `${encodeText(JSON.stringify(header))}.${encodeText(JSON.stringify(payload))}`;
  const signature = await crypto.subtle.sign(params, cryptoKey, new TextEncoder().encode(input));
  return `${input}.${bytesToBase64Url(new Uint8Array(signature))}`;
}

/**
 * Resolve to { verified, reason }. Never throws and never verifies "none".
 * Only the signature is checked; time claims are validateClaims' job.
 */
export async function verifyJwt(token, key, options = {}) {
  try {
    const { header, signature, signingInput } = parseJwt(token);
    if (header.alg.toLowerCase() === 'none') {
      return { verified: false, reason: 'Unsecured token (alg "none") has no signature' };
    }
    if (options.algorithm && header.alg !== options.algorithm) {
      return { verified: false, reason: `Token uses ${header.alg}, expected ${options.algorithm}` };
    }
    if (header.crit !== undefined) {
      return { verified: false, reason: 'Critical header extensions are not supported' };
    }
    const cryptoKey = await importKey(header.alg, key, 'verify', options);
    const verified = await crypto.subtle.verify(
      getAlgorithm(header.alg).params,
      cryptoKey,
      base64UrlToBytes(signature),
      new TextEncoder().encode(signingInput),
    );
    return { verified, reason: verified ? 'Signature matches' : 'Signature does not match' };
  } catch (error) {
    return { verified: false, reason: error.message };
  }
}

/** Fresh throwaway keys for the "Generate Example" button and for tests. */
export async function generateKeys(alg) {
  const { type, params, generate } = getAlgorithm(alg);
  if (type === 'hmac') {
    const secret = bytesToBase64Url(crypto.getRandomValues(new Uint8Array(64)));
    return { secret };
  }
  const pair = await crypto.subtle.generateKey({ ...params, ...generate }, true, ['sign', 'verify']);
  return {
    publicKey: derToPem(await crypto.subtle.exportKey('spki', pair.publicKey), 'PUBLIC KEY'),
    privateKey: derToPem(await crypto.subtle.exportKey('pkcs8', pair.privateKey), 'PRIVATE KEY'),
  };
}

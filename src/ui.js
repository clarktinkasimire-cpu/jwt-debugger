// DOM wiring only. Token data is inserted with textContent, never innerHTML.
import { ALGORITHMS, generateKeys, signJwt, verifyJwt } from './crypto-utils.js';
import { describeClaims, findSensitiveFields, parseJwt, validateClaims } from './jwt-core.js';

const SEGMENT_COLOURS = ['text-rose-400', 'text-violet-400', 'text-sky-400'];
const pretty = (value) => JSON.stringify(value, null, 2);

export function initUi(doc) {
  const $ = (id) => doc.getElementById(id);
  const el = (tag, text = '', className = '') => {
    const node = doc.createElement(tag);
    node.textContent = text;
    node.className = className;
    return node;
  };

  // Crypto is async: only the newest request may update the screen.
  let signRun = 0;
  let verifyRun = 0;

  const isHmac = () => ALGORITHMS[$('alg').value].type === 'hmac';
  const options = () => ({ secretIsBase64Url: $('secret-base64').checked });
  const say = (text) => ($('message').textContent = text);

  function badge(id, text, tone) {
    $(id).textContent = text;
    $(id).dataset.tone = tone;
  }

  function highlight() {
    const parts = $('token').value.split('.');
    const nodes = parts.flatMap((part, i) => {
      const span = el('span', part, SEGMENT_COLOURS[i] ?? 'text-slate-400');
      return i ? [el('span', '.', 'text-slate-500'), span] : [span];
    });
    // The trailing newline keeps both layers the same height.
    $('highlight').replaceChildren(...nodes, '\n');
    $('highlight').scrollTop = $('token').scrollTop;
  }

  function showClaims(payload) {
    const { expired, premature, errors } = validateClaims(payload, {
      clockSkew: Math.max(0, Number($('skew').value) || 0),
    });
    const sensitive = findSensitiveFields(payload);
    const warnings = [...errors];
    if (sensitive.length) {
      warnings.push(
        `Sensitive field names (${sensitive.join(', ')}): anyone holding the token can read the payload.`,
      );
    }
    $('warnings').replaceChildren(...warnings.map((text) => el('li', text)));

    const rows = describeClaims(payload).map(({ name, label, value, date }) => {
      const row = el('tr', '', 'border-t border-slate-800 align-top');
      let note = date ?? '';
      if (name === 'exp' && expired) note += ' (expired)';
      if (name === 'nbf' && premature) note += ' (not yet valid)';
      row.append(
        el('th', `${name} · ${label}`, 'py-2 pr-4 text-left font-medium'),
        el('td', value, 'py-2 pr-4 font-mono break-all'),
        el('td', note, 'py-2 text-slate-400'),
      );
      return row;
    });
    const table = el('table', '', 'w-full text-sm');
    table.append(...rows);
    $('claims').replaceChildren(rows.length ? table : el('p', 'No registered claims.', 'text-sm'));
  }

  function clearClaims() {
    $('warnings').replaceChildren();
    $('claims').replaceChildren();
  }

  async function verify() {
    const run = ++verifyRun;
    const token = $('token').value.trim();
    const key = isHmac() ? $('secret').value : $('public-key').value;
    try {
      parseJwt(token);
    } catch {
      // Malformed input has no signature to judge; the structure badge covers it.
      return badge('signature', 'Not checked', 'idle');
    }
    const result = await verifyJwt(token, key, { ...options(), algorithm: $('alg').value });
    if (run !== verifyRun) return;
    if (result.verified) badge('signature', 'Signature Verified', 'good');
    else if (!key) badge('signature', 'Enter a key to verify', 'idle');
    else badge('signature', 'Invalid Signature', 'bad');
    $('signature').title = result.reason;
    say(result.verified || !key ? '' : result.reason);
  }

  /** Token changed: decode it into the JSON editors. */
  function decode() {
    signRun++;
    highlight();
    say('');
    const token = $('token').value.trim();
    try {
      const { header, payload } = parseJwt(token);
      $('header').value = pretty(header);
      $('payload').value = pretty(payload);
      if (Object.hasOwn(ALGORITHMS, header.alg)) selectAlgorithm(header.alg);
      badge('structure', 'Valid JWT', 'good');
      showClaims(payload);
    } catch (error) {
      $('header').value = '';
      $('payload').value = '';
      clearClaims();
      badge('structure', token ? 'Invalid Format' : 'No token', token ? 'bad' : 'idle');
      if (token) say(error.message);
    }
    return verify();
  }

  function dropToken(reason) {
    verifyRun++;
    $('token').value = '';
    highlight();
    badge('structure', 'No token', 'idle');
    badge('signature', 'Not checked', 'idle');
    say(reason);
  }

  /** JSON or signing key changed: build and sign a new token. */
  async function encode() {
    const run = ++signRun;
    let header;
    let payload;
    try {
      header = JSON.parse($('header').value);
      payload = JSON.parse($('payload').value);
    } catch {
      clearClaims();
      return dropToken('Header and payload must both be valid JSON.');
    }
    try {
      showClaims(payload ?? {});
      if (Object.hasOwn(ALGORITHMS, header?.alg)) selectAlgorithm(header.alg);
      const key = isHmac() ? $('secret').value : $('private-key').value;
      const token = await signJwt(header, payload, key, options());
      if (run !== signRun) return;
      $('token').value = token;
      highlight();
      badge('structure', 'Valid JWT', 'good');
      say('');
      await verify();
    } catch (error) {
      if (run === signRun) dropToken(error.message);
    }
  }

  function selectAlgorithm(alg) {
    $('alg').value = alg;
    $('hmac-keys').hidden = !isHmac();
    $('pem-keys').hidden = isHmac();
  }

  async function example() {
    const run = ++signRun;
    const alg = $('alg').value;
    const keys = await generateKeys(alg);
    if (run !== signRun) return;
    $('secret').value = keys.secret ?? '';
    $('secret-base64').checked = false;
    $('public-key').value = keys.publicKey ?? '';
    $('private-key').value = keys.privateKey ?? '';
    const now = Math.floor(Date.now() / 1000);
    $('header').value = pretty({ alg, typ: 'JWT' });
    $('payload').value = pretty({
      iss: 'https://auth.example.com',
      sub: 'user-42',
      aud: 'example-api',
      name: 'Zoë 🚀',
      iat: now,
      nbf: now,
      exp: now + 3600,
      jti: crypto.randomUUID(),
    });
    await encode();
  }

  $('alg').replaceChildren(...Object.keys(ALGORITHMS).map((name) => el('option', name)));
  selectAlgorithm('HS256');

  $('token').addEventListener('input', decode);
  $('token').addEventListener('scroll', () => ($('highlight').scrollTop = $('token').scrollTop));
  for (const id of ['header', 'payload', 'private-key']) $(id).addEventListener('input', encode);
  for (const id of ['secret', 'public-key']) $(id).addEventListener('input', verify);
  $('secret-base64').addEventListener('change', verify);
  $('skew').addEventListener('input', () => {
    try {
      showClaims(JSON.parse($('payload').value));
    } catch {
      clearClaims();
    }
  });

  // Choosing an algorithm re-signs the current JSON with that algorithm's key.
  $('alg').addEventListener('change', () => {
    selectAlgorithm($('alg').value);
    try {
      const header = JSON.parse($('header').value);
      $('header').value = pretty({ ...header, alg: $('alg').value });
    } catch {
      return verify();
    }
    return encode();
  });

  $('example').addEventListener('click', example);
  $('copy').addEventListener('click', async () => {
    if (!$('token').value) return say('Nothing to copy.');
    try {
      await navigator.clipboard.writeText($('token').value);
      say('Token copied.');
    } catch {
      say('Copy was blocked by the browser. Select the token and copy it manually.');
    }
  });
  $('clear').addEventListener('click', () => {
    signRun++;
    for (const id of ['token', 'header', 'payload', 'secret', 'public-key', 'private-key']) {
      $(id).value = '';
    }
    $('secret-base64').checked = false;
    clearClaims();
    dropToken('');
  });
  $('toggle').addEventListener('click', () => {
    const showTable = $('claims').hidden;
    $('claims').hidden = !showTable;
    $('payload').hidden = showTable;
    $('toggle').textContent = showTable ? 'Raw JSON' : 'Claims table';
    $('toggle').setAttribute('aria-pressed', String(showTable));
  });

  return example();
}

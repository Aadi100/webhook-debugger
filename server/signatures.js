// Webhook signature verification and signing. All comparisons are over the RAW body bytes
// and use crypto.timingSafeEqual on equal-length digests.
import { createHmac, timingSafeEqual } from 'node:crypto';

export const ALGORITHMS = ['sha256', 'sha1', 'sha512'];

function safeEqual(a, b) {
  if (!Buffer.isBuffer(a) || !Buffer.isBuffer(b) || a.length !== b.length || a.length === 0) return false;
  return timingSafeEqual(a, b);
}

function getHeader(pairs, name) {
  const lname = name.toLowerCase();
  for (const [k, v] of pairs) if (k.toLowerCase() === lname) return String(v);
  return null;
}

function hmac(algo, secret, ...parts) {
  const h = createHmac(algo, secret);
  for (const p of parts) h.update(p);
  return h.digest();
}

function decodeDigest(value, encoding) {
  const v = value.trim();
  if (encoding === 'hex') return /^[0-9a-f]+$/i.test(v) && v.length % 2 === 0 ? Buffer.from(v, 'hex') : null;
  if (/^[A-Za-z0-9+/_-]+={0,2}$/.test(v)) return Buffer.from(v.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  return null;
}

/** Stripe: Stripe-Signature: t=<unix>,v1=<hex>[,v1=...]; signed payload = `${t}.${raw}` */
export function verifyStripe(raw, headers, secret, toleranceSec = 300, nowSec = Math.floor(Date.now() / 1000)) {
  const header = getHeader(headers, 'stripe-signature');
  if (!header) return { valid: false, reason: 'Missing Stripe-Signature header.' };
  let t = null;
  const v1 = [];
  for (const part of header.split(',')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    const k = part.slice(0, i).trim();
    const v = part.slice(i + 1).trim();
    if (k === 't') t = v;
    else if (k === 'v1') v1.push(v);
  }
  if (!t || !/^\d{1,12}$/.test(t)) return { valid: false, reason: 'Stripe-Signature has no valid timestamp (t=).' };
  if (!v1.length) return { valid: false, reason: 'Stripe-Signature has no v1 signature.' };
  const expected = hmac('sha256', secret, `${t}.`, raw);
  let match = false;
  for (const sig of v1) {
    const got = decodeDigest(sig, 'hex');
    if (got && safeEqual(got, expected)) match = true; // no early exit: constant work per candidate
  }
  const ageSeconds = nowSec - Number(t);
  if (!match) return { valid: false, reason: 'Signature mismatch (wrong secret or modified body).', timestamp: Number(t), ageSeconds };
  if (toleranceSec > 0 && Math.abs(ageSeconds) > toleranceSec) {
    return { valid: false, signatureMatches: true, reason: `Signature matches but timestamp is outside the ${toleranceSec}s tolerance (age ${ageSeconds}s). Possible replay.`, timestamp: Number(t), ageSeconds };
  }
  return { valid: true, reason: 'Valid Stripe signature.', timestamp: Number(t), ageSeconds };
}

/** GitHub: X-Hub-Signature-256: sha256=<hex HMAC of raw body> */
export function verifyGitHub(raw, headers, secret) {
  const header = getHeader(headers, 'x-hub-signature-256');
  if (!header) return { valid: false, reason: 'Missing X-Hub-Signature-256 header.' };
  if (!header.startsWith('sha256=')) return { valid: false, reason: 'X-Hub-Signature-256 must start with "sha256=".' };
  const got = decodeDigest(header.slice(7), 'hex');
  const expected = hmac('sha256', secret, raw);
  return safeEqual(got, expected)
    ? { valid: true, reason: 'Valid GitHub signature.' }
    : { valid: false, reason: 'Signature mismatch (wrong secret or modified body).' };
}

/** Generic: <header>: <prefix><digest in hex|base64> where digest = HMAC-<algo>(secret, raw) */
export function verifyGeneric(raw, headers, secret, { header = 'x-signature', algorithm = 'sha256', encoding = 'hex', prefix = '' } = {}) {
  const value = getHeader(headers, header);
  if (!value) return { valid: false, reason: `Missing ${header} header.` };
  let sig = value.trim();
  if (prefix) {
    if (!sig.startsWith(prefix)) return { valid: false, reason: `Signature header does not start with "${prefix}".` };
    sig = sig.slice(prefix.length);
  }
  const got = decodeDigest(sig, encoding);
  if (!got) return { valid: false, reason: `Signature is not valid ${encoding}.` };
  const expected = hmac(algorithm, secret, raw);
  return safeEqual(got, expected)
    ? { valid: true, reason: `Valid HMAC-${algorithm.toUpperCase()} signature.` }
    : { valid: false, reason: 'Signature mismatch (wrong secret, algorithm, encoding or modified body).' };
}

/** Verify according to an endpoint's verification config. */
export function verifyWithConfig(cfg, raw, headers) {
  if (!cfg || cfg.type === 'none') return { status: 'off' };
  if (!cfg.secret) return { status: 'off', reason: 'No secret configured.' };
  let r;
  if (cfg.type === 'stripe') r = verifyStripe(raw, headers, cfg.secret, cfg.toleranceSec ?? 300);
  else if (cfg.type === 'github') r = verifyGitHub(raw, headers, cfg.secret);
  else r = verifyGeneric(raw, headers, cfg.secret, cfg);
  return { status: r.valid ? 'valid' : 'invalid', scheme: cfg.type, ...r };
}

/** Produce signature headers for an outgoing payload using an endpoint's verification config. */
export function signWithConfig(cfg, raw, nowSec = Math.floor(Date.now() / 1000)) {
  if (!cfg || cfg.type === 'none' || !cfg.secret) return [];
  if (cfg.type === 'stripe') {
    return [['Stripe-Signature', `t=${nowSec},v1=${hmac('sha256', cfg.secret, `${nowSec}.`, raw).toString('hex')}`]];
  }
  if (cfg.type === 'github') return [['X-Hub-Signature-256', `sha256=${hmac('sha256', cfg.secret, raw).toString('hex')}`]];
  const digest = hmac(cfg.algorithm || 'sha256', cfg.secret, raw).toString(cfg.encoding === 'base64' ? 'base64' : 'hex');
  return [[cfg.header || 'X-Signature', `${cfg.prefix || ''}${digest}`]];
}

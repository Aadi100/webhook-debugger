// cURL export with POSIX shell-safe single quoting.
import { HOP_BY_HOP } from './ssrf.js';

export const SENSITIVE_HEADERS = new Set(['authorization', 'proxy-authorization', 'cookie', 'set-cookie', 'x-api-key', 'x-auth-token', 'x-access-token']);

/** Quote any string for POSIX sh: wrap in single quotes; each ' becomes '\'' */
export function shQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

export function toCurl(rec, url, { redact = true } = {}) {
  const lines = [`curl -sS -X ${shQuote(rec.method)} ${shQuote(url)}`];
  for (const [k, v] of rec.headers) {
    const lk = k.toLowerCase();
    if (HOP_BY_HOP.has(lk)) continue;
    const value = redact && SENSITIVE_HEADERS.has(lk) ? '[REDACTED]' : v;
    lines.push(`-H ${shQuote(`${k}: ${value}`)}`);
  }
  const body = rec.body;
  let prefix = '';
  if (body && body.length) {
    if (body.includes(0)) {
      // NUL bytes cannot live in shell strings: pipe base64 through base64 -d.
      prefix = `printf '%s' ${shQuote(body.toString('base64'))} | base64 -d | `;
      lines.push('--data-binary @-');
    } else {
      lines.push(`--data-binary ${shQuote(body.toString('utf8'))}`);
    }
  }
  return prefix + lines.join(' \\\n  ') + '\n';
}

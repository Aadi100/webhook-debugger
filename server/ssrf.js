// SSRF-hardened outbound HTTP client used for replay and "send to target".
// - only http/https, no credentials in URL
// - DNS is resolved up-front; every resolved address must be public
// - the socket is pinned to the validated IP (prevents DNS rebinding)
// - no redirects, timeout, response size cap, hop-by-hop headers dropped
import dns from 'node:dns/promises';
import net from 'node:net';
import http from 'node:http';
import https from 'node:https';

export class SSRFError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.name = 'SSRFError';
    this.status = status;
  }
}

// Dev-only switch. Never honoured when NODE_ENV=production.
const allowLocal = () => process.env.NODE_ENV !== 'production' && String(process.env.ALLOW_LOCAL_REPLAY).toLowerCase() === 'true';

// Always blocked, even with ALLOW_LOCAL_REPLAY (cloud metadata, link-local, multicast, reserved).
const ALWAYS_BLOCKED_V4 = new net.BlockList();
for (const [a, p] of [
  ['0.0.0.0', 8], ['169.254.0.0', 16], ['100.100.100.200', 32], ['192.0.0.0', 24], ['192.0.2.0', 24],
  ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4], ['255.255.255.255', 32],
]) ALWAYS_BLOCKED_V4.addSubnet(a, p, 'ipv4');

// Blocked unless ALLOW_LOCAL_REPLAY=true (loopback + private networks).
const LOCAL_V4 = new net.BlockList();
for (const [a, p] of [
  ['127.0.0.0', 8], ['10.0.0.0', 8], ['172.16.0.0', 12], ['192.168.0.0', 16], ['100.64.0.0', 10], ['198.18.0.0', 15],
  ['192.88.99.0', 24],
]) LOCAL_V4.addSubnet(a, p, 'ipv4');

const ALWAYS_BLOCKED_V6 = new net.BlockList();
for (const [a, p] of [
  ['::', 128], ['fe80::', 10], ['fec0::', 10], ['ff00::', 8], ['2001:db8::', 32], ['100::', 64], ['fd00:ec2::254', 128],
  ['2001::', 32], // Teredo
  ['2002::', 16], // 6to4 (can embed private IPv4)
  ['64:ff9b::', 96], ['64:ff9b:1::', 48], // NAT64
]) ALWAYS_BLOCKED_V6.addSubnet(a, p, 'ipv6');

const LOCAL_V6 = new net.BlockList();
for (const [a, p] of [['::1', 128], ['fc00::', 7]]) LOCAL_V6.addSubnet(a, p, 'ipv6');

/** Expand an IPv6 string into 8 16-bit groups (numbers). Returns null if invalid. */
function expandV6(ip) {
  let addr = ip.split('%')[0];
  const v4 = addr.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (v4) {
    const o = v4[1].split('.').map(Number);
    if (o.some((n) => n > 255)) return null;
    addr = addr.slice(0, -v4[1].length) + ((o[0] << 8) | o[1]).toString(16) + ':' + ((o[2] << 8) | o[3]).toString(16);
  }
  const want = 8;
  let groups;
  if (addr.includes('::')) {
    const [l, r] = addr.split('::');
    const left = l ? l.split(':') : [];
    const right = r ? r.split(':') : [];
    const fill = want - left.length - right.length;
    if (fill < 0) return null;
    groups = [...left, ...Array(fill).fill('0'), ...right];
  } else {
    groups = addr ? addr.split(':') : [];
  }
  if (groups.length !== want) return null;
  const nums = groups.map((g) => (/^[0-9a-f]{1,4}$/i.test(g) ? parseInt(g, 16) : NaN));
  if (nums.some(Number.isNaN)) return null;
  return nums;
}

/** Returns { blocked: boolean, reason } for a literal IP address. */
export function classifyIp(ip) {
  const family = net.isIP(ip);
  if (family === 4) {
    if (ALWAYS_BLOCKED_V4.check(ip, 'ipv4')) return { blocked: true, reason: 'reserved/link-local/metadata range' };
    if (LOCAL_V4.check(ip, 'ipv4')) return allowLocal() ? { blocked: false } : { blocked: true, reason: 'private or loopback range' };
    return { blocked: false };
  }
  if (family === 6) {
    const g = expandV6(ip);
    if (!g) return { blocked: true, reason: 'unparseable IPv6 address' };
    // IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible (::a.b.c.d): check the embedded IPv4.
    const first5zero = g.slice(0, 5).every((x) => x === 0);
    if (first5zero && (g[5] === 0xffff || (g[5] === 0 && (g[6] !== 0 || g[7] > 1)))) {
      const v4 = `${g[6] >> 8}.${g[6] & 255}.${g[7] >> 8}.${g[7] & 255}`;
      if (g[5] === 0) return { blocked: true, reason: 'deprecated IPv4-compatible IPv6 address' };
      return classifyIp(v4);
    }
    const norm = g.map((x) => x.toString(16)).join(':');
    if (ALWAYS_BLOCKED_V6.check(norm, 'ipv6')) return { blocked: true, reason: 'reserved/link-local/metadata IPv6 range' };
    if (LOCAL_V6.check(norm, 'ipv6')) return allowLocal() ? { blocked: false } : { blocked: true, reason: 'loopback or unique-local IPv6 range' };
    return { blocked: false };
  }
  return { blocked: true, reason: 'not an IP address' };
}

const BLOCKED_HOSTNAMES = /^(localhost|localhost\.localdomain|ip6-localhost|ip6-loopback|metadata\.google\.internal|metadata)$/i;

/** Validate a target URL and resolve it to a single allowed IP. */
export async function resolveTarget(rawUrl) {
  let url;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new SSRFError('Invalid URL.');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new SSRFError('Only http and https URLs are allowed.');
  if (url.username || url.password) throw new SSRFError('URLs with embedded credentials are not allowed.');
  const host = url.hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!host) throw new SSRFError('URL has no host.');

  let addresses;
  if (net.isIP(host)) {
    addresses = [{ address: host, family: net.isIP(host) }];
  } else {
    if (BLOCKED_HOSTNAMES.test(host) && !allowLocal()) throw new SSRFError(localMessage());
    try {
      addresses = await dns.lookup(host, { all: true, verbatim: true });
    } catch {
      throw new SSRFError('Could not resolve the target host.');
    }
    if (!addresses.length) throw new SSRFError('Could not resolve the target host.');
  }
  for (const a of addresses) {
    const c = classifyIp(a.address);
    if (c.blocked) {
      throw new SSRFError(
        c.reason === 'private or loopback range' || c.reason.startsWith('loopback')
          ? localMessage()
          : `Target blocked: resolves to a ${c.reason}.`,
      );
    }
  }
  // Prefer IPv4 (e.g. "localhost" -> ::1 first, but most dev servers bind 127.0.0.1).
  const pick = addresses.find((a) => a.family === 4) || addresses[0];
  return { url, ip: pick.address, family: pick.family };
}

function localMessage() {
  if (process.env.NODE_ENV === 'production') return 'Target blocked: it resolves to a private or loopback address. Only public URLs can be reached.';
  return 'Target blocked: it resolves to a private/loopback address. Set ALLOW_LOCAL_REPLAY=true in .env to allow local targets for testing.';
}

export const HOP_BY_HOP = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'proxy-connection', 'te', 'trailer', 'trailers',
  'transfer-encoding', 'upgrade', 'host', 'content-length', 'accept-encoding', 'expect', 'http2-settings',
]);

/** Drop hop-by-hop headers (and any listed in the Connection header). Input: array of [name, value]. */
export function filterHeaders(pairs) {
  const connListed = new Set();
  for (const [k, v] of pairs) if (k.toLowerCase() === 'connection') for (const t of String(v).split(',')) connListed.add(t.trim().toLowerCase());
  const out = [];
  for (const [k, v] of pairs) {
    const lk = k.toLowerCase();
    if (HOP_BY_HOP.has(lk) || connListed.has(lk)) continue;
    if (!/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(k)) continue;
    if (/[\r\n\0]/.test(String(v))) continue;
    out.push([k, String(v)]);
  }
  return out;
}

/**
 * Perform a single outbound request with SSRF protections. Never follows redirects.
 * Returns { status, statusText, headers: [[k,v]], body, bodyTruncated, bytes, durationMs, resolvedIp }.
 */
export async function safeRequest({ url: rawUrl, method = 'POST', headers = [], body = null, timeoutMs = 10_000, maxBytes = 512 * 1024 }) {
  const { url, ip, family } = await resolveTarget(rawUrl);
  const mod = url.protocol === 'https:' ? https : http;
  const hdrs = {};
  for (const [k, v] of filterHeaders(headers)) {
    if (hdrs[k] !== undefined) hdrs[k] = [].concat(hdrs[k], v);
    else hdrs[k] = v;
  }
  const payload = body == null || ['GET', 'HEAD'].includes(method) ? null : Buffer.isBuffer(body) ? body : Buffer.from(String(body));
  if (payload) hdrs['Content-Length'] = String(payload.length);

  const started = Date.now();
  return new Promise((resolve, reject) => {
    let settled = false;
    const done = (fn, v) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn(v);
    };
    const req = mod.request(
      {
        protocol: url.protocol,
        hostname: url.hostname.replace(/^\[|\]$/g, ''),
        port: url.port || undefined,
        path: url.pathname + url.search,
        method,
        headers: hdrs,
        agent: false,
        // Pin the connection to the already-validated address (defeats DNS rebinding).
        lookup: (_h, opts, cb) => {
          if (opts && opts.all) cb(null, [{ address: ip, family }]);
          else cb(null, ip, family);
        },
      },
      (res) => {
        const chunks = [];
        let bytes = 0;
        let truncated = false;
        res.on('data', (c) => {
          if (truncated) return;
          if (bytes + c.length > maxBytes) {
            chunks.push(c.subarray(0, maxBytes - bytes));
            bytes = maxBytes;
            truncated = true;
            res.destroy();
            finish();
            return;
          }
          chunks.push(c);
          bytes += c.length;
        });
        res.on('end', finish);
        res.on('error', () => (truncated ? finish() : done(reject, new SSRFError('Error while reading the target response.', 502))));
        function finish() {
          const buf = Buffer.concat(chunks);
          const pairs = [];
          for (let i = 0; i < res.rawHeaders.length; i += 2) pairs.push([res.rawHeaders[i], res.rawHeaders[i + 1]]);
          done(resolve, {
            status: res.statusCode,
            statusText: res.statusMessage || '',
            headers: pairs.slice(0, 100),
            body: buf.includes(0) ? `[binary response: ${buf.length} bytes]` : buf.toString('utf8'),
            bodyTruncated: truncated,
            bytes,
            durationMs: Date.now() - started,
            resolvedIp: ip,
            redirectNotFollowed: res.statusCode >= 300 && res.statusCode < 400 ? res.headers.location || true : undefined,
          });
        }
      },
    );
    const timer = setTimeout(() => {
      req.destroy();
      done(reject, new SSRFError(`Target did not respond within ${timeoutMs / 1000}s.`, 504));
    }, timeoutMs);
    req.on('error', (err) => {
      const code = err?.code || '';
      const msg =
        code === 'ECONNREFUSED' ? 'Connection refused by target.'
        : code === 'ECONNRESET' ? 'Connection reset by target.'
        : code.startsWith('ERR_TLS') || code.includes('CERT') ? 'TLS error connecting to target.'
        : 'Could not connect to target.';
      done(reject, new SSRFError(msg, 502));
    });
    if (payload) req.write(payload);
    req.end();
  });
}

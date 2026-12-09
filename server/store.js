// In-memory storage with hard caps, ring buffers and TTL expiry. Nothing is written to disk.
import { randomBytes, randomUUID } from 'node:crypto';
import { verifyWithConfig } from './signatures.js';

const num = (v, d) => (Number.isFinite(Number(v)) && Number(v) > 0 ? Number(v) : d);

export const LIMITS = Object.freeze({
  MAX_ENDPOINTS: num(process.env.MAX_ENDPOINTS, 50),
  MAX_ENDPOINTS_PER_OWNER: num(process.env.MAX_ENDPOINTS_PER_OWNER, 10),
  MAX_REQUESTS: num(process.env.MAX_REQUESTS_PER_ENDPOINT, 100),
  MAX_BODY: num(process.env.MAX_BODY_KB, 256) * 1024,
  TTL_MS: num(process.env.ENDPOINT_TTL_HOURS, 24) * 3600 * 1000,
  MAX_DELAY_MS: 10_000,
  MAX_RESPONSE_BODY: 64 * 1024,
  MAX_HEADERS: 100,
  MAX_SUBSCRIBERS: 10,
});

export const ID_RE = /^[A-Za-z0-9_-]{22}$/;

const endpoints = new Map();

export function newEndpointId() {
  return randomBytes(16).toString('base64url'); // 128 bits, 22 chars, unguessable
}

function limitError(message, status) {
  const err = new Error(message);
  err.status = status;
  err.expose = true;
  return err;
}

/** Endpoints owned by ownerId (a SHA-256 hash of the browser's owner token). */
function ownedBy(ownerId) {
  return [...endpoints.values()].filter((ep) => ep.ownerId === ownerId);
}

export function createEndpoint(name, ownerId) {
  if (typeof ownerId !== 'string' || !ownerId) throw new Error('createEndpoint needs an ownerId');
  sweep();
  const mine = ownedBy(ownerId).length;
  if (mine >= LIMITS.MAX_ENDPOINTS_PER_OWNER) {
    throw limitError(`You can have up to ${LIMITS.MAX_ENDPOINTS_PER_OWNER} endpoints. Delete one first.`, 429);
  }
  if (endpoints.size >= LIMITS.MAX_ENDPOINTS) {
    throw limitError('The server is at capacity right now. Please try again later.', 503);
  }
  const now = Date.now();
  const ep = {
    id: newEndpointId(),
    ownerId,
    name: name || `Endpoint ${mine + 1}`,
    createdAt: now,
    lastActivity: now,
    response: { status: 200, headers: { 'content-type': 'application/json' }, body: '{"received": true}', delayMs: 0 },
    verify: { type: 'none', secret: '', toleranceSec: 300, header: 'x-signature', algorithm: 'sha256', encoding: 'hex', prefix: '' },
    requests: [],
    seq: 0,
    total: 0,
    subscribers: new Set(),
  };
  endpoints.set(ep.id, ep);
  return ep;
}

function isExpired(ep, now = Date.now()) {
  return now - ep.lastActivity > LIMITS.TTL_MS;
}

export function getEndpoint(id) {
  if (typeof id !== 'string' || !ID_RE.test(id)) return null;
  const ep = endpoints.get(id);
  if (!ep) return null;
  if (isExpired(ep)) {
    deleteEndpoint(id, 'expired');
    return null;
  }
  return ep;
}

/** Returns the endpoint only if it exists, has not expired and belongs to ownerId. */
export function getOwnedEndpoint(id, ownerId) {
  const ep = getEndpoint(id);
  return ep && ownerId && ep.ownerId === ownerId ? ep : null;
}

export function listEndpoints(ownerId) {
  sweep();
  return ownedBy(ownerId);
}

export function ownerHasEndpoints(ownerId) {
  sweep();
  for (const ep of endpoints.values()) if (ep.ownerId === ownerId) return true;
  return false;
}

export function deleteEndpoint(id, reason = 'deleted') {
  const ep = endpoints.get(id);
  if (!ep) return false;
  broadcast(ep, 'gone', { reason });
  for (const res of ep.subscribers) res.end();
  ep.subscribers.clear();
  endpoints.delete(id);
  return true;
}

export function touch(ep) {
  ep.lastActivity = Date.now();
}

export function publicEndpoint(ep) {
  const { secret, ...verify } = ep.verify;
  return {
    id: ep.id,
    name: ep.name,
    createdAt: ep.createdAt,
    lastActivity: ep.lastActivity,
    expiresAt: ep.lastActivity + LIMITS.TTL_MS,
    response: ep.response,
    verify: { ...verify, hasSecret: Boolean(secret) },
    requestCount: ep.requests.length,
    totalReceived: ep.total,
  };
}

function isBinary(buf) {
  return buf.includes(0);
}

/** Capture a request into an endpoint's ring buffer and notify live subscribers. */
export function captureRequest(ep, { method, path, query, rawQuery, headers, body, bodySize, truncated, ip, source = 'http' }) {
  const rec = {
    id: randomUUID(),
    seq: ++ep.seq,
    endpointId: ep.id,
    method,
    path,
    query,
    rawQuery,
    headers: headers.slice(0, LIMITS.MAX_HEADERS),
    body, // Buffer (raw, possibly truncated)
    bodySize,
    truncated,
    ip,
    source,
    timestamp: new Date().toISOString(),
  };
  rec.contentType = headers.find(([k]) => k.toLowerCase() === 'content-type')?.[1] || '';
  rec.signature = truncated ? { status: 'invalid', reason: 'Body was truncated; signature cannot be verified.' } : verifyWithConfig(ep.verify, body, headers);
  ep.requests.push(rec);
  while (ep.requests.length > LIMITS.MAX_REQUESTS) ep.requests.shift();
  ep.total++;
  touch(ep);
  broadcast(ep, 'request', summarize(rec));
  return rec;
}

export function summarize(rec) {
  return {
    id: rec.id,
    seq: rec.seq,
    method: rec.method,
    path: rec.path,
    rawQuery: rec.rawQuery,
    ip: rec.ip,
    source: rec.source,
    timestamp: rec.timestamp,
    contentType: rec.contentType,
    bodySize: rec.bodySize,
    truncated: rec.truncated,
    signature: rec.signature?.status || 'off',
  };
}

export function detail(ep, rec) {
  const binary = isBinary(rec.body);
  return {
    ...summarize(rec),
    query: rec.query,
    headers: rec.headers,
    binary,
    body: binary ? '' : rec.body.toString('utf8'),
    bodyBase64: binary ? rec.body.toString('base64') : undefined,
    // Recompute with the CURRENT config so the user can fix the secret and re-check.
    signature: rec.truncated ? rec.signature : verifyWithConfig(ep.verify, rec.body, rec.headers),
  };
}

export function findRequest(ep, rid) {
  return ep.requests.find((r) => r.id === rid) || null;
}

export function clearRequests(ep) {
  ep.requests = [];
  broadcast(ep, 'cleared', {});
}

export function subscribe(ep, res) {
  if (ep.subscribers.size >= LIMITS.MAX_SUBSCRIBERS) return false;
  ep.subscribers.add(res);
  return true;
}
export function unsubscribe(ep, res) {
  ep.subscribers.delete(res);
}

export function broadcast(ep, event, data) {
  const msg = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
  for (const res of ep.subscribers) {
    try {
      res.write(msg);
    } catch {
      ep.subscribers.delete(res);
    }
  }
}

export function sweep() {
  const now = Date.now();
  for (const ep of endpoints.values()) if (isExpired(ep, now)) deleteEndpoint(ep.id, 'expired');
}
setInterval(sweep, 60_000).unref();

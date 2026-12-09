// Anonymous per-browser ownership for endpoints.
//
// The browser holds a random owner token (32 bytes, base64url) in an HttpOnly cookie. The server
// never stores the token itself, only its SHA-256 hash, which is used as the endpoint's ownerId.
// No login and no personal data.
import { createHash, randomBytes } from 'node:crypto';

export const COOKIE_NAME = 'whd_owner';
export const TOKEN_RE = /^[A-Za-z0-9_-]{43}$/; // 32 bytes in base64url without padding
const MAX_AGE_S = 30 * 24 * 3600;

export function newToken() {
  return randomBytes(32).toString('base64url');
}

export function ownerIdFor(token) {
  return createHash('sha256').update(token, 'utf8').digest('hex');
}

function readCookie(req, name) {
  const header = req.headers.cookie;
  if (typeof header !== 'string' || header.length > 8192) return null;
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    if (part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}

export function setOwnerCookie(req, res, token) {
  const attrs = [`${COOKIE_NAME}=${token}`, 'Path=/', `Max-Age=${MAX_AGE_S}`, 'HttpOnly', 'SameSite=Strict'];
  if (req.secure) attrs.push('Secure');
  res.append('Set-Cookie', attrs.join('; '));
}

/**
 * Express middleware for /api: reads the owner cookie, or issues a new one when it is missing
 * or malformed. Sets req.ownerToken and req.ownerId.
 */
export function ownerMiddleware(req, res, next) {
  let token = readCookie(req, COOKIE_NAME);
  if (!token || !TOKEN_RE.test(token)) {
    token = newToken();
    setOwnerCookie(req, res, token);
  }
  req.ownerToken = token;
  req.ownerId = ownerIdFor(token);
  next();
}

/**
 * CSRF guard for state-changing /api requests. SameSite=Strict already keeps the cookie off
 * cross-site requests; this also rejects any POST/PUT/PATCH/DELETE whose Origin header is present
 * and is not this site.
 */
export function sameOriginGuard(extraOrigins = []) {
  const allowed = new Set(extraOrigins.filter(Boolean));
  return function sameOrigin(req, res, next) {
    if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) return next();
    const origin = req.get('origin');
    if (origin === undefined) return next();
    let ok = false;
    try {
      const u = new URL(origin);
      // req.host includes the port and honours X-Forwarded-Host only when trust proxy is set.
      // The scheme is not compared: behind a TLS-terminating proxy req.protocol can read "http".
      ok = allowed.has(u.origin) || ((u.protocol === 'http:' || u.protocol === 'https:') && u.host === req.host);
    } catch {
      ok = false; // "null" or garbage
    }
    if (!ok) return res.status(403).json({ error: 'Cross-origin request rejected.' });
    next();
  };
}

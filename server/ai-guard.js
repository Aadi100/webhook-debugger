// AI spend guard for Radixyn tools: Cloudflare Turnstile verification + daily quotas.
//
// Environment:
//   TURNSTILE_SITE_KEY      public site key (sent to the browser)
//   TURNSTILE_SECRET_KEY    secret key (server only)
//   AI_DAILY_LIMIT_PER_IP   AI calls per visitor IP per UTC day (default given by the app)
//   AI_DAILY_LIMIT_GLOBAL   AI calls across all visitors per UTC day (default given by the app)
//   NODE_ENV=production     when set, AI routes refuse to run without Turnstile keys (fail closed)
//
// The browser sends the Turnstile token in the `X-Turnstile-Token` header, so existing strict
// request-body schemas do not need to change. Tokens are single-use: get a fresh one per call.

const VERIFY_URL = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
const MAX_TRACKED_IPS = 100_000;

function utcDay() {
  return new Date().toISOString().slice(0, 10);
}

function intFromEnv(name, fallback) {
  const n = Number.parseInt(process.env[name] ?? '', 10);
  return Number.isInteger(n) && n > 0 ? n : fallback;
}

export function turnstileConfig() {
  const siteKey = (process.env.TURNSTILE_SITE_KEY || '').trim();
  const secret = (process.env.TURNSTILE_SECRET_KEY || '').trim();
  return { enabled: Boolean(siteKey && secret), siteKey: siteKey && secret ? siteKey : '' };
}

async function verifyTurnstile(token, ip) {
  const secret = (process.env.TURNSTILE_SECRET_KEY || '').trim();
  const body = new URLSearchParams({ secret, response: token });
  if (ip) body.set('remoteip', ip);
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 8000);
  try {
    const res = await fetch(VERIFY_URL, { method: 'POST', body, signal: ctrl.signal });
    if (!res.ok) return false;
    const data = await res.json();
    return data && data.success === true;
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Express middleware factory. Put it in front of every route that calls the AI provider.
 * Order inside: captcha first, then quotas, so failed captchas do not use up a visitor's quota.
 */
export function createAiGuard({ perIpDefault = 20, globalDefault = 2000 } = {}) {
  const perIp = intFromEnv('AI_DAILY_LIMIT_PER_IP', perIpDefault);
  const globalLimit = intFromEnv('AI_DAILY_LIMIT_GLOBAL', globalDefault);
  let day = utcDay();
  let globalCount = 0;
  const counts = new Map();

  function rollDay() {
    const today = utcDay();
    if (today !== day) {
      day = today;
      globalCount = 0;
      counts.clear();
    }
  }

  return async function aiGuard(req, res, next) {
    try {
      const cfg = turnstileConfig();
      if (cfg.enabled) {
        const token = String(req.get('x-turnstile-token') || '');
        if (!token || token.length > 2048 || !(await verifyTurnstile(token, req.ip))) {
          return res.status(403).json({ error: 'Please complete the verification check and try again.', code: 'captcha' });
        }
      } else if (process.env.NODE_ENV === 'production') {
        console.error('[ai-guard] TURNSTILE_SITE_KEY / TURNSTILE_SECRET_KEY are not set; refusing AI requests in production.');
        return res.status(503).json({ error: 'This feature is temporarily unavailable. Please try again later.' });
      }

      rollDay();
      if (globalCount >= globalLimit) {
        return res.status(503).json({ error: 'This feature has reached its daily capacity. Please try again tomorrow.', code: 'global_quota' });
      }
      const ip = req.ip || 'unknown';
      const used = counts.get(ip) || 0;
      if (used >= perIp) {
        return res.status(429).json({ error: 'You have reached the daily limit for this tool. It resets at midnight UTC.', code: 'daily_quota' });
      }
      if (!counts.has(ip) && counts.size >= MAX_TRACKED_IPS) {
        return res.status(503).json({ error: 'This feature is busy. Please try again later.' });
      }
      counts.set(ip, used + 1);
      globalCount += 1;
      res.setHeader('X-AI-Remaining-Today', String(Math.max(0, perIp - used - 1)));
      return next();
    } catch (err) {
      return next(err);
    }
  };
}

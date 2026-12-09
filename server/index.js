import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import helmet from 'helmet';
import compression from 'compression';
import rateLimit from 'express-rate-limit';
import { z } from 'zod';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
try {
  process.loadEnvFile(path.join(ROOT, '.env'));
} catch {
  /* no .env file */
}

// Imported after env is loaded (store reads limits from env).
const store = await import('./store.js');
const { safeRequest, SSRFError } = await import('./ssrf.js');
const { signWithConfig } = await import('./signatures.js');
const { validateBody, BUILTIN_SCHEMAS, BUILTIN_LABELS, TEMPLATE_SCHEMA, SchemaError } = await import('./schemas.js');
const { catalog, findTemplate, SCENARIOS } = await import('./templates.js');
const { generateMock } = await import('./mock.js');
const { toCurl, SENSITIVE_HEADERS } = await import('./curl.js');
const { hasLLMKey, LLMError } = await import('./llm.js');
const { createAiGuard, turnstileConfig } = await import('./ai-guard.js');
const { ownerMiddleware, sameOriginGuard, setOwnerCookie, ownerIdFor, TOKEN_RE } = await import('./owner.js');

const { LIMITS, ID_RE } = store;
const HOST = process.env.HOST || '127.0.0.1';
const PORT = Number(process.env.PORT) || 3007;
const BASE_URL = (process.env.PUBLIC_BASE_URL || `http://${HOST === '0.0.0.0' || HOST === '::' ? 'localhost' : HOST}:${PORT}`).replace(/\/+$/, '');

// Local replay (loopback / private targets) is a dev-only switch. Refuse it in production.
const IS_PROD = process.env.NODE_ENV === 'production';
if (IS_PROD && String(process.env.ALLOW_LOCAL_REPLAY).toLowerCase() === 'true') {
  console.error('\n' + '!'.repeat(72));
  console.error('!! ALLOW_LOCAL_REPLAY=true is ignored because NODE_ENV=production.');
  console.error('!! Replay and send stay limited to public addresses. Remove the setting.');
  console.error('!'.repeat(72) + '\n');
  process.env.ALLOW_LOCAL_REPLAY = 'false';
}

// TRUST_PROXY: number of reverse-proxy hops in front of the app (default 0), or an Express
// trust-proxy value such as "loopback". Needed for per-visitor rate limits and Secure cookies.
function trustProxySetting(raw) {
  const v = String(raw ?? '').trim();
  if (!v || v === '0' || v.toLowerCase() === 'false') return false;
  if (/^\d+$/.test(v)) return Number(v);
  return v;
}

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', trustProxySetting(process.env.TRUST_PROXY));
app.set('etag', false);

app.use(
  helmet({
    contentSecurityPolicy: {
      useDefaults: false,
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", 'https://challenges.cloudflare.com'],
        frameSrc: ["'self'", 'https://challenges.cloudflare.com'],
        styleSrc: ["'self'"],
        imgSrc: ["'self'", 'data:'],
        connectSrc: ["'self'", 'https://challenges.cloudflare.com'],
        fontSrc: ["'self'"],
        objectSrc: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
        frameAncestors: ["'none'"],
        manifestSrc: ["'self'"],
      },
    },
  }),
);

const limiter = (windowMs, limit, message) =>
  rateLimit({ windowMs, limit, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: message } });

// Captured hooks and API responses are not pages: keep them out of search indexes.
app.use(['/hook', '/api'], (_req, res, next) => {
  res.set('X-Robots-Tag', 'noindex');
  next();
});

// ---------------------------------------------------------------------------
// Inbound webhook capture: /hook/:id (any method, any sub-path)
// ---------------------------------------------------------------------------
const HARD_BODY_LIMIT = Math.max(LIMITS.MAX_BODY * 4, 1024 * 1024);

function readRawBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    let stored = 0;
    let total = 0;
    let finished = false;
    const finish = (tooLarge = false) => {
      if (finished) return;
      finished = true;
      resolve({ body: Buffer.concat(chunks), size: total, truncated: total > stored, tooLarge });
    };
    req.on('data', (chunk) => {
      total += chunk.length;
      if (stored < LIMITS.MAX_BODY) {
        const take = chunk.subarray(0, LIMITS.MAX_BODY - stored);
        chunks.push(take);
        stored += take.length;
      }
      if (total > HARD_BODY_LIMIT) {
        req.pause();
        finish(true);
      }
    });
    req.on('end', () => finish());
    req.on('error', () => finish());
    req.on('aborted', () => finish());
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

app.use('/hook/:id', limiter(60_000, 600, 'Too many requests. Please wait a few minutes and try again.'), async (req, res) => {
  res.set('Content-Security-Policy', "default-src 'none'; sandbox");
  res.set('X-Content-Type-Options', 'nosniff');
  res.set('Cache-Control', 'no-store');
  const ep = store.getEndpoint(req.params.id);
  if (!ep) {
    req.resume();
    return res.status(404).json({ error: 'Unknown or expired endpoint.' });
  }
  const { body, size, truncated, tooLarge } = await readRawBody(req);
  const qIndex = req.originalUrl.indexOf('?');
  const rawQuery = qIndex >= 0 ? req.originalUrl.slice(qIndex + 1) : '';
  const query = {};
  for (const [k, v] of new URLSearchParams(rawQuery)) {
    if (k in query) query[k] = [].concat(query[k], v);
    else query[k] = v;
  }
  const headers = [];
  for (let i = 0; i < req.rawHeaders.length; i += 2) headers.push([req.rawHeaders[i], req.rawHeaders[i + 1]]);
  store.captureRequest(ep, {
    method: req.method,
    path: req.path || '/',
    query,
    rawQuery: rawQuery.slice(0, 4096),
    headers,
    body,
    bodySize: size,
    truncated,
    ip: req.socket.remoteAddress || '',
  });
  if (tooLarge) {
    res.set('Connection', 'close');
    return res.status(413).json({ error: 'Payload too large.' });
  }
  const r = ep.response;
  if (r.delayMs > 0) await sleep(Math.min(r.delayMs, LIMITS.MAX_DELAY_MS));
  res.status(r.status);
  for (const [k, v] of Object.entries(r.headers)) res.set(k, v);
  if (!r.headers['content-type']) res.type('text/plain');
  res.send(Buffer.from(r.body, 'utf8'));
});

// Gzip for the API and static files. Registered after /hook so captured requests and the
// user's custom responses are never touched, and it skips the SSE live feed.
app.use(
  compression({
    filter: (req, res) => {
      if (req.path.startsWith('/hook/') || req.path.endsWith('/stream')) return false;
      if (String(res.getHeader('Content-Type') || '').includes('text/event-stream')) return false;
      return compression.filter(req, res);
    },
  }),
);

// ---------------------------------------------------------------------------
// JSON API
// ---------------------------------------------------------------------------
app.use('/api', limiter(60_000, 300, 'Too many requests. Please wait a few minutes and try again.'));
app.use('/api', (_req, res, next) => {
  res.set('Cache-Control', 'no-store');
  next();
});
// CSRF: reject state-changing requests from other origins (before the body is even parsed).
app.use('/api', sameOriginGuard([process.env.PUBLIC_BASE_URL ? new URL(BASE_URL).origin : null]));
// Anonymous owner identity (HttpOnly cookie). Only /api sets it; /hook never does.
app.use('/api', ownerMiddleware);
app.use('/api', express.json({ limit: '600kb' }));

const sendLimiter = limiter(60_000, 30, 'Too many requests. Please wait a few minutes and try again.');
const aiLimiter = limiter(10 * 60_000, 20, 'Too many requests. Please wait a few minutes and try again.');
const sessionLimiter = limiter(60_000, 10, 'Too many requests. Please wait a few minutes and try again.');
// Daily AI quotas + Turnstile, for AI mock generation only.
const aiGuard = createAiGuard({ perIpDefault: 20, globalDefault: 2000 });

function bad(res, message, status = 400) {
  return res.status(status).json({ error: message });
}
function zodMessage(err) {
  const i = err.issues?.[0];
  return i ? `Invalid ${i.path.join('.') || 'input'}: ${i.message}` : 'Invalid input.';
}

app.get('/api/health', (_req, res) => {
  res.json({
    ok: true,
    available: hasLLMKey(),
    captcha: turnstileConfig(),
    limits: {
      maxEndpoints: LIMITS.MAX_ENDPOINTS_PER_OWNER,
      maxRequestsPerEndpoint: LIMITS.MAX_REQUESTS,
      maxBodyBytes: LIMITS.MAX_BODY,
      ttlHours: LIMITS.TTL_MS / 3600_000,
      maxDelayMs: LIMITS.MAX_DELAY_MS,
    },
  });
});

function loadEndpoint(req, res, next) {
  if (!ID_RE.test(req.params.id)) return bad(res, 'Invalid endpoint id.');
  // Someone else's endpoint gets the same 404 as a missing one, so ids cannot be confirmed.
  const ep = store.getOwnedEndpoint(req.params.id, req.ownerId);
  if (!ep) return bad(res, 'Endpoint not found or expired.', 404);
  req.ep = ep;
  next();
}
function loadRequest(req, res, next) {
  if (!z.string().uuid().safeParse(req.params.rid).success) return bad(res, 'Invalid request id.');
  const rec = store.findRequest(req.ep, req.params.rid);
  if (!rec) return bad(res, 'Captured request not found (it may have been rotated out).', 404);
  req.rec = rec;
  next();
}

const CreateBody = z.object({ name: z.string().trim().max(60).regex(/^[^<>\r\n\0]*$/, 'must not contain < > or line breaks').optional() }).strict();

app.get('/api/endpoints', (req, res) => res.json(store.listEndpoints(req.ownerId).map(store.publicEndpoint)));

app.post('/api/endpoints', (req, res) => {
  const p = CreateBody.safeParse(req.body ?? {});
  if (!p.success) return bad(res, zodMessage(p.error));
  const ep = store.createEndpoint(p.data.name, req.ownerId);
  setOwnerCookie(req, res, req.ownerToken); // refresh the 30-day lifetime
  res.status(201).json(store.publicEndpoint(ep));
});

// Access key: lets a visitor carry their endpoints to another browser.
// POST so the same-origin guard applies; the response is never cached.
app.post('/api/session/key', sessionLimiter, (req, res) => {
  res.json({ key: req.ownerToken, endpoints: store.listEndpoints(req.ownerId).length });
});

const SessionBody = z.object({ key: z.string().trim().regex(TOKEN_RE, 'not a valid access key') }).strict();

app.post('/api/session', sessionLimiter, (req, res) => {
  const p = SessionBody.safeParse(req.body ?? {});
  if (!p.success) return bad(res, 'That is not a valid access key. It should be 43 characters of letters, digits, - and _.');
  const ownerId = ownerIdFor(p.data.key);
  if (!store.ownerHasEndpoints(ownerId)) return bad(res, 'No active endpoints use this key. It may be mistyped, or its endpoints may have expired.', 404);
  setOwnerCookie(req, res, p.data.key);
  res.json({ ok: true, endpoints: store.listEndpoints(ownerId).length });
});

app.get('/api/endpoints/:id', loadEndpoint, (req, res) => {
  res.json({ ...store.publicEndpoint(req.ep), requests: req.ep.requests.map(store.summarize).reverse() });
});

app.delete('/api/endpoints/:id', loadEndpoint, (req, res) => {
  store.deleteEndpoint(req.ep.id);
  res.status(204).end();
});

app.delete('/api/endpoints/:id/requests', loadEndpoint, (req, res) => {
  store.clearRequests(req.ep);
  res.status(204).end();
});

const FORBIDDEN_RESPONSE_HEADERS = new Set(['x-frame-options', 'x-content-type-options', 'x-powered-by', 'x-xss-protection', 'x-dns-prefetch-control', 'x-permitted-cross-domain-policies', 'x-download-options']);
const ResponseBody = z
  .object({
    status: z.number().int().min(200).max(599),
    headers: z
      .record(
        z.string().regex(/^(content-type|cache-control|retry-after|etag|x-[a-z0-9-]{1,40})$/i, 'header not in allowlist'),
        z.string().max(500).regex(/^[^\r\n\0]*$/, 'header values cannot contain line breaks'),
      )
      .refine((h) => Object.keys(h).length <= 20, 'at most 20 headers')
      .refine((h) => Object.keys(h).every((k) => !FORBIDDEN_RESPONSE_HEADERS.has(k.toLowerCase())), 'that security header cannot be overridden'),
    body: z.string().max(LIMITS.MAX_RESPONSE_BODY),
    delayMs: z.number().int().min(0).max(LIMITS.MAX_DELAY_MS),
  })
  .strict();

app.put('/api/endpoints/:id/response', loadEndpoint, (req, res) => {
  const p = ResponseBody.safeParse(req.body);
  if (!p.success) return bad(res, zodMessage(p.error));
  const headers = {};
  for (const [k, v] of Object.entries(p.data.headers)) headers[k.toLowerCase()] = v;
  req.ep.response = { ...p.data, headers };
  store.touch(req.ep);
  res.json(store.publicEndpoint(req.ep));
});

const VerifyBody = z
  .object({
    type: z.enum(['none', 'stripe', 'github', 'generic']),
    secret: z.string().max(512).optional(),
    toleranceSec: z.number().int().min(0).max(86_400).optional(),
    header: z.string().regex(/^[A-Za-z0-9-]{1,64}$/).optional(),
    algorithm: z.enum(['sha256', 'sha1', 'sha512']).optional(),
    encoding: z.enum(['hex', 'base64']).optional(),
    prefix: z.string().max(32).regex(/^[^\r\n\0]*$/).optional(),
  })
  .strict();

app.put('/api/endpoints/:id/verify', loadEndpoint, (req, res) => {
  const p = VerifyBody.safeParse(req.body);
  if (!p.success) return bad(res, zodMessage(p.error));
  const { secret, ...rest } = p.data;
  // Secret omitted => keep the existing one. Empty string => clear it.
  req.ep.verify = { ...req.ep.verify, ...rest, ...(secret !== undefined ? { secret } : {}) };
  store.touch(req.ep);
  res.json(store.publicEndpoint(req.ep));
});

app.get('/api/endpoints/:id/requests/:rid', loadEndpoint, loadRequest, (req, res) => {
  res.json(store.detail(req.ep, req.rec));
});

// Live feed (Server-Sent Events)
app.get('/api/endpoints/:id/stream', loadEndpoint, (req, res) => {
  res.set({ 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache, no-transform', Connection: 'keep-alive' });
  if (!store.subscribe(req.ep, res)) return bad(res, 'Too many live viewers for this endpoint.', 429);
  res.flushHeaders();
  res.write(`event: hello\ndata: ${JSON.stringify({ id: req.ep.id })}\n\n`);
  const ep = req.ep;
  const hb = setInterval(() => res.write(': ping\n\n'), 20_000);
  req.on('close', () => {
    clearInterval(hb);
    store.unsubscribe(ep, res);
  });
});

function exportUrl(rec, ep) {
  return `${BASE_URL}/hook/${ep.id}${rec.path === '/' ? '' : rec.path}${rec.rawQuery ? '?' + rec.rawQuery : ''}`;
}

app.get('/api/endpoints/:id/export', loadEndpoint, (req, res) => {
  const redact = req.query.redact !== '0';
  const requests = req.ep.requests.map((r) => {
    const d = store.detail(req.ep, r);
    if (redact) d.headers = d.headers.map(([k, v]) => [k, SENSITIVE_HEADERS.has(k.toLowerCase()) ? '[REDACTED]' : v]);
    return d;
  });
  const data = { exportedAt: new Date().toISOString(), endpoint: store.publicEndpoint(req.ep), redacted: redact, requests };
  res.set('Content-Disposition', `attachment; filename="webhook-${req.ep.id.slice(0, 8)}-requests.json"`);
  res.type('application/json').send(JSON.stringify(data, null, 2));
});

app.get('/api/endpoints/:id/requests/:rid/curl', loadEndpoint, loadRequest, (req, res) => {
  const redact = req.query.redact !== '0';
  let target = exportUrl(req.rec, req.ep);
  if (typeof req.query.target === 'string' && req.query.target) {
    try {
      const u = new URL(req.query.target);
      if (!['http:', 'https:'].includes(u.protocol) || req.query.target.length > 2048) throw new Error();
      target = u.toString();
    } catch {
      return bad(res, 'target must be an http(s) URL.');
    }
  }
  res.type('text/plain').send(toCurl(req.rec, target, { redact }));
});

const ReplayBody = z.object({ url: z.string().min(1).max(2048) }).strict();

app.post('/api/endpoints/:id/requests/:rid/replay', sendLimiter, loadEndpoint, loadRequest, async (req, res, next) => {
  const p = ReplayBody.safeParse(req.body);
  if (!p.success) return bad(res, zodMessage(p.error));
  try {
    const result = await safeRequest({ url: p.data.url, method: req.rec.method, headers: req.rec.headers, body: req.rec.body });
    res.json({ ...result, warning: req.rec.truncated ? 'The captured body was truncated, so the replayed body is incomplete.' : undefined });
  } catch (err) {
    next(err);
  }
});

// JSON Schema validation
app.get('/api/schemas', (_req, res) => res.json(Object.entries(BUILTIN_LABELS).map(([id, label]) => ({ id, label }))));
app.get('/api/schemas/:sid', (req, res) => {
  const s = Object.hasOwn(BUILTIN_SCHEMAS, req.params.sid) ? BUILTIN_SCHEMAS[req.params.sid] : null;
  if (!s) return bad(res, 'Unknown schema.', 404);
  res.json(s);
});

const ValidateBody = z
  .object({
    endpointId: z.string().regex(ID_RE).optional(),
    requestId: z.string().uuid().optional(),
    body: z.string().max(LIMITS.MAX_BODY).optional(),
    builtinId: z.string().max(100).optional(),
    schema: z.string().max(100_000).optional(),
  })
  .strict()
  .refine((v) => v.body !== undefined || (v.endpointId && v.requestId), 'Provide body or endpointId + requestId.')
  .refine((v) => Boolean(v.builtinId) !== Boolean(v.schema), 'Provide exactly one of builtinId or schema.');

app.post('/api/validate', (req, res) => {
  const p = ValidateBody.safeParse(req.body);
  if (!p.success) return bad(res, zodMessage(p.error));
  const v = p.data;
  let bodyText = v.body;
  if (bodyText === undefined) {
    const ep = store.getOwnedEndpoint(v.endpointId, req.ownerId);
    const rec = ep && store.findRequest(ep, v.requestId);
    if (!rec) return bad(res, 'Captured request not found.', 404);
    bodyText = rec.body.toString('utf8');
  }
  let schema;
  if (v.builtinId) {
    if (!Object.hasOwn(BUILTIN_SCHEMAS, v.builtinId)) return bad(res, 'Unknown built-in schema.');
    schema = BUILTIN_SCHEMAS[v.builtinId];
  } else {
    try {
      schema = JSON.parse(v.schema);
    } catch {
      return bad(res, 'Schema is not valid JSON.');
    }
  }
  try {
    res.json(validateBody(bodyText, schema));
  } catch (err) {
    if (err instanceof SchemaError) return bad(res, err.message);
    throw err;
  }
});

// Mock payload generator
app.get('/api/mock/catalog', (_req, res) => res.json({ ...catalog(), templateSchemas: TEMPLATE_SCHEMA }));

const GenerateBody = z
  .object({
    templateId: z.string().max(100),
    scenario: z.enum(Object.keys(SCENARIOS)),
    mode: z.enum(['ai', 'template']).default('ai'),
    notes: z.string().max(500).optional().default(''),
  })
  .strict();

app.post('/api/mock/generate', (req, res, next) => {
  const p = GenerateBody.safeParse(req.body);
  if (!p.success) return bad(res, zodMessage(p.error));
  const template = findTemplate(p.data.templateId);
  if (!template) return bad(res, 'Unknown provider/event.');
  const run = async () => {
    const out = await generateMock(template, p.data.scenario, { mode: p.data.mode, notes: p.data.notes });
    res.json({ ...out, templateId: template.id, schemaId: TEMPLATE_SCHEMA[template.id] || null });
  };
  if (p.data.mode === 'ai') {
    return aiLimiter(req, res, () => aiGuard(req, res, (err) => (err ? next(err) : run().catch(next))));
  }
  run().catch(next);
});

const SendBody = z
  .object({
    payload: z.string().min(1).max(LIMITS.MAX_BODY),
    templateId: z.string().max(100).optional(),
    target: z.discriminatedUnion('type', [
      z.object({ type: z.literal('endpoint'), endpointId: z.string().regex(ID_RE) }),
      z.object({ type: z.literal('url'), url: z.string().min(1).max(2048) }),
    ]),
    signWith: z.string().regex(ID_RE).optional(),
    repeat: z.number().int().min(1).max(5).default(1),
    providerHeaders: z.boolean().default(true),
  })
  .strict();

app.post('/api/send', sendLimiter, async (req, res, next) => {
  const p = SendBody.safeParse(req.body);
  if (!p.success) return bad(res, zodMessage(p.error));
  const v = p.data;
  try {
    JSON.parse(v.payload);
  } catch {
    return bad(res, 'Payload must be valid JSON.');
  }
  const template = v.templateId ? findTemplate(v.templateId) : null;
  let signCfg = null;
  if (v.signWith) {
    const sep = store.getOwnedEndpoint(v.signWith, req.ownerId);
    if (!sep) return bad(res, 'Signing endpoint not found.', 404);
    if (sep.verify.type === 'none' || !sep.verify.secret) return bad(res, 'The selected endpoint has no signature scheme/secret configured.');
    signCfg = sep.verify;
  }
  let targetEp = null;
  if (v.target.type === 'endpoint') {
    targetEp = store.getOwnedEndpoint(v.target.endpointId, req.ownerId);
    if (!targetEp) return bad(res, 'Target endpoint not found.', 404);
  }
  const raw = Buffer.from(v.payload, 'utf8');
  const results = [];
  try {
    for (let i = 0; i < v.repeat; i++) {
      const headers = [['Content-Type', 'application/json'], ['User-Agent', 'Webhook-Simulator/1.0']];
      if (template && v.providerHeaders) {
        for (const [k, val] of template.headers()) {
          const idx = headers.findIndex(([hk]) => hk.toLowerCase() === k.toLowerCase());
          if (idx >= 0) headers[idx] = [k, val];
          else headers.push([k, val]);
        }
      }
      if (signCfg) headers.push(...signWithConfig(signCfg, raw));
      if (targetEp) {
        const rec = store.captureRequest(targetEp, {
          method: 'POST', path: '/', query: {}, rawQuery: '', headers, body: raw, bodySize: raw.length, truncated: false, ip: 'simulator', source: 'simulator',
        });
        const r = targetEp.response;
        results.push({ attempt: i + 1, status: r.status, headers: Object.entries(r.headers), body: r.body, durationMs: 0, capturedId: rec.id, signature: rec.signature });
      } else {
        const r = await safeRequest({ url: v.target.url, method: 'POST', headers, body: raw });
        results.push({ attempt: i + 1, ...r });
      }
    }
    res.json({ results });
  } catch (err) {
    if (results.length && err instanceof SSRFError) return res.json({ results, error: err.message });
    next(err);
  }
});

app.use('/api', (_req, res) => bad(res, 'Not found.', 404));

const PUBLIC_DIR = path.join(ROOT, 'public');
const ICON_RE = /^\/(og-image\.png|favicon\.(svg|ico)|apple-touch-icon\.png|icon-\d+\.png)$/;
app.use(
  express.static(PUBLIC_DIR, {
    index: 'index.html',
    maxAge: '1h',
    setHeaders(res, filePath) {
      const rel = '/' + path.relative(PUBLIC_DIR, filePath).split(path.sep).join('/');
      if (rel.startsWith('/fonts/')) res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
      else if (ICON_RE.test(rel)) res.setHeader('Cache-Control', 'public, max-age=86400');
      else if (rel.endsWith('.html')) res.setHeader('Cache-Control', 'no-cache');
    },
  }),
);
app.use((req, res) => {
  if (req.method === 'GET' || req.method === 'HEAD') {
    res.set('Cache-Control', 'no-cache');
    return res.status(404).sendFile(path.join(PUBLIC_DIR, '404.html'));
  }
  res.status(404).type('text/plain').send('Not found');
});

// eslint-disable-next-line no-unused-vars
app.use((err, _req, res, _next) => {
  if (res.headersSent) return res.end();
  if (err?.type === 'entity.too.large') return bad(res, 'Request body too large.', 413);
  if (err?.type === 'entity.parse.failed') return bad(res, 'Malformed JSON body.');
  if (err instanceof SSRFError || err instanceof LLMError || err instanceof SchemaError) return bad(res, err.message, err.status);
  if (err?.expose && err.status) return bad(res, err.message, err.status);
  console.error('[error]', err?.message);
  bad(res, 'Internal server error.', 500);
});

app.listen(PORT, HOST, () => {
  console.log(`Webhook Debugger listening on http://${HOST}:${PORT}`);
  if (!hasLLMKey()) console.log('Note: DEEPSEEK_API_KEY is not set - AI mock generation returns 503 (static templates still work).');
  if (String(process.env.ALLOW_LOCAL_REPLAY).toLowerCase() === 'true') console.log('Warning: ALLOW_LOCAL_REPLAY=true - replay/send may target private and loopback addresses. Local development only.');
  if (IS_PROD && !turnstileConfig().enabled) console.log('Warning: NODE_ENV=production without TURNSTILE keys - AI mock generation is refused (templates still work).');
});

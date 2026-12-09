# Webhook Debugger & Mock Simulator

A webhook tester you can run locally or host as a public site. Each visitor's endpoints are private to their browser.

- **Capture** inbound webhooks on unguessable URLs and watch them arrive live.
- **Inspect** each request: pretty JSON, a headers table, query parameters and the raw request.
- **Verify** Stripe, GitHub/Meta and generic HMAC signatures over the raw body.
- **Validate** bodies against JSON Schemas (built-in or pasted).
- **Replay** captured requests to any URL, with SSRF protection.
- **Generate** mock payloads for 11 provider events in 7 scenarios (DeepSeek or static templates), then sign them and send them.
- **Export** requests as JSON or as a shell-safe cURL command.

## Features

### Privacy model
- **Owner cookie.** On the first `/api` request the server issues an anonymous owner token (32 random bytes, base64url) in the `whd_owner` cookie: `HttpOnly`, `SameSite=Strict`, `Path=/`, 30 days, and `Secure` on HTTPS. The server stores only the SHA-256 hash of the token, as the endpoint's `ownerId`. There is no login and no personal data.
- **Scoping.** Every `/api` route that lists, reads, updates, deletes, replays, exports, validates, signs, streams (SSE) or sends checks that the endpoint belongs to the caller. Someone else's endpoint returns the same 404 as a missing one, so ids cannot be confirmed.
- **Capture stays open.** `/hook/:id` accepts requests from anyone with no cookie, because providers such as Stripe and GitHub call it directly. The 128-bit random id is what protects it. Hook responses never set the owner cookie.
- **CSRF.** `SameSite=Strict` keeps the cookie off cross-site requests, and any POST, PUT, PATCH or DELETE to `/api` with an `Origin` header that does not match the request host gets a 403.
- **Access key.** The sidebar's Access key panel shows the owner token on request and accepts a pasted one (`POST /api/session`), so you can open your endpoints in another browser. A pasted key is accepted only if it is well formed and active endpoints use it. Anyone with the key can read those endpoints.
- **Limits.** Up to `MAX_ENDPOINTS_PER_OWNER` endpoints per browser (default 10), on top of the global `MAX_ENDPOINTS` cap.

### 1. Inbound endpoints
- `POST /api/endpoints` creates an endpoint with a random 128-bit id (`/hook/<22-char id>`).
- Any method and any sub-path are accepted (`/hook/<id>/stripe/events?x=1`). The tool captures the method, path, query (including repeated keys), raw headers in their original order and case, the raw body up to `MAX_BODY_KB` (with a truncation flag), the client IP and a timestamp.
- New requests show up in the UI as they arrive, over Server-Sent Events.
- **Inspector tabs.** Body (syntax-highlighted JSON, decoded form bodies, base64 for binary bodies), Headers, Query, Raw, Signature, Schema, Replay and cURL.
- Sensitive headers are redacted in the UI by default (`Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`, `X-Api-Key`, `X-Auth-Token`, `X-Access-Token`). A **Reveal** toggle shows them, and the toggle also applies to the JSON and cURL exports.
- **Custom response per endpoint.** Set the status (200 to 599), headers from an allowlist (`Content-Type`, `Cache-Control`, `Retry-After`, `ETag`, `X-*`), the body (up to 64 KB) and a delay (capped at 10 s). Use it to simulate failures and retries.

### 2. Signature verification
Signatures are computed over the raw captured bytes and compared with `crypto.timingSafeEqual` on equal-length digests.
- **Stripe.** `Stripe-Signature: t=…,v1=…`, HMAC-SHA256 of `${t}.${body}`. Multiple `v1` values are supported, and the timestamp tolerance is configurable (default 300 s) to catch replays.
- **GitHub / Meta (WhatsApp).** `X-Hub-Signature-256: sha256=<hex>`.
- **Generic HMAC.** You choose the header, algorithm (sha256, sha1 or sha512), encoding (hex or base64) and an optional prefix. A Shopify preset is included (`X-Shopify-Hmac-Sha256`, base64).
- Secrets are entered per endpoint and kept in server memory only. They are never returned to the browser (the UI only sees `hasSecret`). Verification is recomputed with the current secret whenever you open a request, so you can fix a wrong secret and re-check.

### 3. JSON Schema validation
- Uses ajv with ajv-formats (draft-07 by default; draft 2019-09 and 2020-12 are selected through `$schema`). All errors are reported with their instance paths.
- **Built-in schemas:** Stripe (payment_intent.succeeded, charge.refunded, invoice.payment_failed, customer.subscription.deleted), WhatsApp Cloud API (messages/statuses), GitHub (push, pull_request), Shopify orders/create and Slack event_callback.

### 4. Replay with SSRF protection
- Only `http:` and `https:` URLs are allowed, and URLs with embedded credentials are rejected.
- DNS is resolved first, and every resolved address must be public. Blocked ranges:
  - IPv4: `0/8`, `10/8`, `100.64/10`, `127/8`, `169.254/16` (including `169.254.169.254`), `172.16/12`, `192.0.0/24`, `192.0.2/24`, `192.88.99/24`, `192.168/16`, `198.18/15`, `198.51.100/24`, `203.0.113/24`, `224/4`, `240/4` and broadcast.
  - IPv6: `::`, `::1`, `fc00::/7`, `fe80::/10`, `fec0::/10`, `ff00::/8`, `2001:db8::/32`, Teredo `2001::/32`, 6to4 `2002::/16`, NAT64 `64:ff9b::/96`, `100::/64`, and AWS `fd00:ec2::254`.
  - IPv4-mapped IPv6 (`::ffff:127.0.0.1`, `::ffff:7f00:1`) is unwrapped and checked as IPv4. Deprecated IPv4-compatible addresses are blocked.
  - Odd notations such as `http://2130706433/` and `http://0x7f.1/` are normalized by the URL parser and blocked.
- The socket is pinned to the validated IP through a custom `lookup`, so DNS rebinding cannot swap the target after the check.
- Redirects are never followed. The UI shows the 3xx response instead.
- 10 s timeout and a 512 KB response cap.
- Hop-by-hop headers are dropped: `Connection` and anything it lists, `Keep-Alive`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade`, `Proxy-*`, `Host`, `Content-Length` (recomputed), `Accept-Encoding` and `Expect`.
- `ALLOW_LOCAL_REPLAY=true` permits loopback and private targets for local testing. Cloud metadata and link-local ranges stay blocked even then. It is ignored when `NODE_ENV=production`, and the server logs a warning at startup if both are set.

### 5. Mock payload generator
- **Events:** Stripe (`payment_intent.succeeded`, `charge.refunded`, `invoice.payment_failed`, `customer.subscription.deleted`), WhatsApp Cloud API (inbound text, inbound image, status), GitHub (`push`, `pull_request`), Shopify (`orders/create`) and Slack (`event_callback`).
- **Scenarios:** happy path, missing optional fields, unicode, huge amounts, zero/negative amounts, duplicate delivery (repeat = 2 with the same event id) and out-of-order (stale timestamps).
- **AI mode.** DeepSeek generates the payload in JSON mode. The output is parsed in try/catch and checked with zod and a size cap. The static template is passed in as a structural reference, and both the reference and your notes are delimited and treated as data. If the AI call fails, the tool falls back to the static template and shows a warning.
- **Template mode** works without any key, and the UI switches to it automatically when no key is configured.
- **Validate** a generated payload against the matching built-in schema. Zero and negative amounts fail it on purpose.
- **Send** to one of your endpoints (delivered internally) or to an external URL (same SSRF rules as replay). The send can repeat 1 to 5 times, add provider headers (`X-GitHub-Event`, `X-Shopify-Topic`, and so on), and optionally be signed with any endpoint's scheme and secret. Stripe signatures get a fresh `t=` on each delivery.

### Storage
Everything is kept in memory: up to `MAX_ENDPOINTS` endpoints in total (default 50) and `MAX_ENDPOINTS_PER_OWNER` per browser (default 10), each with a ring buffer of `MAX_REQUESTS_PER_ENDPOINT` requests (default 100). Endpoints idle for longer than `ENDPOINT_TTL_HOURS` (default 24) expire, and connected viewers are notified.

### Export
- **JSON.** All captured requests of an endpoint, or a single request.
- **cURL.** POSIX-safe single quoting: every `'` becomes `'\''`, so `$()`, backticks and quotes in headers or bodies cannot break out. Binary bodies are piped through `base64 -d`. The default URL is the original hook URL (set `PUBLIC_BASE_URL` when you use a tunnel), or you can supply your own.

## Setup

Requires Node.js 22+.

```bash
npm install
cp .env.example .env   # optional: add DEEPSEEK_API_KEY, adjust limits
```

| Variable | Default | Description |
| --- | --- | --- |
| `DEEPSEEK_API_KEY` | (empty) | Enables AI mock generation. Server-side only. |
| `HOST` / `PORT` | `127.0.0.1` / `3007` | Bind address. |
| `PUBLIC_BASE_URL` | derived | Base URL used in cURL exports. |
| `ALLOW_LOCAL_REPLAY` | `false` | Allow replay and send to loopback or private targets. Local development only; ignored when `NODE_ENV=production`. |
| `NODE_ENV` | (empty) | Set to `production` on a public site: AI generation then requires Turnstile keys, and local replay is refused. |
| `TRUST_PROXY` | `0` | Reverse-proxy hops in front of the app (or `loopback`). Needed behind a proxy so rate limits and AI quotas see the real client IP and the cookie gets `Secure`. |
| `TURNSTILE_SITE_KEY` / `TURNSTILE_SECRET_KEY` | (empty) | Cloudflare Turnstile check on AI mock generation. Static templates never need it. |
| `AI_DAILY_LIMIT_PER_IP` / `AI_DAILY_LIMIT_GLOBAL` | 20 / 2000 | Daily AI generation quotas (UTC day). |
| `MAX_ENDPOINTS` | 50 | Global endpoint cap. |
| `MAX_ENDPOINTS_PER_OWNER` | 10 | Endpoints per browser. |
| `MAX_REQUESTS_PER_ENDPOINT` | 100 | Ring buffer size. |
| `MAX_BODY_KB` | 256 | Captured body cap. Bodies above it are truncated, and bodies above 4x the cap (minimum 1 MB) get a 413. |
| `ENDPOINT_TTL_HOURS` | 24 | Idle expiry. |

## Run

```bash
npm start
npm run dev   # node --watch
```

Open http://127.0.0.1:3007, create an endpoint, and send something to it:

```bash
curl -X POST 'http://127.0.0.1:3007/hook/<id>/orders?debug=1' -H 'Content-Type: application/json' -d '{"hello":"world"}'
```

To receive real provider webhooks, expose the port with a tunnel (for example `cloudflared` or `ngrok`) and set `PUBLIC_BASE_URL`.

### API overview
| Method | Path | Purpose |
| --- | --- | --- |
| ANY | `/hook/:id[/...]` | Capture endpoint |
| GET | `/api/health` | Status, limits, AI availability, captcha site key |
| POST | `/api/session/key` | Return this browser's access key |
| POST | `/api/session` | `{ key }`: switch this browser to another access key |
| GET/POST | `/api/endpoints` | List your endpoints / create |
| GET/DELETE | `/api/endpoints/:id` | Details + request summaries / delete |
| PUT | `/api/endpoints/:id/response` | Custom response |
| PUT | `/api/endpoints/:id/verify` | Signature scheme + secret |
| GET | `/api/endpoints/:id/stream` | SSE live feed |
| DELETE | `/api/endpoints/:id/requests` | Clear captured requests |
| GET | `/api/endpoints/:id/requests/:rid` | Request detail |
| GET | `/api/endpoints/:id/requests/:rid/curl` | cURL export (`?redact=0`, `?target=`) |
| POST | `/api/endpoints/:id/requests/:rid/replay` | Replay to `{ url }` |
| GET | `/api/endpoints/:id/export` | JSON export (`?redact=0`) |
| GET | `/api/schemas`, `/api/schemas/:sid` | Built-in schemas |
| POST | `/api/validate` | Validate a body against a schema |
| GET | `/api/mock/catalog` | Providers, events, scenarios |
| POST | `/api/mock/generate` | `{ templateId, scenario, mode: 'ai' \| 'template', notes? }`. AI mode needs the `X-Turnstile-Token` header when Turnstile is on, and returns 503 without a DeepSeek key |
| POST | `/api/send` | Send a payload to an endpoint or URL |

## Security notes

- Binds to `127.0.0.1` by default. Each browser only sees its own endpoints (see Privacy model). Anyone who knows an endpoint's URL can send to it, and anyone holding a browser's access key can read that browser's endpoints.
- Tell users not to send real secrets or customer data. Captured data stays in memory for up to `ENDPOINT_TTL_HOURS` after the last activity.
- helmet sets a CSP (`default-src 'self'`, no inline scripts or styles, `frame-ancestors 'none'`). The only third-party origin is `https://challenges.cloudflare.com` for the Turnstile script and frame, loaded only when Turnstile keys are set. Hook responses carry `Content-Security-Policy: default-src 'none'; sandbox` and `nosniff`, so a custom HTML body can never run script in the app's origin. Security headers cannot be overridden through the custom-response allowlist.
- express-rate-limit on `/api` (300/min), on hooks (600/min), on send/replay (30/min), on the access-key routes (10/min) and on AI generation (20 per 10 min). AI generation also has a daily quota per IP and overall, and a Turnstile check when keys are set. With `NODE_ENV=production` and no Turnstile keys, AI generation is refused.
- JSON body limit of 600 KB on the API. Hook bodies are read manually with a cap.
- zod validates every API input. Error responses are generic, with no stack traces.
- The UI renders all captured data with `textContent` and `createElement`. `innerHTML` is never used.
- The DeepSeek key is never sent to the client and never logged. LLM output is untrusted: it is parsed in try/catch, checked with zod and size-capped.
- There is no eval and no shell execution. cURL commands are generated text only.

## Limitations

- All data lives in memory and is lost on restart.
- Signature verification is unavailable for bodies truncated by the body cap.
- User-supplied JSON Schemas are compiled by ajv on the server. A pathological `pattern` regex could be slow (ReDoS). The API rate limit bounds how often that can happen.
- If a browser loses its cookie and the access key was not saved, its endpoints cannot be recovered. They expire on their own.
- Replay sends the captured body as-is. Providers that sign with timestamps (Stripe) will fail the tolerance check on old requests.
- Slack's `X-Slack-Signature` (`v0:` base string) and Meta's app-secret header can be approximated with the generic and GitHub schemes respectively. Slack's exact scheme is not built in.
- AI-generated payloads may not match every field of the provider's current API version. Validate them against the built-in schemas.

## Ownership

Built and maintained by Radixyn. © 2026 Radixyn. All rights reserved. See [LICENSE](LICENSE). Third-party libraries and models keep their own licenses.

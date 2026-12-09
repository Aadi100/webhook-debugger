// Static webhook payload templates (used as AI reference and as the no-key fallback) and scenario mutators.
import { randomBytes, randomUUID } from 'node:crypto';

const rid = (n = 14) => randomBytes(n).toString('base64url').replace(/[-_]/g, '').slice(0, n);
const digits = (n) => Array.from({ length: n }, () => Math.floor(Math.random() * 10)).join('');
const hex = (n) => randomBytes(Math.ceil(n / 2)).toString('hex').slice(0, n);

export const SCENARIOS = {
  happy_path: 'Happy path: a complete, typical, valid payload.',
  missing_optional: 'Edge case: optional fields omitted or null (only required fields present).',
  unicode: 'Edge case: names, descriptions and messages containing emoji, RTL text, CJK characters and combining marks.',
  huge_amounts: 'Edge case: extremely large monetary amounts / quantities near integer limits.',
  zero_negative: 'Edge case: zero and negative amounts / quantities.',
  duplicate_delivery: 'Edge case: the same event delivered twice (identical event id) to test idempotency.',
  out_of_order: 'Edge case: an older event delivered after a newer one (timestamps in the past, sequence out of order).',
};

const UNICODE_SAMPLES = ['Zoë Ångström \u{1F680}', 'محمد العلي', '张伟 \u{1F4E6} 東京', 'é́ Café \u{1F468}‍\u{1F469}‍\u{1F467}', '\u{1F525}\u{1F4AF} Ultra™ «»'];

// ---------- path helpers ----------
function parsePath(p) {
  return p.split('.').map((k) => (/^\d+$/.test(k) ? Number(k) : k));
}
function getAt(obj, p) {
  return parsePath(p).reduce((o, k) => (o == null ? undefined : o[k]), obj);
}
function setAt(obj, p, val) {
  const keys = parsePath(p);
  let o = obj;
  for (let i = 0; i < keys.length - 1; i++) {
    if (o[keys[i]] == null) return;
    o = o[keys[i]];
  }
  if (o && keys.at(-1) in o) o[keys.at(-1)] = val;
}
function delAt(obj, p) {
  const keys = parsePath(p);
  let o = obj;
  for (let i = 0; i < keys.length - 1; i++) {
    if (o[keys[i]] == null) return;
    o = o[keys[i]];
  }
  if (o && typeof o === 'object') delete o[keys.at(-1)];
}

// ---------- templates ----------
function stripeEvent(type, object, now) {
  return {
    id: `evt_${rid(24)}`,
    object: 'event',
    api_version: '2024-06-20',
    created: now,
    data: { object },
    livemode: false,
    pending_webhooks: 1,
    request: { id: `req_${rid(14)}`, idempotency_key: randomUUID() },
    type,
  };
}

export const TEMPLATES = [
  {
    id: 'stripe.payment_intent.succeeded',
    provider: 'Stripe',
    event: 'payment_intent.succeeded',
    sign: 'stripe',
    headers: () => [['User-Agent', 'Stripe/1.0 (+https://stripe.com/docs/webhooks)']],
    amountPaths: ['data.object.amount', 'data.object.amount_received', 'data.object.amount_capturable'],
    textPaths: ['data.object.description', 'data.object.shipping.name', 'data.object.metadata.customer_name'],
    optionalPaths: ['data.object.description', 'data.object.shipping', 'data.object.metadata', 'data.object.receipt_email', 'request.idempotency_key'],
    timePaths: [['created', 's'], ['data.object.created', 's']],
    build: (now) => {
      const pi = `pi_${rid(24)}`;
      return stripeEvent('payment_intent.succeeded', {
        id: pi, object: 'payment_intent', amount: 2499, amount_capturable: 0, amount_received: 2499, currency: 'usd',
        capture_method: 'automatic', confirmation_method: 'automatic', created: now - 5, customer: `cus_${rid(14)}`,
        description: 'Pro plan - monthly', latest_charge: `ch_${rid(24)}`, livemode: false,
        metadata: { order_id: `ord_${digits(6)}`, customer_name: 'Jane Doe' }, payment_method: `pm_${rid(24)}`,
        payment_method_types: ['card'], receipt_email: 'jane@example.com',
        shipping: { name: 'Jane Doe', address: { line1: '1 Market St', city: 'San Francisco', state: 'CA', postal_code: '94105', country: 'US' } },
        status: 'succeeded',
      }, now);
    },
  },
  {
    id: 'stripe.charge.refunded',
    provider: 'Stripe',
    event: 'charge.refunded',
    sign: 'stripe',
    headers: () => [['User-Agent', 'Stripe/1.0 (+https://stripe.com/docs/webhooks)']],
    amountPaths: ['data.object.amount', 'data.object.amount_captured', 'data.object.amount_refunded', 'data.object.refunds.data.0.amount'],
    textPaths: ['data.object.description', 'data.object.billing_details.name', 'data.object.refunds.data.0.metadata.note'],
    optionalPaths: ['data.object.description', 'data.object.billing_details', 'data.object.receipt_url', 'data.object.refunds.data.0.metadata'],
    timePaths: [['created', 's'], ['data.object.created', 's'], ['data.object.refunds.data.0.created', 's']],
    build: (now) => {
      const ch = `ch_${rid(24)}`;
      return stripeEvent('charge.refunded', {
        id: ch, object: 'charge', amount: 5000, amount_captured: 5000, amount_refunded: 5000, currency: 'eur', captured: true,
        created: now - 86400, customer: `cus_${rid(14)}`, description: 'Order #10234', paid: true, refunded: true,
        payment_intent: `pi_${rid(24)}`, receipt_url: `https://pay.stripe.com/receipts/${rid(30)}`,
        billing_details: { name: 'Max Mustermann', email: 'max@example.com' },
        refunds: { object: 'list', data: [{ id: `re_${rid(24)}`, object: 'refund', amount: 5000, charge: ch, created: now - 2, currency: 'eur', reason: 'requested_by_customer', status: 'succeeded', metadata: { note: 'Customer changed mind' } }], has_more: false, total_count: 1 },
        status: 'succeeded',
      }, now);
    },
  },
  {
    id: 'stripe.invoice.payment_failed',
    provider: 'Stripe',
    event: 'invoice.payment_failed',
    sign: 'stripe',
    headers: () => [['User-Agent', 'Stripe/1.0 (+https://stripe.com/docs/webhooks)']],
    amountPaths: ['data.object.amount_due', 'data.object.amount_remaining', 'data.object.total', 'data.object.subtotal', 'data.object.lines.data.0.amount'],
    textPaths: ['data.object.customer_name', 'data.object.lines.data.0.description'],
    optionalPaths: ['data.object.customer_name', 'data.object.customer_email', 'data.object.hosted_invoice_url', 'data.object.next_payment_attempt'],
    timePaths: [['created', 's'], ['data.object.created', 's'], ['data.object.period_start', 's'], ['data.object.period_end', 's']],
    build: (now) =>
      stripeEvent('invoice.payment_failed', {
        id: `in_${rid(24)}`, object: 'invoice', amount_due: 1999, amount_paid: 0, amount_remaining: 1999, attempt_count: 2,
        attempted: true, billing_reason: 'subscription_cycle', collection_method: 'charge_automatically', created: now - 3600,
        currency: 'usd', customer: `cus_${rid(14)}`, customer_email: 'billing@example.com', customer_name: 'Acme Inc.',
        hosted_invoice_url: `https://invoice.stripe.com/i/${rid(30)}`, next_payment_attempt: now + 3 * 86400, paid: false,
        period_start: now - 30 * 86400, period_end: now, status: 'open', subscription: `sub_${rid(24)}`, subtotal: 1999, total: 1999,
        lines: { object: 'list', data: [{ id: `il_${rid(24)}`, object: 'line_item', amount: 1999, currency: 'usd', description: '1 x Team plan (at $19.99 / month)', quantity: 1 }], has_more: false },
      }, now),
  },
  {
    id: 'stripe.customer.subscription.deleted',
    provider: 'Stripe',
    event: 'customer.subscription.deleted',
    sign: 'stripe',
    headers: () => [['User-Agent', 'Stripe/1.0 (+https://stripe.com/docs/webhooks)']],
    amountPaths: ['data.object.items.data.0.price.unit_amount', 'data.object.quantity'],
    textPaths: ['data.object.metadata.account_name', 'data.object.cancellation_details.comment'],
    optionalPaths: ['data.object.metadata', 'data.object.cancellation_details.comment', 'data.object.canceled_at', 'data.object.ended_at'],
    timePaths: [['created', 's'], ['data.object.created', 's'], ['data.object.canceled_at', 's'], ['data.object.ended_at', 's'], ['data.object.current_period_start', 's'], ['data.object.current_period_end', 's']],
    build: (now) =>
      stripeEvent('customer.subscription.deleted', {
        id: `sub_${rid(24)}`, object: 'subscription', cancel_at_period_end: false, canceled_at: now - 10,
        cancellation_details: { comment: 'Too expensive for our team', feedback: 'too_expensive', reason: 'cancellation_requested' },
        created: now - 180 * 86400, currency: 'usd', current_period_start: now - 20 * 86400, current_period_end: now + 10 * 86400,
        customer: `cus_${rid(14)}`, ended_at: now - 10, quantity: 5, status: 'canceled',
        items: { object: 'list', data: [{ id: `si_${rid(14)}`, object: 'subscription_item', quantity: 5, price: { id: `price_${rid(24)}`, object: 'price', currency: 'usd', unit_amount: 1200, recurring: { interval: 'month', interval_count: 1 }, product: `prod_${rid(14)}` } }] },
        metadata: { account_name: 'Globex Corp' },
      }, now),
  },
  {
    id: 'whatsapp.message.text',
    provider: 'WhatsApp Cloud API',
    event: 'messages (inbound text)',
    sign: 'github', // Meta uses X-Hub-Signature-256: sha256=<hmac(app_secret, body)>
    headers: () => [['User-Agent', 'facebookexternalua']],
    amountPaths: [],
    textPaths: ['entry.0.changes.0.value.contacts.0.profile.name', 'entry.0.changes.0.value.messages.0.text.body'],
    optionalPaths: ['entry.0.changes.0.value.contacts', 'entry.0.changes.0.value.metadata.display_phone_number'],
    timePaths: [['entry.0.changes.0.value.messages.0.timestamp', 'sstr']],
    build: (now) => {
      const from = `1555${digits(7)}`;
      return {
        object: 'whatsapp_business_account',
        entry: [{ id: digits(15), changes: [{ field: 'messages', value: {
          messaging_product: 'whatsapp',
          metadata: { display_phone_number: '15550001234', phone_number_id: digits(15) },
          contacts: [{ profile: { name: 'Kerry Fisher' }, wa_id: from }],
          messages: [{ from, id: `wamid.${randomBytes(24).toString('base64')}`, timestamp: String(now), type: 'text', text: { body: 'Hi! Is my order on its way?' } }],
        } }] }],
      };
    },
  },
  {
    id: 'whatsapp.message.image',
    provider: 'WhatsApp Cloud API',
    event: 'messages (inbound image)',
    sign: 'github',
    headers: () => [['User-Agent', 'facebookexternalua']],
    amountPaths: [],
    textPaths: ['entry.0.changes.0.value.contacts.0.profile.name', 'entry.0.changes.0.value.messages.0.image.caption'],
    optionalPaths: ['entry.0.changes.0.value.messages.0.image.caption', 'entry.0.changes.0.value.contacts'],
    timePaths: [['entry.0.changes.0.value.messages.0.timestamp', 'sstr']],
    build: (now) => {
      const from = `4479${digits(8)}`;
      return {
        object: 'whatsapp_business_account',
        entry: [{ id: digits(15), changes: [{ field: 'messages', value: {
          messaging_product: 'whatsapp',
          metadata: { display_phone_number: '15550001234', phone_number_id: digits(15) },
          contacts: [{ profile: { name: 'Priya Patel' }, wa_id: from }],
          messages: [{ from, id: `wamid.${randomBytes(24).toString('base64')}`, timestamp: String(now), type: 'image',
            image: { caption: 'Photo of the damaged package', mime_type: 'image/jpeg', sha256: randomBytes(32).toString('base64'), id: digits(16) } }],
        } }] }],
      };
    },
  },
  {
    id: 'whatsapp.status',
    provider: 'WhatsApp Cloud API',
    event: 'statuses (delivery status)',
    sign: 'github',
    headers: () => [['User-Agent', 'facebookexternalua']],
    amountPaths: [],
    textPaths: [],
    optionalPaths: ['entry.0.changes.0.value.statuses.0.conversation', 'entry.0.changes.0.value.statuses.0.pricing'],
    timePaths: [['entry.0.changes.0.value.statuses.0.timestamp', 'sstr']],
    build: (now) => ({
      object: 'whatsapp_business_account',
      entry: [{ id: digits(15), changes: [{ field: 'messages', value: {
        messaging_product: 'whatsapp',
        metadata: { display_phone_number: '15550001234', phone_number_id: digits(15) },
        statuses: [{ id: `wamid.${randomBytes(24).toString('base64')}`, status: 'delivered', timestamp: String(now), recipient_id: `1555${digits(7)}`,
          conversation: { id: hex(32), origin: { type: 'utility' } },
          pricing: { billable: true, pricing_model: 'CBP', category: 'utility' } }],
      } }] }],
    }),
  },
  {
    id: 'github.push',
    provider: 'GitHub',
    event: 'push',
    sign: 'github',
    headers: () => [['X-GitHub-Event', 'push'], ['X-GitHub-Delivery', randomUUID()], ['X-GitHub-Hook-ID', digits(9)], ['User-Agent', 'GitHub-Hookshot/' + hex(7)]],
    amountPaths: ['repository.size', 'repository.stargazers_count'],
    textPaths: ['head_commit.message', 'commits.0.message', 'head_commit.author.name', 'pusher.name'],
    optionalPaths: ['head_commit', 'repository.description', 'repository.homepage', 'sender.site_admin'],
    timePaths: [['head_commit.timestamp', 'iso'], ['commits.0.timestamp', 'iso'], ['repository.pushed_at', 's']],
    build: (now) => {
      const after = hex(40);
      const before = hex(40);
      const iso = new Date(now * 1000).toISOString();
      const commit = { id: after, tree_id: hex(40), distinct: true, message: 'Fix race condition in webhook retry logic', timestamp: iso,
        url: `https://github.com/octo-org/webhooks-demo/commit/${after}`, author: { name: 'Mona Lisa', email: 'mona@example.com', username: 'monalisa' },
        committer: { name: 'GitHub', email: 'noreply@github.com', username: 'web-flow' }, added: [], removed: [], modified: ['src/retry.js'] };
      return {
        ref: 'refs/heads/main', before, after, created: false, deleted: false, forced: false, base_ref: null,
        compare: `https://github.com/octo-org/webhooks-demo/compare/${before.slice(0, 12)}...${after.slice(0, 12)}`,
        commits: [commit], head_commit: commit,
        repository: { id: Number(digits(9)), node_id: `R_${rid(16)}`, name: 'webhooks-demo', full_name: 'octo-org/webhooks-demo', private: false,
          owner: { name: 'octo-org', login: 'octo-org', id: Number(digits(8)), type: 'Organization' },
          html_url: 'https://github.com/octo-org/webhooks-demo', description: 'Demo repository for webhooks', homepage: null,
          size: 1520, stargazers_count: 42, default_branch: 'main', pushed_at: now, created_at: now - 400 * 86400 },
        pusher: { name: 'monalisa', email: 'mona@example.com' },
        sender: { login: 'monalisa', id: Number(digits(8)), type: 'User', site_admin: false },
      };
    },
  },
  {
    id: 'github.pull_request',
    provider: 'GitHub',
    event: 'pull_request (opened)',
    sign: 'github',
    headers: () => [['X-GitHub-Event', 'pull_request'], ['X-GitHub-Delivery', randomUUID()], ['X-GitHub-Hook-ID', digits(9)], ['User-Agent', 'GitHub-Hookshot/' + hex(7)]],
    amountPaths: ['number', 'pull_request.additions', 'pull_request.deletions', 'pull_request.changed_files'],
    textPaths: ['pull_request.title', 'pull_request.body', 'pull_request.user.login'],
    optionalPaths: ['pull_request.body', 'pull_request.milestone', 'pull_request.labels', 'pull_request.requested_reviewers'],
    timePaths: [['pull_request.created_at', 'iso'], ['pull_request.updated_at', 'iso']],
    build: (now) => {
      const iso = new Date(now * 1000).toISOString();
      const n = 128;
      return {
        action: 'opened', number: n,
        pull_request: { id: Number(digits(10)), node_id: `PR_${rid(16)}`, number: n, state: 'open', locked: false, draft: false,
          title: 'Add idempotency keys to webhook handler', body: 'This PR stores processed event ids to avoid double-processing.\n\nCloses #120',
          html_url: `https://github.com/octo-org/webhooks-demo/pull/${n}`, user: { login: 'hubot', id: Number(digits(8)), type: 'User' },
          labels: [{ id: Number(digits(9)), name: 'enhancement', color: 'a2eeef' }], milestone: null, requested_reviewers: [{ login: 'monalisa', id: Number(digits(8)) }],
          created_at: iso, updated_at: iso, merged: false, mergeable: null, commits: 3, additions: 120, deletions: 14, changed_files: 4,
          head: { label: 'octo-org:idempotency', ref: 'idempotency', sha: hex(40) }, base: { label: 'octo-org:main', ref: 'main', sha: hex(40) } },
        repository: { id: Number(digits(9)), name: 'webhooks-demo', full_name: 'octo-org/webhooks-demo', private: false, default_branch: 'main' },
        sender: { login: 'hubot', id: Number(digits(8)), type: 'User' },
      };
    },
  },
  {
    id: 'shopify.orders.create',
    provider: 'Shopify',
    event: 'orders/create',
    sign: 'generic', // X-Shopify-Hmac-Sha256: base64(HMAC-SHA256(secret, body))
    headers: () => [['X-Shopify-Topic', 'orders/create'], ['X-Shopify-Shop-Domain', 'example-shop.myshopify.com'], ['X-Shopify-API-Version', '2024-07'], ['X-Shopify-Webhook-Id', randomUUID()], ['X-Shopify-Triggered-At', new Date().toISOString()]],
    amountPaths: ['total_price', 'subtotal_price', 'total_tax', 'line_items.0.price', 'line_items.0.quantity'],
    textPaths: ['customer.first_name', 'customer.last_name', 'line_items.0.title', 'note', 'shipping_address.address1'],
    optionalPaths: ['note', 'customer.phone', 'shipping_address', 'discount_codes', 'line_items.0.variant_title'],
    timePaths: [['created_at', 'iso'], ['updated_at', 'iso'], ['processed_at', 'iso']],
    build: (now) => {
      const iso = new Date(now * 1000).toISOString();
      return {
        id: Number(digits(13)), admin_graphql_api_id: `gid://shopify/Order/${digits(13)}`, name: `#${digits(4)}`, order_number: Number(digits(4)),
        email: 'customer@example.com', created_at: iso, updated_at: iso, processed_at: iso, currency: 'USD', financial_status: 'paid',
        fulfillment_status: null, subtotal_price: '59.98', total_tax: '4.80', total_price: '64.78', total_discounts: '0.00',
        note: 'Please leave at the back door', discount_codes: [], test: false,
        customer: { id: Number(digits(13)), email: 'customer@example.com', first_name: 'Alex', last_name: 'Rivera', phone: '+15555550123' },
        line_items: [{ id: Number(digits(13)), product_id: Number(digits(13)), variant_id: Number(digits(13)), title: 'Organic Cotton T-Shirt', variant_title: 'M / Navy', quantity: 2, price: '29.99', sku: 'TSHIRT-M-NVY', requires_shipping: true, taxable: true }],
        shipping_address: { first_name: 'Alex', last_name: 'Rivera', address1: '123 Main St', city: 'Austin', province: 'Texas', province_code: 'TX', zip: '78701', country: 'United States', country_code: 'US' },
      };
    },
  },
  {
    id: 'slack.event.message',
    provider: 'Slack',
    event: 'event_callback (message.channels)',
    sign: 'generic',
    headers: () => [['User-Agent', 'Slackbot 1.0 (+https://api.slack.com/robots)'], ['X-Slack-Request-Timestamp', String(Math.floor(Date.now() / 1000))]],
    amountPaths: [],
    textPaths: ['event.text'],
    optionalPaths: ['event.thread_ts', 'authorizations', 'event.client_msg_id'],
    timePaths: [['event_time', 's'], ['event.ts', 'slackts'], ['event.event_ts', 'slackts']],
    build: (now) => {
      const ts = `${now}.${digits(6)}`;
      return {
        token: rid(24), team_id: `T${rid(10).toUpperCase()}`, api_app_id: `A${rid(10).toUpperCase()}`,
        event: { type: 'message', channel: `C${rid(10).toUpperCase()}`, user: `U${rid(10).toUpperCase()}`, text: 'Deploy finished :rocket: <@U0123ABCD> please verify', ts, event_ts: ts, channel_type: 'channel', client_msg_id: randomUUID(), thread_ts: undefined },
        type: 'event_callback', event_id: `Ev${rid(10).toUpperCase()}`, event_time: now,
        authorizations: [{ enterprise_id: null, team_id: `T${rid(10).toUpperCase()}`, user_id: `U${rid(10).toUpperCase()}`, is_bot: true, is_enterprise_install: false }],
        is_ext_shared_channel: false,
      };
    },
  },
];

export function findTemplate(id) {
  return TEMPLATES.find((t) => t.id === id) || null;
}

export function catalog() {
  return {
    templates: TEMPLATES.map((t) => ({ id: t.id, provider: t.provider, event: t.event, sign: t.sign })),
    scenarios: Object.entries(SCENARIOS).map(([id, description]) => ({ id, description })),
  };
}

function adjustAmount(value, mode, i) {
  const asString = typeof value === 'string';
  let n;
  if (mode === 'huge') n = asString ? '99999999999.99' : 9007199254740991 - i;
  else n = i % 2 === 0 ? (asString ? '0.00' : 0) : asString ? '-15.00' : -1500;
  return n;
}

function shiftTime(value, unit, deltaSec) {
  if (unit === 's' && typeof value === 'number') return value + deltaSec;
  if (unit === 'sstr' && typeof value === 'string') return String(Number(value) + deltaSec);
  if (unit === 'iso' && typeof value === 'string') return new Date(Date.parse(value) + deltaSec * 1000).toISOString();
  if (unit === 'slackts' && typeof value === 'string') return `${Number(value.split('.')[0]) + deltaSec}.${value.split('.')[1] || '000000'}`;
  return value;
}

/** Build a static payload for a template + scenario. Returns { payload, notes, repeat }. */
export function buildStatic(template, scenario) {
  const now = Math.floor(Date.now() / 1000);
  const payload = JSON.parse(JSON.stringify(template.build(now)));
  let notes = SCENARIOS[scenario] || SCENARIOS.happy_path;
  let repeat = 1;
  switch (scenario) {
    case 'missing_optional':
      for (const p of template.optionalPaths) delAt(payload, p);
      break;
    case 'unicode':
      template.textPaths.forEach((p, i) => getAt(payload, p) !== undefined && setAt(payload, p, UNICODE_SAMPLES[i % UNICODE_SAMPLES.length]));
      if (!template.textPaths.length) notes += ' (This event type has no free-text fields; payload unchanged.)';
      break;
    case 'huge_amounts':
    case 'zero_negative':
      template.amountPaths.forEach((p, i) => {
        const v = getAt(payload, p);
        if (v !== undefined) setAt(payload, p, adjustAmount(v, scenario === 'huge_amounts' ? 'huge' : 'zero', i));
      });
      if (!template.amountPaths.length) notes += ' (This event type has no amount fields; payload unchanged.)';
      break;
    case 'duplicate_delivery':
      repeat = 2;
      notes += ' Send it with repeat = 2: both deliveries carry the same event id.';
      break;
    case 'out_of_order':
      for (const [p, unit] of template.timePaths) {
        const v = getAt(payload, p);
        if (v !== undefined) setAt(payload, p, shiftTime(v, unit, -3600));
      }
      notes += ' Timestamps were moved one hour into the past.';
      break;
    default:
      break;
  }
  return { payload, notes, repeat };
}

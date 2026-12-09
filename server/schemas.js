// JSON Schema validation (ajv + ajv-formats) with built-in schemas for common webhook events.
import { createHash } from 'node:crypto';
import Ajv from 'ajv';
import Ajv2019 from 'ajv/dist/2019.js';
import Ajv2020 from 'ajv/dist/2020.js';
import addFormats from 'ajv-formats';

const opts = { allErrors: true, strict: false, allowUnionTypes: true, validateSchema: true, messages: true };
const engines = {
  draft7: addFormats(new Ajv(opts)),
  draft2019: addFormats(new Ajv2019(opts)),
  draft2020: addFormats(new Ajv2020(opts)),
};

const unix = { type: 'integer', minimum: 0 };
const nonEmpty = { type: 'string', minLength: 1 };

const stripeEnvelope = (type, objectSchema) => ({
  $schema: 'http://json-schema.org/draft-07/schema#',
  title: `Stripe ${type}`,
  type: 'object',
  required: ['id', 'object', 'type', 'created', 'data', 'livemode'],
  properties: {
    id: { type: 'string', pattern: '^evt_' },
    object: { const: 'event' },
    api_version: { type: ['string', 'null'] },
    created: unix,
    livemode: { type: 'boolean' },
    pending_webhooks: { type: 'integer', minimum: 0 },
    type: { const: type },
    data: { type: 'object', required: ['object'], properties: { object: objectSchema } },
  },
});

const money = { type: 'integer', minimum: 0 };
const currency = { type: 'string', pattern: '^[a-z]{3}$' };

export const BUILTIN_SCHEMAS = {
  'stripe.payment_intent.succeeded': stripeEnvelope('payment_intent.succeeded', {
    type: 'object',
    required: ['id', 'object', 'amount', 'amount_received', 'currency', 'status'],
    properties: {
      id: { type: 'string', pattern: '^pi_' },
      object: { const: 'payment_intent' },
      amount: { type: 'integer', minimum: 1 },
      amount_received: money,
      currency,
      status: { const: 'succeeded' },
      customer: { type: ['string', 'null'] },
      receipt_email: { type: ['string', 'null'], format: 'email' },
      metadata: { type: 'object', additionalProperties: { type: 'string' } },
    },
  }),
  'stripe.charge.refunded': stripeEnvelope('charge.refunded', {
    type: 'object',
    required: ['id', 'object', 'amount', 'amount_refunded', 'currency', 'refunded'],
    properties: {
      id: { type: 'string', pattern: '^ch_' },
      object: { const: 'charge' },
      amount: { type: 'integer', minimum: 1 },
      amount_refunded: money,
      currency,
      refunded: { type: 'boolean' },
      receipt_url: { type: ['string', 'null'], format: 'uri' },
    },
  }),
  'stripe.invoice.payment_failed': stripeEnvelope('invoice.payment_failed', {
    type: 'object',
    required: ['id', 'object', 'amount_due', 'currency', 'customer', 'status', 'attempt_count'],
    properties: {
      id: { type: 'string', pattern: '^in_' },
      object: { const: 'invoice' },
      amount_due: money,
      amount_remaining: money,
      currency,
      customer: { type: 'string', pattern: '^cus_' },
      status: { enum: ['draft', 'open', 'paid', 'uncollectible', 'void'] },
      attempt_count: { type: 'integer', minimum: 0 },
      customer_email: { type: ['string', 'null'], format: 'email' },
      next_payment_attempt: { type: ['integer', 'null'] },
    },
  }),
  'stripe.customer.subscription.deleted': stripeEnvelope('customer.subscription.deleted', {
    type: 'object',
    required: ['id', 'object', 'customer', 'status', 'items'],
    properties: {
      id: { type: 'string', pattern: '^sub_' },
      object: { const: 'subscription' },
      customer: { type: 'string', pattern: '^cus_' },
      status: { const: 'canceled' },
      canceled_at: { type: ['integer', 'null'] },
      ended_at: { type: ['integer', 'null'] },
      quantity: { type: 'integer', minimum: 0 },
      items: { type: 'object', required: ['data'], properties: { data: { type: 'array' } } },
    },
  }),
  'whatsapp.webhook': {
    $schema: 'http://json-schema.org/draft-07/schema#',
    title: 'WhatsApp Cloud API webhook (messages / statuses)',
    type: 'object',
    required: ['object', 'entry'],
    properties: {
      object: { const: 'whatsapp_business_account' },
      entry: {
        type: 'array',
        minItems: 1,
        items: {
          type: 'object',
          required: ['id', 'changes'],
          properties: {
            id: nonEmpty,
            changes: {
              type: 'array',
              minItems: 1,
              items: {
                type: 'object',
                required: ['field', 'value'],
                properties: {
                  field: { const: 'messages' },
                  value: {
                    type: 'object',
                    required: ['messaging_product', 'metadata'],
                    properties: {
                      messaging_product: { const: 'whatsapp' },
                      metadata: { type: 'object', required: ['phone_number_id'], properties: { phone_number_id: nonEmpty, display_phone_number: { type: 'string' } } },
                      messages: {
                        type: 'array',
                        items: {
                          type: 'object',
                          required: ['from', 'id', 'timestamp', 'type'],
                          properties: {
                            from: { type: 'string', pattern: '^[0-9]{6,20}$' },
                            id: { type: 'string', pattern: '^wamid\\.' },
                            timestamp: { type: 'string', pattern: '^[0-9]+$' },
                            type: { enum: ['text', 'image', 'audio', 'video', 'document', 'sticker', 'location', 'contacts', 'interactive', 'button', 'reaction', 'order', 'system', 'unknown'] },
                            text: { type: 'object', required: ['body'], properties: { body: { type: 'string' } } },
                            image: { type: 'object', required: ['id', 'mime_type'], properties: { id: nonEmpty, mime_type: nonEmpty, caption: { type: 'string' }, sha256: { type: 'string' } } },
                          },
                        },
                      },
                      statuses: {
                        type: 'array',
                        items: {
                          type: 'object',
                          required: ['id', 'status', 'timestamp', 'recipient_id'],
                          properties: { status: { enum: ['sent', 'delivered', 'read', 'failed', 'deleted'] }, timestamp: { type: 'string', pattern: '^[0-9]+$' } },
                        },
                      },
                    },
                  },
                },
              },
            },
          },
        },
      },
    },
  },
  'github.push': {
    $schema: 'http://json-schema.org/draft-07/schema#',
    title: 'GitHub push',
    type: 'object',
    required: ['ref', 'before', 'after', 'repository', 'pusher', 'sender', 'commits'],
    properties: {
      ref: { type: 'string', pattern: '^refs/' },
      before: { type: 'string', pattern: '^[0-9a-f]{40}$' },
      after: { type: 'string', pattern: '^[0-9a-f]{40}$' },
      created: { type: 'boolean' },
      deleted: { type: 'boolean' },
      forced: { type: 'boolean' },
      commits: {
        type: 'array',
        items: { type: 'object', required: ['id', 'message', 'timestamp', 'author'], properties: { id: { type: 'string' }, message: { type: 'string' }, timestamp: { type: 'string', format: 'date-time' } } },
      },
      head_commit: { type: ['object', 'null'] },
      repository: { type: 'object', required: ['id', 'name', 'full_name'], properties: { id: { type: 'integer' }, full_name: { type: 'string', pattern: '^[^/]+/[^/]+$' } } },
      pusher: { type: 'object', required: ['name'] },
      sender: { type: 'object', required: ['login', 'id'] },
    },
  },
  'github.pull_request': {
    $schema: 'http://json-schema.org/draft-07/schema#',
    title: 'GitHub pull_request',
    type: 'object',
    required: ['action', 'number', 'pull_request', 'repository', 'sender'],
    properties: {
      action: { enum: ['assigned', 'auto_merge_disabled', 'auto_merge_enabled', 'closed', 'converted_to_draft', 'demilestoned', 'dequeued', 'edited', 'enqueued', 'labeled', 'locked', 'milestoned', 'opened', 'ready_for_review', 'reopened', 'review_request_removed', 'review_requested', 'synchronize', 'unassigned', 'unlabeled', 'unlocked'] },
      number: { type: 'integer', minimum: 1 },
      pull_request: {
        type: 'object',
        required: ['id', 'number', 'state', 'title', 'user', 'head', 'base'],
        properties: { state: { enum: ['open', 'closed'] }, title: { type: 'string', minLength: 1 }, body: { type: ['string', 'null'] }, created_at: { type: 'string', format: 'date-time' } },
      },
      repository: { type: 'object', required: ['id', 'full_name'] },
      sender: { type: 'object', required: ['login'] },
    },
  },
  'shopify.orders.create': {
    $schema: 'http://json-schema.org/draft-07/schema#',
    title: 'Shopify orders/create',
    type: 'object',
    required: ['id', 'created_at', 'currency', 'total_price', 'line_items'],
    properties: {
      id: { type: 'integer' },
      email: { type: ['string', 'null'], format: 'email' },
      created_at: { type: 'string', format: 'date-time' },
      currency: { type: 'string', pattern: '^[A-Z]{3}$' },
      total_price: { type: 'string', pattern: '^[0-9]+(\\.[0-9]{1,2})?$' },
      subtotal_price: { type: 'string', pattern: '^[0-9]+(\\.[0-9]{1,2})?$' },
      financial_status: { enum: ['pending', 'authorized', 'partially_paid', 'paid', 'partially_refunded', 'refunded', 'voided', null] },
      line_items: {
        type: 'array',
        minItems: 1,
        items: { type: 'object', required: ['id', 'title', 'quantity', 'price'], properties: { quantity: { type: 'integer', minimum: 1 }, price: { type: 'string', pattern: '^[0-9]+(\\.[0-9]{1,2})?$' } } },
      },
    },
  },
  'slack.event_callback': {
    $schema: 'http://json-schema.org/draft-07/schema#',
    title: 'Slack Events API event_callback',
    type: 'object',
    required: ['type', 'team_id', 'api_app_id', 'event', 'event_id', 'event_time'],
    properties: {
      type: { const: 'event_callback' },
      team_id: { type: 'string', pattern: '^T' },
      api_app_id: { type: 'string', pattern: '^A' },
      event_id: { type: 'string', pattern: '^Ev' },
      event_time: unix,
      event: { type: 'object', required: ['type'], properties: { type: nonEmpty, ts: { type: 'string', pattern: '^[0-9]+\\.[0-9]+$' }, text: { type: 'string' } } },
    },
  },
};

export const BUILTIN_LABELS = {
  'stripe.payment_intent.succeeded': 'Stripe - payment_intent.succeeded',
  'stripe.charge.refunded': 'Stripe - charge.refunded',
  'stripe.invoice.payment_failed': 'Stripe - invoice.payment_failed',
  'stripe.customer.subscription.deleted': 'Stripe - customer.subscription.deleted',
  'whatsapp.webhook': 'WhatsApp Cloud API - messages/statuses',
  'github.push': 'GitHub - push',
  'github.pull_request': 'GitHub - pull_request',
  'shopify.orders.create': 'Shopify - orders/create',
  'slack.event_callback': 'Slack - event_callback',
};

// Which built-in schema matches each mock template.
export const TEMPLATE_SCHEMA = {
  'stripe.payment_intent.succeeded': 'stripe.payment_intent.succeeded',
  'stripe.charge.refunded': 'stripe.charge.refunded',
  'stripe.invoice.payment_failed': 'stripe.invoice.payment_failed',
  'stripe.customer.subscription.deleted': 'stripe.customer.subscription.deleted',
  'whatsapp.message.text': 'whatsapp.webhook',
  'whatsapp.message.image': 'whatsapp.webhook',
  'whatsapp.status': 'whatsapp.webhook',
  'github.push': 'github.push',
  'github.pull_request': 'github.pull_request',
  'shopify.orders.create': 'shopify.orders.create',
  'slack.event.message': 'slack.event_callback',
};

const compiled = new Map(); // hash -> validate fn (bounded)

function engineFor(schema) {
  const s = typeof schema?.$schema === 'string' ? schema.$schema : '';
  if (s.includes('2020-12')) return engines.draft2020;
  if (s.includes('2019-09')) return engines.draft2019;
  return engines.draft7;
}

export class SchemaError extends Error {
  constructor(message) {
    super(message);
    this.name = 'SchemaError';
    this.status = 400;
  }
}

function getValidator(schema) {
  const key = createHash('sha256').update(JSON.stringify(schema)).digest('hex');
  if (compiled.has(key)) return compiled.get(key);
  const engine = engineFor(schema);
  // Strip $id so user schemas never collide in the shared ajv registry.
  const { $id, ...rest } = schema;
  let fn;
  try {
    fn = engine.compile(rest);
  } catch (err) {
    throw new SchemaError(`Invalid JSON Schema: ${String(err?.message || 'compile error').slice(0, 300)}`);
  }
  compiled.set(key, fn);
  if (compiled.size > 100) compiled.delete(compiled.keys().next().value);
  return fn;
}

/** Validate body text against a schema. Returns { valid, errors[] } or { valid:false, parseError }. */
export function validateBody(bodyText, schema) {
  if (schema === null || typeof schema !== 'object' || Array.isArray(schema)) throw new SchemaError('Schema must be a JSON object.');
  let data;
  try {
    data = JSON.parse(bodyText);
  } catch {
    return { valid: false, parseError: 'Body is not valid JSON.', errors: [] };
  }
  const validate = getValidator(schema);
  const valid = validate(data);
  const errors = (validate.errors || []).slice(0, 50).map((e) => ({
    path: e.instancePath || '/',
    message: e.message || 'invalid',
    keyword: e.keyword,
    params: e.params,
  }));
  return { valid: Boolean(valid), errors };
}

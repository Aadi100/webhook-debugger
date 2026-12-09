// Minimal DeepSeek (OpenAI-compatible) client. The API key never leaves the server.
const API_URL = 'https://api.deepseek.com/chat/completions';
const MODEL = 'deepseek-chat';

export class LLMError extends Error {
  constructor(message, status = 502) {
    super(message);
    this.name = 'LLMError';
    this.status = status;
  }
}

export function hasLLMKey() {
  return typeof process.env.DEEPSEEK_API_KEY === 'string' && process.env.DEEPSEEK_API_KEY.trim().length > 0;
}

/**
 * Send a chat completion request. Returns the assistant message content (string).
 */
export async function chat({ messages, json = false, temperature = 0.3, maxTokens = 4000, timeoutMs = 120_000 }) {
  if (!hasLLMKey()) throw new LLMError('This feature is temporarily unavailable. Please try again later.', 503);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(API_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${process.env.DEEPSEEK_API_KEY.trim()}`,
      },
      body: JSON.stringify({
        model: MODEL,
        messages,
        temperature,
        max_tokens: Math.min(maxTokens, 8192),
        ...(json ? { response_format: { type: 'json_object' } } : {}),
      }),
      signal: controller.signal,
    });
    if (!res.ok) {
      // Do not echo the upstream body (it could contain request details); status is enough.
      const status = res.status === 401 || res.status === 403 ? 502 : res.status === 429 ? 429 : 502;
      console.error(`[llm] provider returned HTTP ${res.status}`);
      throw new LLMError(res.status === 429 ? 'The AI service is busy. Please try again in a few minutes.' : 'This feature is temporarily unavailable. Please try again later.', status === 502 ? 503 : status);
    }
    const data = await res.json();
    const content = data?.choices?.[0]?.message?.content;
    if (typeof content !== 'string' || content.length === 0) throw new LLMError('The AI service returned an empty response. Please try again.');
    return content;
  } catch (err) {
    if (err instanceof LLMError) throw err;
    if (err?.name === 'AbortError') throw new LLMError('The AI service took too long to respond. Please try again.', 504);
    throw new LLMError('This feature is temporarily unavailable. Please try again later.');
  } finally {
    clearTimeout(timer);
  }
}

function stripFences(text) {
  const t = text.trim();
  const m = t.match(/^```(?:json)?\s*([\s\S]*?)\s*```$/i);
  return m ? m[1] : t;
}

/**
 * Chat in JSON mode and validate the result with a zod schema. LLM output is untrusted.
 */
export async function chatJSON(opts, schema) {
  const raw = await chat({ ...opts, json: true });
  let parsed;
  try {
    parsed = JSON.parse(stripFences(raw));
  } catch {
    throw new LLMError('The AI service returned an unreadable response. Please try again.');
  }
  const result = schema.safeParse(parsed);
  if (!result.success) throw new LLMError('The AI service returned an unexpected response. Please try again.');
  return result.data;
}

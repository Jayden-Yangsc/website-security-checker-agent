'use strict';

/**
 * Model adapters. The agent loop only knows one interface:
 *   decide(history, toolDefinitions) -> { type: 'tool_call', id, name, args }
 *                                    | { type: 'final', text }
 * history entries: { role:'user', content }
 *                  { role:'tool_call', id, name, args }
 *                  { role:'tool', id, name, result }
 *
 * Provider selection (env):
 *   AGENT_PROVIDER=mock|anthropic|openai   (default: auto)
 *   ANTHROPIC_API_KEY / ANTHROPIC_MODEL    (default model: claude-sonnet-4-5)
 *   OPENAI_API_KEY / OPENAI_MODEL          (default model: gpt-4o-mini)
 * With no key configured the deterministic mock model runs the full loop,
 * so a fresh clone demos end-to-end with zero configuration.
 */

const SYSTEM_PROMPT = [
  'You are a defensive website security checker agent.',
  'Use the provided tools to inspect the exact URL the user gave you.',
  'Call check_https, check_tls_certificate, check_redirects, check_security_headers and check_cookies (in any order that makes sense), then finish with a concise summary of the findings and the most important fixes.',
  'Never invent results: only report what the tools returned. The score and grade come from the tools.',
  'You only read public response headers. Never suggest vulnerability scanning, port scanning or login attempts.',
].join(' ');

const MOCK_ORDER = ['check_https', 'check_tls_certificate', 'check_redirects', 'check_security_headers', 'check_cookies'];

function createMockModel(targetUrl) {
  return {
    mode: 'mock',
    name: 'mock (no API key configured)',
    async decide(history) {
      const done = history.filter((m) => m.role === 'tool').map((m) => m.name);
      const next = MOCK_ORDER.find((name) => !done.includes(name));
      if (next) {
        return { type: 'tool_call', id: `mock-${next}`, name: next, args: { url: targetUrl } };
      }
      const headers = history.find((m) => m.role === 'tool' && m.name === 'check_security_headers');
      const https = history.find((m) => m.role === 'tool' && m.name === 'check_https');
      const failed = [];
      for (const entry of history.filter((m) => m.role === 'tool')) {
        const checks = entry.result && entry.result.checks
          ? entry.result.checks
          : entry.result && entry.result.check ? [entry.result.check] : [];
        for (const check of checks) {
          if (check && check.status !== 'pass') failed.push(check.label);
        }
      }
      const score = headers && headers.result ? headers.result.score : null;
      const grade = headers && headers.result ? headers.result.grade : null;
      const httpsText = https && https.result && https.result.https
        ? 'served over HTTPS'
        : 'not served over HTTPS';
      const text = score === null
        ? `Checked ${targetUrl}: ${httpsText}.`
        : `Checked ${targetUrl}: ${httpsText}, score ${score}/100 (grade ${grade}).` +
          (failed.length ? ` Needs attention: ${[...new Set(failed)].join(', ')}.` : ' All checks passed.');
      return { type: 'final', text };
    },
  };
}

async function postJson(fetchFn, url, headers, body) {
  const response = await fetchFn(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(30000),
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const detail = (data.error && (data.error.message || data.error.type)) || response.status;
    throw new Error(`Model API error (${response.status}): ${detail}`);
  }
  return data;
}

function createAnthropicModel({ apiKey, model, fetchFn = fetch }) {
  return {
    mode: 'anthropic',
    name: model,
    async decide(history, toolDefinitions) {
      const messages = [];
      for (const entry of history) {
        if (entry.role === 'user') {
          messages.push({ role: 'user', content: entry.content });
        } else if (entry.role === 'tool_call') {
          messages.push({
            role: 'assistant',
            content: [{ type: 'tool_use', id: entry.id, name: entry.name, input: entry.args }],
          });
        } else if (entry.role === 'tool') {
          messages.push({
            role: 'user',
            content: [{
              type: 'tool_result',
              tool_use_id: entry.id,
              content: JSON.stringify(entry.result),
              is_error: Boolean(entry.result && entry.result.error),
            }],
          });
        }
      }
      const data = await postJson(fetchFn, 'https://api.anthropic.com/v1/messages', {
        'x-api-key': apiKey,
        'anthropic-version': '2023-06-01',
      }, {
        model,
        max_tokens: 1024,
        system: SYSTEM_PROMPT,
        tools: toolDefinitions.map((t) => ({
          name: t.name, description: t.description, input_schema: t.parameters,
        })),
        messages,
      });
      const blocks = data.content || [];
      const toolUse = blocks.find((b) => b.type === 'tool_use');
      if (toolUse) {
        return { type: 'tool_call', id: toolUse.id, name: toolUse.name, args: toolUse.input || {} };
      }
      const text = blocks.filter((b) => b.type === 'text').map((b) => b.text).join('\n').trim();
      return { type: 'final', text: text || 'Agent finished without a summary.' };
    },
  };
}

function createOpenAiModel({ apiKey, model, fetchFn = fetch }) {
  return {
    mode: 'openai',
    name: model,
    async decide(history, toolDefinitions) {
      const messages = [{ role: 'system', content: SYSTEM_PROMPT }];
      for (const entry of history) {
        if (entry.role === 'user') {
          messages.push({ role: 'user', content: entry.content });
        } else if (entry.role === 'tool_call') {
          messages.push({
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: entry.id,
              type: 'function',
              function: { name: entry.name, arguments: JSON.stringify(entry.args) },
            }],
          });
        } else if (entry.role === 'tool') {
          messages.push({ role: 'tool', tool_call_id: entry.id, content: JSON.stringify(entry.result) });
        }
      }
      const data = await postJson(fetchFn, 'https://api.openai.com/v1/chat/completions', {
        authorization: `Bearer ${apiKey}`,
      }, {
        model,
        messages,
        tools: toolDefinitions.map((t) => ({
          type: 'function',
          function: { name: t.name, description: t.description, parameters: t.parameters },
        })),
      });
      const message = data.choices && data.choices[0] && data.choices[0].message;
      const call = message && message.tool_calls && message.tool_calls[0];
      if (call) {
        let args = {};
        try { args = JSON.parse(call.function.arguments || '{}'); } catch { args = {}; }
        return { type: 'tool_call', id: call.id, name: call.function.name, args };
      }
      return { type: 'final', text: (message && message.content) || 'Agent finished without a summary.' };
    },
  };
}

function createModel({ env = process.env, targetUrl, fetchFn } = {}) {
  const provider = (env.AGENT_PROVIDER || 'auto').toLowerCase();
  if (provider === 'mock') return createMockModel(targetUrl);
  if (provider === 'anthropic' || (provider === 'auto' && env.ANTHROPIC_API_KEY)) {
    if (!env.ANTHROPIC_API_KEY) throw new Error('AGENT_PROVIDER=anthropic but ANTHROPIC_API_KEY is not set.');
    return createAnthropicModel({
      apiKey: env.ANTHROPIC_API_KEY,
      model: env.ANTHROPIC_MODEL || 'claude-sonnet-4-5',
      fetchFn,
    });
  }
  if (provider === 'openai' || (provider === 'auto' && env.OPENAI_API_KEY)) {
    if (!env.OPENAI_API_KEY) throw new Error('AGENT_PROVIDER=openai but OPENAI_API_KEY is not set.');
    return createOpenAiModel({
      apiKey: env.OPENAI_API_KEY,
      model: env.OPENAI_MODEL || 'gpt-4o-mini',
      fetchFn,
    });
  }
  if (provider !== 'auto') throw new Error(`Unknown AGENT_PROVIDER: ${provider}`);
  return createMockModel(targetUrl);
}

module.exports = { createModel, createMockModel, SYSTEM_PROMPT };

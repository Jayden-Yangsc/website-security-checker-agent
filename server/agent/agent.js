'use strict';

const { assertPublicUrl } = require('../utils/ssrfGuard');
const { createTools } = require('./tools');
const { createModel } = require('./model');

/**
 * The agent loop: model decides -> tool executes -> observation feeds back
 * -> model decides again, until the model finishes, the step cap is hit,
 * or the overall deadline passes. Tool errors (including SSRF refusals)
 * become observations instead of crashes, so a real model can recover;
 * the trace records every step for the UI and for debugging.
 *
 * The final report's score/grade/checks are assembled from tool
 * observations (deterministic rules), never from model-generated numbers.
 */

const DEFAULT_MAX_STEPS = 8;
const DEFAULT_TIMEOUT_MS = 60000;

class AgentTimeoutError extends Error {
  constructor(trace) {
    super('Agent scan timed out.');
    this.name = 'AgentTimeoutError';
    this.statusCode = 504;
    this.trace = trace;
  }
}

function buildReport(history, summary, stoppedReason) {
  const byTool = {};
  for (const entry of history) {
    if (entry.role === 'tool' && entry.result && !entry.result.error) {
      byTool[entry.name] = entry.result;
    }
  }
  const checks = [];
  if (byTool.check_https && byTool.check_https.check) checks.push(byTool.check_https.check);
  if (byTool.check_tls_certificate && byTool.check_tls_certificate.check) checks.push(byTool.check_tls_certificate.check);
  if (byTool.check_security_headers) checks.push(...byTool.check_security_headers.checks);
  if (byTool.check_cookies && byTool.check_cookies.check) checks.push(byTool.check_cookies.check);

  const headers = byTool.check_security_headers || {};
  return {
    score: typeof headers.score === 'number' ? headers.score : null,
    grade: headers.grade || null,
    finalUrl: (byTool.check_https && byTool.check_https.finalUrl) ||
      (byTool.check_redirects && byTool.check_redirects.finalUrl) || null,
    statusCode: byTool.check_https ? byTool.check_https.statusCode : null,
    redirectChain: byTool.check_redirects ? byTool.check_redirects.redirectChain : [],
    checks,
    recommendations: checks.filter((c) => c.recommendation).map((c) => c.recommendation),
    summary,
    complete: stoppedReason === 'final',
    stoppedReason,
  };
}

async function runAgentScan(url, {
  model,
  env = process.env,
  fetchFn,
  lookup,
  fetchCertificateFn,
  maxSteps = Number(env.AGENT_MAX_STEPS) || DEFAULT_MAX_STEPS,
  timeoutMs = Number(env.AGENT_TIMEOUT_MS) || DEFAULT_TIMEOUT_MS,
} = {}) {
  // Fail fast on SSRF-blocked targets before any model call.
  await assertPublicUrl(url, lookup);

  const activeModel = model || createModel({ env, targetUrl: url });
  const { definitions, executors } = createTools(url, { fetchFn, lookup, fetchCertificateFn });
  const history = [{
    role: 'user',
    content: `Check the security posture of ${url} using the available tools, then summarise the findings and the most important fixes.`,
  }];
  const trace = [];
  const deadline = Date.now() + timeoutMs;
  let summary = '';
  let stoppedReason = 'max_steps';
  let steps = 0;

  for (let step = 1; step <= maxSteps; step += 1) {
    if (Date.now() > deadline) throw new AgentTimeoutError(trace);
    steps = step;

    let timer;
    const decision = await Promise.race([
      activeModel.decide(history, definitions),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new AgentTimeoutError(trace)),
          Math.max(0, deadline - Date.now()));
      }),
    ]).finally(() => clearTimeout(timer));

    if (decision.type === 'final') {
      summary = decision.text;
      stoppedReason = 'final';
      trace.push({ step, type: 'final', text: summary });
      break;
    }

    const id = decision.id || `call-${step}`;
    history.push({ role: 'tool_call', id, name: decision.name, args: decision.args || {} });
    const started = Date.now();
    let result;
    const executor = executors[decision.name];
    if (!executor) {
      result = { error: `Unknown tool: ${decision.name}. Available: ${Object.keys(executors).join(', ')}.` };
    } else {
      try {
        result = await executor(decision.args || {});
      } catch (err) {
        result = { error: err.message };
      }
    }
    history.push({ role: 'tool', id, name: decision.name, result });
    trace.push({
      step,
      type: 'tool_call',
      tool: decision.name,
      args: decision.args || {},
      result,
      durationMs: Date.now() - started,
    });
  }

  if (stoppedReason === 'max_steps') {
    summary = `Stopped after ${maxSteps} steps without a final summary; report below is based on the checks completed so far.`;
  }

  return {
    url,
    mode: activeModel.mode,
    model: activeModel.name,
    steps,
    trace,
    report: buildReport(history, summary, stoppedReason),
  };
}

module.exports = { runAgentScan, AgentTimeoutError, DEFAULT_MAX_STEPS, DEFAULT_TIMEOUT_MS };

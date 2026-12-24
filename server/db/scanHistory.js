'use strict';

/**
 * MySQL-backed scan history.
 *
 * Persistence is opt-in: it activates only when DB_HOST, DB_USER and
 * DB_NAME are configured, so a fresh clone still runs with zero setup.
 * When it is configured but MySQL is unreachable, scans still succeed —
 * the route layer catches save errors and reports historySaved: false —
 * while the history endpoints return 503 instead of pretending to be empty.
 *
 * The full scan result (checks, certificate, and for the agent edition the
 * tool-call trace) is stored as JSON in `results`, with kind/grade/mode
 * duplicated inside that JSON so history can be listed without a schema
 * migration every time a check is added.
 */

function historyConfig(env = process.env) {
  if (!env.DB_HOST || !env.DB_USER || !env.DB_NAME) return null;
  return {
    host: env.DB_HOST,
    port: Number(env.DB_PORT) || 3306,
    user: env.DB_USER,
    password: env.DB_PASSWORD || '',
    database: env.DB_NAME,
    waitForConnections: true,
    connectionLimit: 5,
    connectTimeout: 3000,
  };
}

function clampLimit(limit) {
  const parsed = Number(limit);
  if (!Number.isInteger(parsed) || parsed < 1) return 20;
  return Math.min(parsed, 100);
}

function parseResults(value) {
  if (typeof value === 'string') {
    try { return JSON.parse(value); } catch { return null; }
  }
  return value || null;
}

function createScanHistory({ env = process.env, pool } = {}) {
  const config = pool ? {} : historyConfig(env);
  let activePool = pool || null;

  function getPool() {
    if (!activePool) {
      // Required lazily so unit tests and zero-config runs never load mysql2.
      const mysql = require('mysql2/promise');
      activePool = mysql.createPool(config);
    }
    return activePool;
  }

  const enabled = Boolean(pool || config);

  return {
    enabled,

    async saveScan({ url, finalUrl, score, results }) {
      if (!enabled) return null;
      const [result] = await getPool().execute(
        'INSERT INTO scans (url, final_url, score, results) VALUES (?, ?, ?, ?)',
        [url, finalUrl || null, score ?? null, JSON.stringify(results)],
      );
      return result.insertId;
    },

    async listScans(limit) {
      if (!enabled) return null;
      const [rows] = await getPool().query(
        `SELECT id, url, final_url AS finalUrl, score,
                JSON_UNQUOTE(JSON_EXTRACT(results, '$.grade')) AS grade,
                JSON_UNQUOTE(JSON_EXTRACT(results, '$.kind')) AS kind,
                JSON_UNQUOTE(JSON_EXTRACT(results, '$.mode')) AS mode,
                created_at AS createdAt
           FROM scans
          ORDER BY created_at DESC, id DESC
          LIMIT ?`,
        [clampLimit(limit)],
      );
      return rows;
    },

    async getScan(id) {
      if (!enabled) return null;
      const [rows] = await getPool().execute(
        `SELECT id, url, final_url AS finalUrl, score, results,
                created_at AS createdAt
           FROM scans
          WHERE id = ?`,
        [id],
      );
      if (!rows[0]) return null;
      return { ...rows[0], results: parseResults(rows[0].results) };
    },

    async close() {
      if (activePool) await activePool.end();
      activePool = null;
    },
  };
}

let defaultHistory = null;
function getDefaultHistory() {
  if (!defaultHistory) defaultHistory = createScanHistory();
  return defaultHistory;
}

module.exports = { createScanHistory, getDefaultHistory, historyConfig, clampLimit };

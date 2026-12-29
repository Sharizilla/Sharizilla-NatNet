import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_SCHEMA_PATH = path.resolve(__dirname, "..", "migrations", "0001_init.sql");

export function makeMockKv() {
  const store = new Map();
  let getCount = 0;
  let putCount = 0;
  return {
    store,
    get stats() {
      return { getCount, putCount };
    },
    resetStats() {
      getCount = 0;
      putCount = 0;
    },
    async get(key, type) {
      getCount++;
      if (!store.has(key)) return null;
      const v = store.get(key);
      return type === "json" ? JSON.parse(v) : v;
    },
    async put(key, value) {
      putCount++;
      store.set(key, String(value));
    },
    async delete(key) {
      store.delete(key);
    },
    async list({ prefix = "" } = {}) {
      const keys = [];
      for (const name of store.keys()) {
        if (name.startsWith(prefix)) keys.push({ name });
      }
      return { keys, list_complete: true };
    }
  };
}

/**
 * High-fidelity Cloudflare D1 adapter backed by real in-memory SQLite (node:sqlite)
 * loaded with the exact production DDL (migrations/0001_init.sql).
 */
export function makeMockD1(schemaPath = DEFAULT_SCHEMA_PATH) {
  const sqlite = new DatabaseSync(":memory:");
  const sqlText = fs.readFileSync(schemaPath, "utf-8");
  sqlite.exec(sqlText);

  function execOne(sql, params) {
    const stmt = sqlite.prepare(sql);
    const normParams = (params || []).map(p => (p === undefined ? null : p));
    const trimmed = sql.trim().toUpperCase();
    const returnsRows = trimmed.startsWith("SELECT") || trimmed.startsWith("PRAGMA") || trimmed.includes("RETURNING");
    if (returnsRows) {
      const rows = stmt.all(...normParams);
      return { success: true, results: rows, meta: { changes: 0 } };
    }
    const info = stmt.run(...normParams);
    return {
      success: true,
      results: [],
      meta: { changes: Number(info.changes || 0), last_row_id: Number(info.lastInsertRowid || 0) }
    };
  }

  function makePrepared(sql, boundParams = []) {
    return {
      _sql: sql,
      _params: boundParams,
      bind(...args) {
        return makePrepared(sql, args);
      },
      async first(colName) {
        const res = execOne(sql, boundParams);
        const row = res.results[0] ?? null;
        if (colName && row) return row[colName];
        return row;
      },
      async all() {
        return execOne(sql, boundParams);
      },
      async run() {
        return execOne(sql, boundParams);
      }
    };
  }

  return {
    sqlite,
    prepare(sql) {
      return makePrepared(sql, []);
    },
    async batch(stmts) {
      const out = [];
      sqlite.exec("BEGIN");
      try {
        for (const s of stmts) {
          out.push(execOne(s._sql, s._params));
        }
        sqlite.exec("COMMIT");
      } catch (err) {
        sqlite.exec("ROLLBACK");
        throw err;
      }
      return out;
    },
    close() {
      sqlite.close();
    }
  };
}

export function hmacHex(secret, msg) {
  return crypto.createHmac("sha256", secret).update(msg).digest("hex");
}

export function makeCtx() {
  const promises = [];
  return {
    waitUntil(p) {
      promises.push(p);
    },
    async flush() {
      await Promise.all(promises);
      promises.length = 0;
    }
  };
}

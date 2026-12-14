const path = require('path');
// Node's built-in SQLite (Node 22.13+). No native npm module to compile, so it runs
// on any host (the sqlite3 package's prebuilt binary needs a newer glibc than Render has).
const { DatabaseSync } = require('node:sqlite');

/** Small promise-based wrapper with the same API the rest of the code already uses. */
class Database {
    constructor(filename) {
        this.db = new DatabaseSync(filename);
    }

    async exec(sql) {
        this.db.exec(sql);
    }

    async run(sql, params = []) {
        return this.db.prepare(sql).run(...params);
    }

    async get(sql, params = []) {
        return this.db.prepare(sql).get(...params);
    }

    async all(sql, params = []) {
        return this.db.prepare(sql).all(...params);
    }

    async close() {
        this.db.close();
    }
}

// DB_PATH can be ":memory:" (used by the tests) or a file path.
const dbPath = process.env.DB_PATH || path.resolve(__dirname, '../../database.sqlite');

let dbPromise = null;

async function initDB() {
    const db = new Database(dbPath);

    await db.exec(`
        CREATE TABLE IF NOT EXISTS system_stats (
            id INTEGER PRIMARY KEY,
            total_requests INTEGER DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS waf_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            ip_address TEXT NOT NULL,
            threat_type TEXT NOT NULL,
            payload TEXT,
            request_path TEXT,
            user_agent TEXT
        );

        CREATE INDEX IF NOT EXISTS idx_waf_logs_created_at ON waf_logs (created_at);

        INSERT INTO system_stats (id, total_requests)
        SELECT 1, 0 WHERE NOT EXISTS (SELECT 1 FROM system_stats WHERE id = 1);
    `);

    // Migrate databases created by older versions (columns added later).
    const columns = (await db.all('PRAGMA table_info(waf_logs)')).map((c) => c.name);
    for (const col of ['rule_id', 'source']) {
        if (!columns.includes(col)) await db.exec(`ALTER TABLE waf_logs ADD COLUMN ${col} TEXT`);
    }

    return db;
}

/** Returns the shared DB connection. Concurrent callers share one init (no race). */
function getDB() {
    if (!dbPromise) {
        dbPromise = initDB().catch((err) => {
            dbPromise = null;
            throw err;
        });
    }
    return dbPromise;
}

async function closeDB() {
    if (!dbPromise) return;
    const db = await dbPromise;
    dbPromise = null;
    await db.close();
}

module.exports = { getDB, closeDB };

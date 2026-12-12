const sqlite3 = require('sqlite3');
const { open } = require('sqlite');
const path = require('path');

// DB_PATH can be ":memory:" (used by the tests) or a file path.
const dbPath = process.env.DB_PATH || path.resolve(__dirname, '../../database.sqlite');

let dbPromise = null;

async function initDB() {
    const db = await open({ filename: dbPath, driver: sqlite3.Database });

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

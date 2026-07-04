const sqlite3 = require('sqlite3').verbose();
const { open } = require('sqlite');
const path = require('path');

const dbPath = path.resolve(__dirname, '../../database.sqlite');

let dbInstance = null;

async function getDB() {
    if (dbInstance) return dbInstance;
    
    dbInstance = await open({
        filename: dbPath,
        driver: sqlite3.Database
    });

    await dbInstance.exec(`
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

        INSERT INTO system_stats (id, total_requests)
        SELECT 1, 0 WHERE NOT EXISTS (SELECT 1 FROM system_stats WHERE id = 1);
    `);

    console.log('✅ SQLite Database connected and ready.');
    return dbInstance;
}

module.exports = { getDB };

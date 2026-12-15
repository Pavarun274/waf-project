const { getDB } = require('../config/db');
const { isDemoMode, maskIp } = require('../demo/demoMode');

const THREAT_META = {
    SQL_INJECTION: { label: 'SQL Injection', color: '#ef4444' },
    XSS: { label: 'XSS', color: '#f59e0b' },
    PATH_TRAVERSAL: { label: 'Path Traversal', color: '#a855f7' },
    RATE_LIMIT: { label: 'Rate Limit', color: '#0ea5e9' },
};

const DEFAULT_WINDOW_HOURS = 24;
const MAX_WINDOW_HOURS = 24 * 365;

/** Parse ?hours= (1..8760). Falls back to 24. */
function parseHours(value) {
    const hours = Number.parseInt(value, 10);
    if (!Number.isFinite(hours) || hours < 1) return DEFAULT_WINDOW_HOURS;
    return Math.min(hours, MAX_WINDOW_HOURS);
}

async function saveLog(threat) {
    const db = await getDB();
    await db.run(
        `INSERT INTO waf_logs (ip_address, threat_type, rule_id, source, payload, request_path, user_agent)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
        [threat.ip_address, threat.threat_type, threat.rule_id, threat.source, threat.payload, threat.request_path, threat.user_agent]
    );
    // Optional cap so a public demo cannot fill the disk (MAX_LOG_ROWS, 0 = unlimited).
    const maxRows = Number.parseInt(process.env.MAX_LOG_ROWS || '0', 10);
    if (maxRows > 0) {
        await db.run('DELETE FROM waf_logs WHERE id <= (SELECT MAX(id) FROM waf_logs) - ?', [maxRows]);
    }
}

async function incrementTotalRequests() {
    const db = await getDB();
    await db.run('UPDATE system_stats SET total_requests = total_requests + 1 WHERE id = 1');
}

async function getStats(req, res, next) {
    try {
        const db = await getDB();
        const hours = parseHours(req.query.hours);

        const { total_requests: totalRequests = 0 } = (await db.get('SELECT total_requests FROM system_stats WHERE id = 1')) || {};
        const { count: blockedThreats } = await db.get('SELECT COUNT(*) AS count FROM waf_logs');
        const { count: blockedInWindow } = await db.get(
            `SELECT COUNT(*) AS count FROM waf_logs WHERE created_at >= datetime('now', ?)`,
            [`-${hours} hours`]
        );

        res.json({
            totalRequests,
            blockedThreats,
            blockedInWindow,
            windowHours: hours,
            blockRate: totalRequests > 0 ? blockedThreats / totalRequests : 0,
            systemStatus: 'Active',
            demoMode: isDemoMode(),
        });
    } catch (error) {
        next(error);
    }
}

async function getThreatDistribution(req, res, next) {
    try {
        const db = await getDB();
        const hours = parseHours(req.query.hours);
        const rows = await db.all(
            `SELECT threat_type, COUNT(*) AS value
             FROM waf_logs
             WHERE created_at >= datetime('now', ?)
             GROUP BY threat_type
             ORDER BY value DESC`,
            [`-${hours} hours`]
        );

        res.json(
            rows.map((r) => ({
                type: r.threat_type,
                name: THREAT_META[r.threat_type]?.label || r.threat_type,
                value: r.value,
                color: THREAT_META[r.threat_type]?.color || '#6b7280',
            }))
        );
    } catch (error) {
        next(error);
    }
}

async function getRecentLogs(req, res, next) {
    try {
        const db = await getDB();
        const limit = Math.min(Math.max(Number.parseInt(req.query.limit, 10) || 20, 1), 100);
        const rows = await db.all(
            `SELECT id, created_at, ip_address, threat_type, rule_id, source, payload, request_path
             FROM waf_logs ORDER BY id DESC LIMIT ?`,
            [limit]
        );
        // SQLite CURRENT_TIMESTAMP is UTC without a zone marker; make it explicit for clients.
        // In demo mode visitors see each other's attacks, so only part of each IP is shown.
        const demo = isDemoMode();
        res.json(rows.map((r) => ({
            ...r,
            ip_address: demo ? maskIp(r.ip_address) : r.ip_address,
            created_at: `${r.created_at.replace(' ', 'T')}Z`,
        })));
    } catch (error) {
        next(error);
    }
}

module.exports = { saveLog, incrementTotalRequests, getStats, getThreatDistribution, getRecentLogs, parseHours };

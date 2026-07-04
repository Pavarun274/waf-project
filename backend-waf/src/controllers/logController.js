const { getDB } = require('../config/db');

const saveLog = async (threatData) => {
    try {
        const db = await getDB();
        await db.run(
            `INSERT INTO waf_logs (ip_address, threat_type, payload, request_path, user_agent) 
             VALUES (?, ?, ?, ?, ?)`,
            [
                threatData.ip_address,
                threatData.threat_type,
                threatData.payload,
                threatData.request_path,
                threatData.user_agent
            ]
        );
    } catch (error) {
        console.error('❌ Error saving log to DB:', error.message);
    }
};

const incrementTotalRequests = async () => {
    try {
        const db = await getDB();
        await db.run('UPDATE system_stats SET total_requests = total_requests + 1 WHERE id = 1');
    } catch (error) {
        console.error('❌ Error updating total requests:', error.message);
    }
};

const getStats = async (req, res) => {
    try {
        const db = await getDB();
        
        const stats = await db.get('SELECT total_requests FROM system_stats WHERE id = 1');
        const totalRequests = stats ? stats.total_requests : 0;

        const blocked = await db.get('SELECT COUNT(*) as count FROM waf_logs');
        const blockedThreats = blocked ? blocked.count : 0;

        res.json({
            totalRequests,
            blockedThreats,
            systemStatus: "Active & Safe"
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
};

const getThreatDistribution = async (req, res) => {
    try {
        const db = await getDB();
        
        const rows = await db.all(`
            SELECT threat_type as name, COUNT(*) as value
            FROM waf_logs
            GROUP BY threat_type
        `);

        const colorMap = {
            'SQL_INJECTION': '#ef4444', 
            'XSS': '#f59e0b', 
            'RATE_LIMIT': '#3b82f6', 
        };

        const formattedData = rows.map(r => ({
            name: r.name === 'SQL_INJECTION' ? 'SQL Injection' : (r.name === 'XSS' ? 'XSS' : r.name),
            value: r.value,
            color: colorMap[r.name] || '#6b7280'
        }));

        res.json(formattedData);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
};

module.exports = { saveLog, incrementTotalRequests, getStats, getThreatDistribution };

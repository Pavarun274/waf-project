// Public demo mode (DEMO_MODE=1): lets anyone open the dashboard without a token,
// hides visitors' full IP addresses and fills an empty database with sample attacks.
// Meant for a portfolio deployment; do not enable it on a server that protects real data.

const { getDB } = require('../config/db');

function isDemoMode() {
    return ['1', 'true', 'yes'].includes(String(process.env.DEMO_MODE || '').toLowerCase());
}

/** 203.0.113.42 -> 203.0.x.x, 2001:db8:1:2::5 -> 2001:db8:x:x */
function maskIp(ip) {
    if (!ip) return ip;
    const v4 = ip.replace(/^::ffff:/, '');
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(v4)) {
        const [a, b] = v4.split('.');
        return `${a}.${b}.x.x`;
    }
    if (ip.includes(':')) {
        const groups = ip.split(':').filter(Boolean);
        return `${groups.slice(0, 2).join(':')}:x:x`;
    }
    return 'hidden';
}

// IPs from the documentation ranges (RFC 5737), so no real address is shown.
const SAMPLE_ATTACKS = [
    ['SQL_INJECTION', 'sqli-union-select', 'query', "1' UNION SELECT username, password FROM users--", '/api/test?id=1%27%20UNION%20SELECT%20username,%20password%20FROM%20users--'],
    ['SQL_INJECTION', 'sqli-quote-tautology', 'body', "admin' OR '1'='1", '/api/test'],
    ['SQL_INJECTION', 'sqli-time-based', 'query', '1 AND SLEEP(5)', '/api/test?id=1%20AND%20SLEEP(5)'],
    ['SQL_INJECTION', 'sqli-stacked-query', 'body', "1; DROP TABLE users", '/api/test'],
    ['SQL_INJECTION', 'sqli-schema-probe', 'header:user-agent', "1 AND (SELECT COUNT(*) FROM information_schema.tables)>0", '/api/status'],
    ['XSS', 'xss-script-tag', 'query', '<script>alert(document.cookie)</script>', '/api/test?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E'],
    ['XSS', 'xss-event-handler', 'body', '<img src=x onerror=alert(1)>', '/api/test'],
    ['XSS', 'xss-event-handler', 'query', '<svg/onload=alert(1)>', '/api/test?name=%3Csvg/onload=alert(1)%3E'],
    ['XSS', 'xss-js-uri', 'query', 'javascript:alert(1)', '/api/test?next=javascript:alert(1)'],
    ['PATH_TRAVERSAL', 'path-traversal', 'query', '../../../../etc/passwd', '/api/test?file=../../../../etc/passwd'],
    ['PATH_TRAVERSAL', 'path-sensitive-file', 'path', '/etc/passwd', '/api/files/..%2f..%2fetc/passwd'],
    ['RATE_LIMIT', 'rate-limit', 'rate', 'More than 100 requests in 60s', '/api/test'],
];
const SAMPLE_IPS = ['203.0.113.7', '203.0.113.42', '198.51.100.23', '198.51.100.99', '192.0.2.15'];
const SAMPLE_UA = 'Mozilla/5.0 (demo seed)';

/** Adds sample attacks spread over the last 24 hours, only when the log table is empty. */
async function seedDemoData({ count = 36 } = {}) {
    const db = await getDB();
    const { n } = await db.get('SELECT COUNT(*) AS n FROM waf_logs');
    if (n > 0) return 0;

    for (let i = 0; i < count; i += 1) {
        const [type, ruleId, source, payload, path] = SAMPLE_ATTACKS[i % SAMPLE_ATTACKS.length];
        const minutesAgo = Math.round(((i + 1) / count) * 23 * 60);
        await db.run(
            `INSERT INTO waf_logs (created_at, ip_address, threat_type, rule_id, source, payload, request_path, user_agent)
             VALUES (datetime('now', ?), ?, ?, ?, ?, ?, ?, ?)`,
            [`-${minutesAgo} minutes`, SAMPLE_IPS[i % SAMPLE_IPS.length], type, ruleId, source, payload, path, SAMPLE_UA]
        );
    }
    // Normal traffic is the large majority on a real site.
    await db.run('UPDATE system_stats SET total_requests = total_requests + ? WHERE id = 1', [count * 12]);
    return count;
}

module.exports = { isDemoMode, maskIp, seedDemoData };

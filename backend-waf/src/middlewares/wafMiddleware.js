const { waf, findThreat } = require('simple-express-waf');
const { saveLog } = require('../controllers/logController');
const { sendThreatAlert } = require('../services/lineService');

/**
 * This server's WAF: the simple-express-waf package, with blocked requests saved to SQLite
 * (for the dashboard) and sent to LINE. app.js already finds the client IP, applies the
 * rate limit and parses the body, so those parts of the package are turned off here.
 *
 * Checks the path, query string, body (JSON, urlencoded or multipart form fields),
 * uploaded filenames and selected headers.
 */
const wafMiddleware = waf({
    parseBody: false,
    rateLimit: false,
    log: process.env.NODE_ENV === 'test' ? false : undefined,
    onBlock(event) {
        const threatData = {
            ip_address: event.ip || 'unknown',
            threat_type: event.type,
            rule_id: event.ruleId,
            source: event.source,
            payload: event.payload,
            request_path: event.path,
            user_agent: event.userAgent,
        };
        // Logging and alerting must never break or slow down the response.
        saveLog(threatData).catch((err) => console.error('❌ Failed to save WAF log:', err.message));
        sendThreatAlert(threatData).catch((err) => console.error('❌ Failed to send LINE alert:', err.message));
    },
});

module.exports = wafMiddleware;
module.exports.findThreat = findThreat;

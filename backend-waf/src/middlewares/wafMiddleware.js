const { inspectValue, inspectString } = require('../waf/detector');
const { saveLog } = require('../controllers/logController');
const { sendThreatAlert } = require('../services/lineService');

// Headers that commonly carry injected payloads (logged, reflected or parsed by apps).
const INSPECTED_HEADERS = ['user-agent', 'referer', 'x-forwarded-for', 'x-forwarded-host', 'cookie'];
const MAX_STORED_PAYLOAD = 1000;

function findThreat(req) {
    const sources = [
        ['path', () => inspectString(req.path)],
        ['query', () => inspectValue(req.query)],
        ['body', () => inspectValue(req.body)],
        // Multipart uploads: field names and filenames (see multipartBody.js)
        ['files', () => inspectValue((req.files || []).map((f) => [f.fieldname, f.filename]))],
        ...INSPECTED_HEADERS.map((h) => [`header:${h}`, () => inspectString(req.get(h))]),
    ];
    for (const [source, check] of sources) {
        const threat = check();
        if (threat) return { ...threat, source };
    }
    return null;
}

/**
 * Global WAF middleware. Inspects the path, query string, body (JSON, urlencoded or
 * multipart form fields), uploaded filenames and selected headers.
 * Note: route params (req.params) are not populated yet at this stage, so the
 * raw path is inspected instead.
 */
function wafMiddleware(req, res, next) {
    const threat = findThreat(req);
    if (!threat) return next();

    const threatData = {
        ip_address: req.clientIp || req.ip || req.socket?.remoteAddress || 'unknown',
        threat_type: threat.type,
        rule_id: threat.ruleId,
        source: threat.source,
        payload: threat.payload.slice(0, MAX_STORED_PAYLOAD),
        request_path: req.originalUrl.slice(0, MAX_STORED_PAYLOAD),
        user_agent: (req.get('user-agent') || '').slice(0, 300),
    };

    if (process.env.NODE_ENV !== 'test') {
        console.warn(`🚨 [WAF] blocked ${threatData.threat_type} (${threatData.rule_id}) from ${threatData.ip_address} via ${threatData.source}`);
    }

    // Logging and alerting must never break or slow down the response.
    saveLog(threatData).catch((err) => console.error('❌ Failed to save WAF log:', err.message));
    sendThreatAlert(threatData).catch((err) => console.error('❌ Failed to send LINE alert:', err.message));

    return res.status(403).json({
        success: false,
        error: 'Forbidden',
        message: 'WAF Blocked: Malicious request detected.',
    });
}

module.exports = wafMiddleware;
module.exports.findThreat = findThreat;

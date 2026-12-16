const { createRateLimiter: createLimiter } = require('simple-express-waf');
const { saveLog } = require('../controllers/logController');
const { sendThreatAlert } = require('../services/lineService');

// Per-IP rate limiting, from the simple-express-waf package (packages/simple-express-waf/lib/rateLimit.js).
// It is NOT DDoS protection: see the notes in that file.
//
// Settings (environment):
//   RATE_LIMIT_MAX         requests allowed per IP per window (default 100, 0 = off)
//   RATE_LIMIT_WINDOW_SEC  window length in seconds (default 60)

const DEFAULT_MAX = 100;
const DEFAULT_WINDOW_SEC = 60;

function readInt(value, fallback) {
    const n = Number.parseInt(value ?? '', 10);
    return Number.isFinite(n) && n >= 0 ? n : fallback;
}

function rateLimitConfig() {
    return {
        max: readInt(process.env.RATE_LIMIT_MAX, DEFAULT_MAX),
        windowMs: Math.max(readInt(process.env.RATE_LIMIT_WINDOW_SEC, DEFAULT_WINDOW_SEC), 1) * 1000,
    };
}

// Logged to SQLite and sent to LINE once per IP per window.
function onLimit(event) {
    const threatData = {
        ip_address: event.ip,
        threat_type: event.type,
        rule_id: event.ruleId,
        source: event.source,
        payload: event.payload,
        request_path: event.path,
        user_agent: event.userAgent,
    };
    if (process.env.NODE_ENV !== 'test') {
        console.warn(`🚦 [WAF] rate limit hit by ${event.ip}: ${event.payload}`);
    }
    saveLog(threatData).catch((err) => console.error('❌ Failed to save rate limit log:', err.message));
    sendThreatAlert(threatData).catch((err) => console.error('❌ Failed to send LINE alert:', err.message));
}

/**
 * Creates the middleware. Each app gets its own counters.
 * Options are mainly for tests; by default they come from the environment.
 * @param {{ max?: number, windowMs?: number, skip?: (req) => boolean, now?: () => number }} options
 */
function createRateLimiter(options = {}) {
    return createLimiter({ ...rateLimitConfig(), ...options, onLimit });
}

module.exports = { createRateLimiter, rateLimitConfig };

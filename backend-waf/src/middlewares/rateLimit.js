const { saveLog } = require('../controllers/logController');
const { sendThreatAlert } = require('../services/lineService');

// Per-IP rate limiting (fixed window, kept in memory).
//
// Slows down brute-force logins, scrapers and scripted attack tools that send many
// requests from one address. It is NOT DDoS protection: a real DDoS comes from thousands
// of addresses and fills the network before it reaches Node. That needs a CDN / edge
// service such as Cloudflare in front of the app.
//
// Settings (environment):
//   RATE_LIMIT_MAX         requests allowed per IP per window (default 100, 0 = off)
//   RATE_LIMIT_WINDOW_SEC  window length in seconds (default 60)

const DEFAULT_MAX = 100;
const DEFAULT_WINDOW_SEC = 60;
// Safety cap on memory if a huge number of addresses show up in one window.
const MAX_TRACKED_IPS = 50_000;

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

/**
 * Creates the middleware. Each app gets its own counters.
 * Options are mainly for tests; by default they come from the environment.
 * @param {{ max?: number, windowMs?: number, skip?: (req) => boolean, now?: () => number }} options
 */
function createRateLimiter(options = {}) {
    const { max, windowMs } = { ...rateLimitConfig(), ...options };
    const skip = options.skip || (() => false);
    const now = options.now || Date.now;
    const hits = new Map(); // ip -> { count, resetAt, logged }
    let nextSweep = 0;

    function sweep(time) {
        if (time < nextSweep && hits.size < MAX_TRACKED_IPS) return;
        for (const [ip, entry] of hits) {
            if (entry.resetAt <= time) hits.delete(ip);
        }
        // Still too many live entries: start over rather than run out of memory.
        if (hits.size >= MAX_TRACKED_IPS) hits.clear();
        nextSweep = time + windowMs;
    }

    function rateLimit(req, res, next) {
        if (max === 0 || skip(req)) return next();

        const time = now();
        sweep(time);

        const ip = req.clientIp || req.ip || 'unknown';
        let entry = hits.get(ip);
        if (!entry || entry.resetAt <= time) {
            entry = { count: 0, resetAt: time + windowMs, logged: false };
            hits.set(ip, entry);
        }
        entry.count += 1;

        const resetSec = Math.max(Math.ceil((entry.resetAt - time) / 1000), 1);
        // Standard headers (IETF draft "RateLimit header fields for HTTP").
        res.set('RateLimit-Limit', String(max));
        res.set('RateLimit-Remaining', String(Math.max(max - entry.count, 0)));
        res.set('RateLimit-Reset', String(resetSec));

        if (entry.count <= max) return next();

        // Log and alert once per IP per window, not for every rejected request,
        // so a flood cannot flood the database or LINE as well.
        if (!entry.logged) {
            entry.logged = true;
            const threatData = {
                ip_address: ip,
                threat_type: 'RATE_LIMIT',
                rule_id: 'rate-limit',
                source: 'rate',
                payload: `More than ${max} requests in ${windowMs / 1000}s`,
                request_path: req.originalUrl.slice(0, 1000),
                user_agent: (req.get('user-agent') || '').slice(0, 300),
            };
            if (process.env.NODE_ENV !== 'test') {
                console.warn(`🚦 [WAF] rate limit hit by ${ip} (${max} per ${windowMs / 1000}s)`);
            }
            saveLog(threatData).catch((err) => console.error('❌ Failed to save rate limit log:', err.message));
            sendThreatAlert(threatData).catch((err) => console.error('❌ Failed to send LINE alert:', err.message));
        }

        res.set('Retry-After', String(resetSec));
        return res.status(429).json({
            success: false,
            error: 'Too Many Requests',
            message: `Rate limit exceeded: at most ${max} requests per ${windowMs / 1000} seconds. Try again in ${resetSec}s.`,
        });
    }

    return rateLimit;
}

module.exports = { createRateLimiter, rateLimitConfig };

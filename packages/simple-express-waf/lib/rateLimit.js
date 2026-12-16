// Per-IP rate limiting (fixed window, kept in memory).
//
// Slows down brute-force logins, scrapers and scripted attack tools that send many
// requests from one address. It is NOT DDoS protection: a real DDoS comes from thousands
// of addresses and fills the network before it reaches Node. That needs a CDN / edge
// service such as Cloudflare in front of the app.
//
// Counters live in this process's memory: with several processes or servers each one
// counts on its own.

// Safety cap on memory if a huge number of addresses show up in one window.
const MAX_TRACKED_IPS = 50_000;

/**
 * @param {{
 *   max?: number, windowMs?: number,
 *   skip?: (req) => boolean,
 *   getIp?: (req) => string,
 *   onLimit?: (event, req) => void,   called once per IP per window when it goes over
 *   enforce?: boolean,                false = count and report, but let requests through
 *   now?: () => number,
 * }} options
 */
function createRateLimiter(options = {}) {
    const max = options.max ?? 100;
    const windowMs = Math.max(options.windowMs ?? 60_000, 1000);
    const skip = options.skip || (() => false);
    const getIp = options.getIp || ((req) => req.clientIp || req.ip || 'unknown');
    const onLimit = options.onLimit || (() => {});
    const enforce = options.enforce !== false;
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

        const ip = getIp(req);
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

        // Report once per IP per window, not for every rejected request,
        // so a flood cannot flood the log or the alerts as well.
        if (!entry.logged) {
            entry.logged = true;
            onLimit({
                type: 'RATE_LIMIT',
                ruleId: 'rate-limit',
                source: 'rate',
                payload: `More than ${max} requests in ${windowMs / 1000}s`,
                ip,
                method: req.method,
                path: req.originalUrl.slice(0, 1000),
                userAgent: (req.get('user-agent') || '').slice(0, 300),
                blocked: enforce,
                time: new Date(time),
            }, req);
        }

        if (!enforce) return next();

        res.set('Retry-After', String(resetSec));
        return res.status(429).json({
            success: false,
            error: 'Too Many Requests',
            message: `Rate limit exceeded: at most ${max} requests per ${windowMs / 1000} seconds. Try again in ${resetSec}s.`,
        });
    }

    return rateLimit;
}

module.exports = { createRateLimiter };

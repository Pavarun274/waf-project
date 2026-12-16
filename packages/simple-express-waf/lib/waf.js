const { inspectValue, inspectString } = require('./detector');
const { getClientIp } = require('./clientIp');
const { createRateLimiter } = require('./rateLimit');
const { createMultipartParser } = require('./multipartBody');
const { createLineNotifier } = require('./line');

// Headers that commonly carry injected payloads (logged, reflected or parsed by apps).
const DEFAULT_INSPECTED_HEADERS = ['user-agent', 'referer', 'x-forwarded-for', 'x-forwarded-host', 'cookie'];
const MAX_STORED_PAYLOAD = 1000;

/**
 * Look for an attack in one request. Returns { type, ruleId, payload, source } or null.
 * Checks the path, query string, body, uploaded filenames and selected headers.
 * Route params (req.params) are not set yet when a global middleware runs,
 * so the raw path is checked instead.
 */
function findThreat(req, { inspectHeaders = DEFAULT_INSPECTED_HEADERS } = {}) {
    const sources = [
        ['path', () => inspectString(req.path)],
        ['query', () => inspectValue(req.query)],
        ['body', () => inspectValue(req.body)],
        // Multipart uploads: field names and filenames (see multipartBody.js)
        ['files', () => inspectValue((Array.isArray(req.files) ? req.files : []).map((f) => [f.fieldname, f.filename]))],
        ...inspectHeaders.map((h) => [`header:${h.toLowerCase()}`, () => inspectString(req.get(h))]),
    ];
    for (const [source, check] of sources) {
        const threat = check();
        if (threat) return { ...threat, source };
    }
    return null;
}

/** Run a list of middleware one after another, as if each had its own app.use(). */
function chain(steps) {
    return function run(req, res, done) {
        let i = 0;
        const next = (err) => {
            if (err) return done(err);
            const step = steps[i++];
            if (!step) return done();
            try {
                step(req, res, next);
            } catch (e) {
                done(e);
            }
        };
        next();
    };
}

function defaultBlockResponse(req, res) {
    res.status(403).json({
        success: false,
        error: 'Forbidden',
        message: 'WAF Blocked: Malicious request detected.',
    });
}

function defaultLogger(event) {
    const action = event.blocked ? 'blocked' : 'detected (monitor mode)';
    console.warn(`🚨 [WAF] ${action} ${event.type} (${event.ruleId}) from ${event.ip} via ${event.source}`);
}

/**
 * Create the WAF middleware. Put it before your routes:
 *
 *     app.use(waf());
 *
 * See README.md for every option.
 */
function waf(options = {}) {
    const mode = options.mode || 'block';
    if (mode !== 'block' && mode !== 'monitor') {
        throw new TypeError(`waf(): mode must be "block" or "monitor", got ${JSON.stringify(mode)}`);
    }
    const enforce = mode === 'block';
    const inspectHeaders = options.inspectHeaders || DEFAULT_INSPECTED_HEADERS;
    const skip = options.skip || null;
    const blockResponse = options.blockResponse || defaultBlockResponse;
    const logger = options.log === false
        ? null
        : typeof options.log === 'function' ? options.log : defaultLogger;

    const notifyLine = options.line ? createLineNotifier(options.line) : null;
    if (options.line && !notifyLine.configured()) {
        console.warn('⚠️  [WAF] LINE alerts are off: `line` needs both channelAccessToken and to.');
    }

    // Called for every blocked (or, in monitor mode, detected) request.
    // Must never break or slow down the response, so errors are only printed.
    function report(event, req) {
        if (logger) logger(event);
        if (options.onBlock) {
            try {
                Promise.resolve(options.onBlock(event, req)).catch((err) => console.error('❌ [WAF] onBlock failed:', err));
            } catch (err) {
                console.error('❌ [WAF] onBlock failed:', err);
            }
        }
        if (notifyLine) {
            notifyLine(event).catch((err) => console.error('❌ [WAF] LINE alert failed:', err.message));
        }
    }

    const steps = [];

    // 1. Who is asking (also used by the rate limiter and in every event).
    steps.push((req, res, next) => {
        if (!req.clientIp) req.clientIp = getClientIp(req, options.clientIpHeader);
        next();
    });

    // 2. Rate limit, before the body is read so a flood costs as little as possible.
    if (options.rateLimit !== false) {
        const rl = options.rateLimit || {};
        steps.push(createRateLimiter({
            max: rl.max ?? 100,
            windowMs: (rl.windowSec ?? 60) * 1000,
            skip: rl.skip,
            enforce,
            onLimit: report,
        }));
    }

    // 3. Read the body, so it can be checked. Skipped when the app parsed it already.
    if (options.parseBody !== false) {
        // Required here, not at the top, so that apps that parse bodies themselves
        // do not need express to be resolvable from this package.
        const express = require('express');
        const limit = options.bodyLimit || '100kb';
        const parsers = [express.json({ limit }), express.urlencoded({ extended: true, limit })];
        if (options.multipart !== false) {
            parsers.push(createMultipartParser(typeof options.multipart === 'object' ? options.multipart : {}));
        }
        const parseAll = chain(parsers);
        steps.push((req, res, next) => (req.body === undefined ? parseAll(req, res, next) : next()));
    }

    // 4. Check the request.
    steps.push((req, res, next) => {
        const threat = findThreat(req, { inspectHeaders });
        if (!threat) return next();

        const event = {
            type: threat.type,
            ruleId: threat.ruleId,
            source: threat.source,
            payload: threat.payload.slice(0, MAX_STORED_PAYLOAD),
            ip: req.clientIp,
            method: req.method,
            path: req.originalUrl.slice(0, MAX_STORED_PAYLOAD),
            userAgent: (req.get('user-agent') || '').slice(0, 300),
            blocked: enforce,
            time: new Date(),
        };
        report(event, req);
        if (!enforce) return next();
        return blockResponse(req, res, event);
    });

    const run = chain(steps);
    return function wafMiddleware(req, res, next) {
        if (skip && skip(req)) return next();
        run(req, res, next);
    };
}

module.exports = { waf, findThreat, DEFAULT_INSPECTED_HEADERS };

process.env.NODE_ENV = 'test';
process.env.DB_PATH = ':memory:';
delete process.env.ADMIN_API_TOKEN;
delete process.env.LINE_CHANNEL_ACCESS_TOKEN;
delete process.env.LINE_TO;
delete process.env.DEMO_MODE;
delete process.env.TRUST_PROXY;
delete process.env.CLIENT_IP_HEADER;
process.env.SERVE_DASHBOARD = '0';

const { test, describe, before, after, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const request = require('supertest');
const { createApp } = require('../src/app');
const { getDB, closeDB } = require('../src/config/db');
const { createRateLimiter, rateLimitConfig } = require('../src/middlewares/rateLimit');
const { clientIp } = require('../src/utils/clientIp');

const waitForWrites = () => new Promise((r) => setTimeout(r, 50));

before(getDB);
after(closeDB);
beforeEach(async () => {
    const db = await getDB();
    await db.exec('DELETE FROM waf_logs; UPDATE system_stats SET total_requests = 0;');
    process.env.RATE_LIMIT_MAX = '3';
    process.env.RATE_LIMIT_WINDOW_SEC = '60';
});
afterEach(() => {
    delete process.env.RATE_LIMIT_MAX;
    delete process.env.RATE_LIMIT_WINDOW_SEC;
    delete process.env.TRUST_PROXY;
    delete process.env.CLIENT_IP_HEADER;
});

/** A tiny app with only the limiter, a fake clock and the IP taken from a test header. */
function limitedApp(options) {
    const app = express();
    app.use((req, res, next) => {
        req.clientIp = req.get('x-test-ip') || '192.0.2.1';
        next();
    });
    app.use(createRateLimiter(options));
    app.get('/', (req, res) => res.json({ ok: true }));
    return app;
}

describe('rate limit settings', () => {
    test('defaults to 100 requests per 60 seconds', () => {
        delete process.env.RATE_LIMIT_MAX;
        delete process.env.RATE_LIMIT_WINDOW_SEC;
        assert.deepEqual(rateLimitConfig(), { max: 100, windowMs: 60_000 });
    });

    test('reads the environment and ignores bad values', () => {
        process.env.RATE_LIMIT_MAX = '20';
        process.env.RATE_LIMIT_WINDOW_SEC = '10';
        assert.deepEqual(rateLimitConfig(), { max: 20, windowMs: 10_000 });
        process.env.RATE_LIMIT_MAX = 'lots';
        process.env.RATE_LIMIT_WINDOW_SEC = '-5';
        assert.deepEqual(rateLimitConfig(), { max: 100, windowMs: 60_000 });
    });
});

describe('rate limiter', () => {
    test('allows up to the limit, then answers 429 with Retry-After', async () => {
        const app = limitedApp({ max: 3, windowMs: 60_000 });
        for (let i = 0; i < 3; i += 1) {
            const res = await request(app).get('/');
            assert.equal(res.status, 200);
            assert.equal(res.headers['ratelimit-limit'], '3');
            assert.equal(res.headers['ratelimit-remaining'], String(2 - i));
        }
        const res = await request(app).get('/');
        assert.equal(res.status, 429);
        assert.equal(res.body.error, 'Too Many Requests');
        assert.equal(res.headers['ratelimit-remaining'], '0');
        assert.ok(Number(res.headers['retry-after']) > 0);
    });

    test('counts each IP separately', async () => {
        const app = limitedApp({ max: 1, windowMs: 60_000 });
        assert.equal((await request(app).get('/').set('x-test-ip', '192.0.2.1')).status, 200);
        assert.equal((await request(app).get('/').set('x-test-ip', '192.0.2.1')).status, 429);
        assert.equal((await request(app).get('/').set('x-test-ip', '192.0.2.2')).status, 200);
    });

    test('resets when the window ends', async () => {
        let clock = 1_000_000;
        const app = limitedApp({ max: 1, windowMs: 60_000, now: () => clock });
        assert.equal((await request(app).get('/')).status, 200);
        assert.equal((await request(app).get('/')).status, 429);
        clock += 59_000;
        assert.equal((await request(app).get('/')).status, 429);
        clock += 1_000;
        assert.equal((await request(app).get('/')).status, 200);
    });

    test('max 0 turns it off', async () => {
        const app = limitedApp({ max: 0 });
        for (let i = 0; i < 5; i += 1) {
            assert.equal((await request(app).get('/')).status, 200);
        }
    });

    test('logs RATE_LIMIT once per IP per window, not once per rejected request', async () => {
        const app = limitedApp({ max: 1, windowMs: 60_000 });
        for (let i = 0; i < 6; i += 1) await request(app).get('/');
        await waitForWrites();
        const db = await getDB();
        const rows = await db.all('SELECT threat_type, rule_id, source, ip_address FROM waf_logs');
        assert.deepEqual(rows.map((r) => ({ ...r })), [{ threat_type: 'RATE_LIMIT', rule_id: 'rate-limit', source: 'rate', ip_address: '192.0.2.1' }]);
    });
});

describe('rate limiting in the full app', () => {
    test('limits the protected routes and shows up on the dashboard', async () => {
        const app = createApp();
        for (let i = 0; i < 3; i += 1) {
            assert.equal((await request(app).get('/api/status')).status, 200);
        }
        assert.equal((await request(app).get('/api/status')).status, 429);
        await waitForWrites();

        const dist = await request(app).get('/api/dashboard/threat-distribution');
        assert.deepEqual(dist.body, [{ type: 'RATE_LIMIT', name: 'Rate Limit', value: 1, color: '#0ea5e9' }]);
        const logs = await request(app).get('/api/dashboard/logs');
        assert.equal(logs.body[0].threat_type, 'RATE_LIMIT');
    });

    test('dashboard polling and the health check are never limited', async () => {
        const app = createApp();
        for (let i = 0; i < 10; i += 1) {
            assert.equal((await request(app).get('/api/dashboard/stats')).status, 200);
            assert.equal((await request(app).get('/healthz')).status, 200);
        }
        assert.equal((await request(app).get('/api/status')).status, 200);
    });

    test('a request over the limit is not parsed or inspected by the WAF', async () => {
        process.env.RATE_LIMIT_MAX = '1';
        const app = createApp();
        await request(app).get('/api/status');
        const res = await request(app).get('/api/test').query({ q: '<script>alert(1)</script>' });
        assert.equal(res.status, 429);
        await waitForWrites();
        const db = await getDB();
        const types = (await db.all('SELECT threat_type FROM waf_logs')).map((r) => r.threat_type);
        assert.deepEqual(types, ['RATE_LIMIT']);
    });
});

describe('client IP', () => {
    function ipApp() {
        const app = express();
        if (process.env.TRUST_PROXY) app.set('trust proxy', Number(process.env.TRUST_PROXY));
        app.use(clientIp);
        app.get('/', (req, res) => res.json({ ip: req.clientIp }));
        return app;
    }

    test('ignores X-Forwarded-For unless TRUST_PROXY is set', async () => {
        const res = await request(ipApp()).get('/').set('X-Forwarded-For', '198.51.100.9');
        assert.notEqual(res.body.ip, '198.51.100.9');
    });

    test('a faked X-Forwarded-For entry cannot choose the IP behind a trusted proxy', async () => {
        // What Render forwards: "fake, visitor, Cloudflare, Render" (the socket is Render's proxy).
        process.env.TRUST_PROXY = '3';
        const res = await request(ipApp()).get('/').set('X-Forwarded-For', '6.6.6.6, 203.0.113.5, 172.71.0.1, 10.0.0.1');
        assert.equal(res.body.ip, '203.0.113.5');
    });

    test('CLIENT_IP_HEADER wins when it holds a valid IP', async () => {
        process.env.CLIENT_IP_HEADER = 'true-client-ip';
        const app = ipApp();
        assert.equal((await request(app).get('/').set('True-Client-IP', '203.0.113.5')).body.ip, '203.0.113.5');
        assert.equal((await request(app).get('/').set('True-Client-IP', '2001:db8::1')).body.ip, '2001:db8::1');
        // Garbage or a missing header falls back to the normal address.
        const bad = await request(app).get('/').set('True-Client-IP', 'not-an-ip');
        assert.notEqual(bad.body.ip, 'not-an-ip');
        assert.ok((await request(app).get('/')).body.ip);
    });

    test('the WAF logs the same client IP as the rate limiter', async () => {
        process.env.CLIENT_IP_HEADER = 'true-client-ip';
        const app = createApp();
        await request(app).get('/api/test').set('True-Client-IP', '203.0.113.77').query({ q: '<script>x</script>' });
        await waitForWrites();
        const db = await getDB();
        const row = await db.get('SELECT ip_address FROM waf_logs');
        assert.equal(row.ip_address, '203.0.113.77');
    });
});

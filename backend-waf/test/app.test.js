process.env.NODE_ENV = 'test';
process.env.DB_PATH = ':memory:';
delete process.env.ADMIN_API_TOKEN;
delete process.env.LINE_CHANNEL_ACCESS_TOKEN;
delete process.env.LINE_TO;
delete process.env.DEMO_MODE;
process.env.SERVE_DASHBOARD = '0';

const { test, describe, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');
const { createApp } = require('../src/app');
const { getDB, closeDB } = require('../src/config/db');

const waitForWrites = () => new Promise((r) => setTimeout(r, 50));

let app;
before(async () => {
    await getDB();
    app = createApp();
});
after(closeDB);
beforeEach(async () => {
    const db = await getDB();
    await db.exec('DELETE FROM waf_logs; UPDATE system_stats SET total_requests = 0;');
    delete process.env.ADMIN_API_TOKEN;
});

describe('WAF middleware', () => {
    test('allows normal requests', async () => {
        const res = await request(app).get('/api/test').query({ q: 'Please select your size' });
        assert.equal(res.status, 200);
    });

    test('blocks SQL injection in the query string', async () => {
        const res = await request(app).get('/api/test').query({ id: "1' OR '1'='1" });
        assert.equal(res.status, 403);
        assert.equal(res.body.error, 'Forbidden');
    });

    test('blocks XSS in a JSON body', async () => {
        const res = await request(app).post('/api/test').send({ comment: '<img src=x onerror=alert(1)>' });
        assert.equal(res.status, 403);
    });

    test('blocks XSS in a form body', async () => {
        const res = await request(app).post('/api/test').type('form').send('comment=%3Cscript%3Ealert(1)%3C%2Fscript%3E');
        assert.equal(res.status, 403);
    });

    test('blocks attacks in headers', async () => {
        const res = await request(app).get('/api/status').set('User-Agent', "' UNION SELECT password FROM users--");
        assert.equal(res.status, 403);
    });

    test('blocks attacks in the path', async () => {
        const res = await request(app).get('/api/test/%3Cscript%3Ealert(1)%3C%2Fscript%3E');
        assert.equal(res.status, 403);
    });

    test('returns JSON for malformed JSON bodies', async () => {
        const res = await request(app).post('/api/test').set('Content-Type', 'application/json').send('{bad json');
        assert.equal(res.status, 400);
        assert.equal(res.body.success, false);
    });

    test('logs blocked requests with rule and source', async () => {
        await request(app).get('/api/test').query({ q: '<script>alert(1)</script>' });
        await waitForWrites();
        const res = await request(app).get('/api/dashboard/logs');
        assert.equal(res.status, 200);
        assert.equal(res.body.length, 1);
        assert.equal(res.body[0].threat_type, 'XSS');
        assert.equal(res.body[0].rule_id, 'xss-script-tag');
        assert.equal(res.body[0].source, 'query');
        assert.match(res.body[0].created_at, /Z$/);
    });
});

describe('dashboard API', () => {
    test('stats count requests and blocks, excluding dashboard polling', async () => {
        await request(app).get('/api/status');
        await request(app).get('/api/test').query({ q: 'SELECT * FROM users' });
        await waitForWrites();
        await request(app).get('/api/dashboard/stats');

        const res = await request(app).get('/api/dashboard/stats');
        assert.equal(res.status, 200);
        assert.equal(res.body.totalRequests, 2);
        assert.equal(res.body.blockedThreats, 1);
        assert.equal(res.body.blockedInWindow, 1);
        assert.equal(res.body.blockRate, 0.5);
    });

    test('threat distribution groups by type within the time window', async () => {
        await request(app).get('/api/test').query({ q: 'SELECT * FROM users' });
        await request(app).get('/api/test').query({ q: "1' OR 1=1--" });
        await request(app).get('/api/test').query({ q: '<script>x</script>' });
        await waitForWrites();
        const db = await getDB();
        await db.run(`INSERT INTO waf_logs (ip_address, threat_type, created_at) VALUES ('1.1.1.1', 'XSS', datetime('now', '-48 hours'))`);

        const res = await request(app).get('/api/dashboard/threat-distribution').query({ hours: 24 });
        assert.deepEqual(
            res.body.map(({ type, value }) => ({ type, value })),
            [{ type: 'SQL_INJECTION', value: 2 }, { type: 'XSS', value: 1 }]
        );
    });

    test('requires the admin token when ADMIN_API_TOKEN is set', async () => {
        process.env.ADMIN_API_TOKEN = 'secret-token';
        assert.equal((await request(app).get('/api/dashboard/stats')).status, 401);
        assert.equal((await request(app).get('/api/dashboard/stats').set('Authorization', 'Bearer wrong')).status, 401);
        assert.equal((await request(app).get('/api/dashboard/stats').set('Authorization', 'Bearer secret-token')).status, 200);
    });

    test('unknown routes return JSON 404', async () => {
        const res = await request(app).get('/nope');
        assert.equal(res.status, 404);
        assert.equal(res.body.error, 'Not Found');
    });
});

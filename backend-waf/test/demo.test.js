process.env.NODE_ENV = 'test';
process.env.DB_PATH = ':memory:';
delete process.env.LINE_CHANNEL_ACCESS_TOKEN;
delete process.env.LINE_TO;

const { test, describe, before, after, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const request = require('supertest');
const { createApp } = require('../src/app');
const { getDB, closeDB } = require('../src/config/db');
const { maskIp, seedDemoData } = require('../src/demo/demoMode');
const { inspectString } = require('../src/waf/detector');

const waitForWrites = () => new Promise((r) => setTimeout(r, 50));

before(getDB);
after(closeDB);
beforeEach(async () => {
    const db = await getDB();
    await db.exec('DELETE FROM waf_logs; UPDATE system_stats SET total_requests = 0;');
    process.env.SERVE_DASHBOARD = '0';
});
afterEach(() => {
    delete process.env.DEMO_MODE;
    delete process.env.ADMIN_API_TOKEN;
    delete process.env.MAX_LOG_ROWS;
    delete process.env.DASHBOARD_DIR;
});

describe('maskIp', () => {
    test('hides the last two parts of an IPv4 address', () => {
        assert.equal(maskIp('203.0.113.42'), '203.0.x.x');
        assert.equal(maskIp('::ffff:198.51.100.7'), '198.51.x.x');
    });
    test('hides most of an IPv6 address', () => {
        assert.equal(maskIp('2001:db8:1:2::5'), '2001:db8:x:x');
    });
});

describe('demo mode', () => {
    test('dashboard is open without a token and IPs are masked', async () => {
        process.env.DEMO_MODE = '1';
        process.env.ADMIN_API_TOKEN = 'secret-token';
        const app = createApp();
        await request(app).get('/api/test').query({ q: '<script>alert(1)</script>' });
        await waitForWrites();

        const stats = await request(app).get('/api/dashboard/stats');
        assert.equal(stats.status, 200);
        assert.equal(stats.body.demoMode, true);

        const logs = await request(app).get('/api/dashboard/logs');
        assert.equal(logs.status, 200);
        assert.match(logs.body[0].ip_address, /x\.x$|:x:x$/);
    });

    test('token is still required when demo mode is off', async () => {
        process.env.ADMIN_API_TOKEN = 'secret-token';
        const res = await request(createApp()).get('/api/dashboard/stats');
        assert.equal(res.status, 401);
    });

    test('seeds sample attacks only into an empty database', async () => {
        const added = await seedDemoData({ count: 12 });
        assert.equal(added, 12);
        assert.equal(await seedDemoData(), 0);
        const db = await getDB();
        const { n } = await db.get(`SELECT COUNT(*) AS n FROM waf_logs WHERE created_at >= datetime('now', '-24 hours')`);
        assert.equal(n, 12);
    });

    test('every seeded payload is really caught by the rule it is labelled with', async () => {
        await seedDemoData({ count: 12 });
        const db = await getDB();
        // Rate limit samples describe a flood, not a payload, so no detector rule applies.
        const rows = await db.all(`SELECT rule_id, payload FROM waf_logs WHERE threat_type != 'RATE_LIMIT'`);
        assert.equal(rows.length, 11);
        for (const row of rows) {
            assert.equal(inspectString(row.payload)?.ruleId, row.rule_id, row.payload);
        }
    });

    test('MAX_LOG_ROWS keeps only the newest rows', async () => {
        process.env.MAX_LOG_ROWS = '3';
        const app = createApp();
        for (let i = 0; i < 5; i += 1) {
            await request(app).get('/api/test').query({ q: `<script>${i}</script>` });
        }
        await waitForWrites();
        const db = await getDB();
        const rows = await db.all('SELECT payload FROM waf_logs ORDER BY id');
        assert.equal(rows.length, 3);
        assert.match(rows[2].payload, /4/);
    });
});

describe('serving the dashboard', () => {
    let dir;
    before(() => {
        dir = fs.mkdtempSync(path.join(os.tmpdir(), 'waf-dist-'));
        fs.writeFileSync(path.join(dir, 'index.html'), '<!doctype html><title>dashboard</title>');
        fs.mkdirSync(path.join(dir, 'assets'));
        fs.writeFileSync(path.join(dir, 'assets', 'app.js'), 'console.log(1)');
    });
    after(() => fs.rmSync(dir, { recursive: true, force: true }));

    test('serves index.html, assets and SPA routes; API 404s stay JSON', async () => {
        process.env.SERVE_DASHBOARD = '1';
        process.env.DASHBOARD_DIR = dir;
        const app = createApp();
        assert.match((await request(app).get('/')).text, /dashboard/);
        assert.equal((await request(app).get('/assets/app.js')).status, 200);
        assert.match((await request(app).get('/some/page')).text, /dashboard/);
        const api404 = await request(app).get('/api/nope');
        assert.equal(api404.status, 404);
        assert.equal(api404.body.error, 'Not Found');
    });

    test('the WAF still blocks attacks on dashboard pages', async () => {
        process.env.SERVE_DASHBOARD = '1';
        process.env.DASHBOARD_DIR = dir;
        const res = await request(createApp()).get('/').query({ q: '<script>alert(1)</script>' });
        assert.equal(res.status, 403);
    });

    test('health check and static assets are not counted as traffic', async () => {
        process.env.SERVE_DASHBOARD = '1';
        process.env.DASHBOARD_DIR = dir;
        const app = createApp();
        await request(app).get('/healthz');
        await request(app).get('/assets/app.js');
        await request(app).get('/api/status');
        await waitForWrites();
        const res = await request(app).get('/api/dashboard/stats');
        assert.equal(res.body.totalRequests, 1);
    });
});

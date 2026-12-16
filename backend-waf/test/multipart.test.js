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

function rawMultipart(parts, boundary = 'XBOUNDARY') {
    const body = parts.map((p) => `--${boundary}\r\n${p}\r\n`).join('') + `--${boundary}--\r\n`;
    return { body, type: `multipart/form-data; boundary=${boundary}` };
}

let app;
before(async () => {
    await getDB();
    app = createApp();
});
after(closeDB);
beforeEach(async () => {
    const db = await getDB();
    await db.exec('DELETE FROM waf_logs; UPDATE system_stats SET total_requests = 0;');
});

describe('WAF: multipart/form-data bodies', () => {
    test('allows a normal form and passes its fields to the route', async () => {
        const res = await request(app)
            .post('/api/test')
            .field('name', 'Paint')
            .field('note', 'true or false question, please select your size')
            .field('tag', 'a')
            .field('tag', 'b');
        assert.equal(res.status, 200);
        assert.deepEqual(res.body.body, {
            name: 'Paint',
            note: 'true or false question, please select your size',
            tag: ['a', 'b'],
        });
    });

    test('allows an upload whose file contents look like code', async () => {
        const res = await request(app)
            .post('/api/test')
            .field('title', 'My notes')
            .attach('doc', Buffer.from('SELECT * FROM users; <script>x</script>'), 'notes.txt');
        assert.equal(res.status, 200);
    });

    test('blocks SQL injection in a form field', async () => {
        const res = await request(app).post('/api/test').field('id', "1' OR '1'='1");
        assert.equal(res.status, 403);
    });

    test('blocks a boolean tautology in a form field', async () => {
        const res = await request(app).post('/api/test').field('id', '1 or true');
        assert.equal(res.status, 403);
    });

    test('blocks XSS in a form field next to a file', async () => {
        const res = await request(app)
            .post('/api/test')
            .attach('avatar', Buffer.from([0x89, 0x50, 0x4e, 0x47]), 'me.png')
            .field('bio', '<img src=x onerror=alert(1)>');
        assert.equal(res.status, 403);
    });

    test('blocks an attack in a field name', async () => {
        const res = await request(app).post('/api/test').field('<script>alert(1)</script>', 'x');
        assert.equal(res.status, 403);
    });

    test('blocks path traversal in an uploaded filename', async () => {
        const { body, type } = rawMultipart([
            'Content-Disposition: form-data; name="file"; filename="../../etc/passwd"\r\nContent-Type: text/plain\r\n\r\nhello',
        ]);
        const res = await request(app).post('/api/test').set('Content-Type', type).send(body);
        assert.equal(res.status, 403);
    });

    test('scans a field named __proto__', async () => {
        const { body, type } = rawMultipart(['Content-Disposition: form-data; name="__proto__"\r\n\r\n<script>alert(1)</script>']);
        const res = await request(app).post('/api/test').set('Content-Type', type).send(body);
        assert.equal(res.status, 403);
    });

    test('content type is matched case-insensitively', async () => {
        const { body } = rawMultipart(['Content-Disposition: form-data; name="q"\r\n\r\n1 UNION SELECT 1,2']);
        const res = await request(app).post('/api/test').set('Content-Type', 'Multipart/Form-Data; boundary=XBOUNDARY').send(body);
        assert.equal(res.status, 403);
    });

    test('logs the multipart source', async () => {
        await request(app).post('/api/test').field('q', '<script>alert(1)</script>');
        await waitForWrites();
        const db = await getDB();
        const row = await db.get('SELECT rule_id, source FROM waf_logs');
        assert.equal(row.source, 'body');
        assert.equal(row.rule_id, 'xss-script-tag');
    });

    test('rejects a field larger than the limit instead of passing it on unscanned', async () => {
        const big = `${'a'.repeat(110 * 1024)}<script>alert(1)</script>`;
        const res = await request(app).post('/api/test').field('q', big);
        assert.equal(res.status, 413);
    });

    test('rejects a multipart body without a boundary', async () => {
        const res = await request(app).post('/api/test').set('Content-Type', 'multipart/form-data').send('--x\r\n');
        assert.equal(res.status, 400);
    });

    test('rejects a truncated multipart body', async () => {
        const res = await request(app)
            .post('/api/test')
            .set('Content-Type', 'multipart/form-data; boundary=XBOUNDARY')
            .send('--XBOUNDARY\r\nContent-Disposition: form-data; name="q"\r\n\r\n1 or true');
        assert.equal(res.status, 400);
    });
});

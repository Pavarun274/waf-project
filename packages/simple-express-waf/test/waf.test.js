const { test, describe, afterEach, mock } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const request = require('supertest');
const waf = require('..');

/** A small app like the one in the README: waf() first, then the routes. */
function makeApp(options = {}, setup) {
    const app = express();
    if (setup) setup(app);
    app.use(waf({ log: false, ...options }));
    app.get('/hello', (req, res) => res.json({ ok: true, q: req.query }));
    app.post('/echo', (req, res) => res.json({ body: req.body, files: req.files }));
    return app;
}

afterEach(() => mock.restoreAll());

describe('package API', () => {
    test('the default export is the waf() function, with named exports too', () => {
        assert.equal(typeof waf, 'function');
        assert.equal(waf.waf, waf);
        for (const name of ['inspect', 'inspectString', 'findThreat', 'createRateLimiter', 'createMultipartParser', 'createLineNotifier', 'getClientIp']) {
            assert.equal(typeof waf[name], 'function', name);
        }
        assert.ok(Array.isArray(waf.rules) && waf.rules.length > 10);
    });

    test('inspect() checks a value without a request', () => {
        assert.equal(waf.inspect('Please select your size'), null);
        assert.equal(waf.inspect({ comment: '<script>alert(1)</script>' }).type, 'XSS');
        assert.equal(waf.inspectString('../../etc/passwd').type, 'PATH_TRAVERSAL');
    });

    test('rejects an unknown mode', () => {
        assert.throws(() => waf({ mode: 'off' }), /mode must be/);
    });
});

describe('waf() with default options', () => {
    const app = makeApp();

    test('lets normal requests through', async () => {
        const res = await request(app).get('/hello').query({ q: 'Please select your size' });
        assert.equal(res.status, 200);
        assert.equal(res.body.q.q, 'Please select your size');
    });

    test('blocks SQL injection in the query string', async () => {
        const res = await request(app).get('/hello').query({ id: "1' OR '1'='1" });
        assert.equal(res.status, 403);
        assert.equal(res.body.error, 'Forbidden');
    });

    test('parses and checks JSON bodies (no express.json() needed)', async () => {
        const ok = await request(app).post('/echo').send({ name: 'Somchai' });
        assert.deepEqual(ok.body.body, { name: 'Somchai' });
        const bad = await request(app).post('/echo').send({ comment: '<img src=x onerror=alert(1)>' });
        assert.equal(bad.status, 403);
    });

    test('parses and checks form bodies', async () => {
        const res = await request(app).post('/echo').type('form').send('q=1%20UNION%20SELECT%20password%20FROM%20users');
        assert.equal(res.status, 403);
    });

    test('parses and checks multipart form fields and filenames', async () => {
        const ok = await request(app).post('/echo').field('name', 'Somchai').attach('file', Buffer.from('hello'), 'notes.txt');
        assert.equal(ok.status, 200);
        assert.equal(ok.body.body.name, 'Somchai');
        assert.equal(ok.body.files[0].filename, 'notes.txt');
        const badField = await request(app).post('/echo').field('q', "admin'--");
        assert.equal(badField.status, 403);
        const badName = await request(app).post('/echo').attach('file', Buffer.from('x'), '<img src=x onerror=alert(1)>.png');
        assert.equal(badName.status, 403);
    });

    test('checks headers and the path', async () => {
        assert.equal((await request(app).get('/hello').set('User-Agent', "' UNION SELECT 1--")).status, 403);
        assert.equal((await request(app).get('/hello/%3Cscript%3E')).status, 403);
    });

    test('sends rate limit headers', async () => {
        const res = await request(app).get('/hello');
        assert.equal(res.headers['ratelimit-limit'], '100');
    });
});

describe('works next to the app\'s own body parser', () => {
    test('a body parsed before waf() is checked, not parsed again', async () => {
        const app = makeApp({}, (a) => a.use(express.json()));
        assert.equal((await request(app).post('/echo').send({ a: 'hi' })).body.body.a, 'hi');
        assert.equal((await request(app).post('/echo').send({ a: '<script>' })).status, 403);
    });

    test('express.json() after waf() does not break the body', async () => {
        const app = express();
        app.use(waf({ log: false }));
        app.use(express.json());
        app.post('/echo', (req, res) => res.json(req.body));
        assert.deepEqual((await request(app).post('/echo').send({ a: 'hi' })).body, { a: 'hi' });
    });

    test('parseBody: false leaves body parsing to the app', async () => {
        const app = makeApp({ parseBody: false });
        const res = await request(app).post('/echo').send({ a: '<script>' });
        assert.equal(res.status, 200); // nothing parsed the body, so there was nothing to check
        assert.equal(res.body.body, undefined);
    });
});

describe('options', () => {
    test('onBlock receives the event and the request', async () => {
        const events = [];
        const app = makeApp({ onBlock: (event, req) => events.push({ event, url: req.originalUrl }) });
        await request(app).get('/hello').query({ x: '<script>alert(1)</script>' }).set('User-Agent', 'test-agent');
        assert.equal(events.length, 1);
        const { event, url } = events[0];
        assert.equal(event.type, 'XSS');
        assert.equal(event.ruleId, 'xss-script-tag');
        assert.equal(event.source, 'query');
        assert.equal(event.blocked, true);
        assert.equal(event.method, 'GET');
        assert.equal(event.userAgent, 'test-agent');
        assert.ok(event.ip);
        assert.ok(event.time instanceof Date);
        assert.equal(event.path, url);
    });

    test('a failing onBlock never breaks the response', async () => {
        const errors = mock.method(console, 'error', () => {});
        const app = makeApp({ onBlock: () => { throw new Error('boom'); } });
        assert.equal((await request(app).get('/hello').query({ x: '<script>' })).status, 403);
        const asyncApp = makeApp({ onBlock: async () => { throw new Error('boom'); } });
        assert.equal((await request(asyncApp).get('/hello').query({ x: '<script>' })).status, 403);
        await new Promise((r) => setImmediate(r));
        assert.equal(errors.mock.callCount(), 2);
    });

    test('mode "monitor" reports but does not block', async () => {
        const events = [];
        const app = makeApp({ mode: 'monitor', onBlock: (e) => events.push(e) });
        const res = await request(app).get('/hello').query({ x: '<script>' });
        assert.equal(res.status, 200);
        assert.equal(events[0].blocked, false);
    });

    test('blockResponse changes the reply', async () => {
        const app = makeApp({ blockResponse: (req, res, event) => res.status(400).send(`no ${event.type}`) });
        const res = await request(app).get('/hello').query({ x: '<script>' });
        assert.equal(res.status, 400);
        assert.equal(res.text, 'no XSS');
    });

    test('skip lets chosen requests through unchecked', async () => {
        const app = makeApp({ skip: (req) => req.path === '/hello' });
        assert.equal((await request(app).get('/hello').query({ x: '<script>' })).status, 200);
    });

    test('inspectHeaders chooses which headers are checked', async () => {
        const app = makeApp({ inspectHeaders: ['x-custom'] });
        assert.equal((await request(app).get('/hello').set('User-Agent', '<script>')).status, 200);
        assert.equal((await request(app).get('/hello').set('X-Custom', '<script>')).status, 403);
    });

    test('log: false is quiet; the default logger prints one line', async () => {
        const warn = mock.method(console, 'warn', () => {});
        await request(makeApp({ log: false })).get('/hello').query({ x: '<script>' });
        assert.equal(warn.mock.callCount(), 0);
        await request(makeApp({ log: undefined })).get('/hello').query({ x: '<script>' });
        assert.equal(warn.mock.callCount(), 1);
        assert.match(warn.mock.calls[0].arguments[0], /blocked XSS/);
    });

    test('clientIpHeader takes the IP from a trusted proxy header', async () => {
        const events = [];
        const app = makeApp({ clientIpHeader: 'true-client-ip', onBlock: (e) => events.push(e) });
        await request(app).get('/hello').query({ x: '<script>' }).set('True-Client-IP', '203.0.113.9');
        assert.equal(events[0].ip, '203.0.113.9');
    });

    test('bodyLimit rejects bigger bodies with 413', async () => {
        const app = makeApp({ bodyLimit: '1kb' });
        const res = await request(app).post('/echo').send({ a: 'x'.repeat(2000) });
        assert.equal(res.status, 413);
    });

    test('multipart: false leaves multipart bodies to the app (e.g. multer)', async () => {
        const app = makeApp({ multipart: false });
        const res = await request(app).post('/echo').field('q', "admin'--");
        assert.equal(res.status, 200);
    });
});

describe('rate limit', () => {
    test('answers 429 after max requests and reports once', async () => {
        const events = [];
        const app = makeApp({ rateLimit: { max: 2, windowSec: 60 }, onBlock: (e) => events.push(e) });
        assert.equal((await request(app).get('/hello')).status, 200);
        assert.equal((await request(app).get('/hello')).status, 200);
        const limited = await request(app).get('/hello');
        assert.equal(limited.status, 429);
        assert.ok(limited.headers['retry-after']);
        assert.equal((await request(app).get('/hello')).status, 429);
        assert.equal(events.length, 1);
        assert.equal(events[0].type, 'RATE_LIMIT');
    });

    test('rateLimit: false turns it off', async () => {
        const app = makeApp({ rateLimit: false });
        const res = await request(app).get('/hello');
        assert.equal(res.headers['ratelimit-limit'], undefined);
    });

    test('rateLimit.skip leaves chosen requests uncounted', async () => {
        const app = makeApp({ rateLimit: { max: 1, skip: (req) => req.path === '/hello' } });
        await request(app).get('/hello');
        assert.equal((await request(app).get('/hello')).status, 200);
    });

    test('monitor mode counts but does not answer 429', async () => {
        const events = [];
        const app = makeApp({ mode: 'monitor', rateLimit: { max: 1 }, onBlock: (e) => events.push(e) });
        await request(app).get('/hello');
        assert.equal((await request(app).get('/hello')).status, 200);
        assert.equal(events[0].type, 'RATE_LIMIT');
        assert.equal(events[0].blocked, false);
    });

    test('each waf() has its own counters', async () => {
        const a = makeApp({ rateLimit: { max: 1 } });
        const b = makeApp({ rateLimit: { max: 1 } });
        await request(a).get('/hello');
        assert.equal((await request(b).get('/hello')).status, 200);
    });
});

describe('LINE alerts', () => {
    test('sends a push message when a request is blocked', async () => {
        const fetchMock = mock.method(globalThis, 'fetch', async () => new Response('{}', { status: 200 }));
        const app = makeApp({ line: { channelAccessToken: 'token-123', to: 'Uabc' } });
        await request(app).get('/hello').query({ id: '1 UNION SELECT 2' });
        await new Promise((r) => setImmediate(r));
        assert.equal(fetchMock.mock.callCount(), 1);
        const [url, init] = fetchMock.mock.calls[0].arguments;
        assert.equal(url, 'https://api.line.me/v2/bot/message/push');
        assert.equal(init.headers.Authorization, 'Bearer token-123');
        const body = JSON.parse(init.body);
        assert.equal(body.to, 'Uabc');
        assert.match(body.messages[0].text, /SQL_INJECTION/);
    });

    test('warns and stays off when the settings are incomplete', async () => {
        const warn = mock.method(console, 'warn', () => {});
        const fetchMock = mock.method(globalThis, 'fetch');
        const app = makeApp({ line: { channelAccessToken: '' , to: 'Uabc' } });
        await request(app).get('/hello').query({ x: '<script>' });
        assert.equal(fetchMock.mock.callCount(), 0);
        assert.match(warn.mock.calls[0].arguments[0], /LINE alerts are off/);
    });

    test('a LINE error is printed, never sent to the visitor', async () => {
        mock.method(globalThis, 'fetch', async () => new Response('nope', { status: 401 }));
        const errors = mock.method(console, 'error', () => {});
        const app = makeApp({ line: { channelAccessToken: 't', to: 'U' } });
        assert.equal((await request(app).get('/hello').query({ x: '<script>' })).status, 403);
        await new Promise((r) => setTimeout(r, 10));
        assert.match(String(errors.mock.calls[0].arguments[1]), /401/);
    });
});

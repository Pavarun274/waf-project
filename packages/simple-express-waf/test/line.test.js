const { test, describe, afterEach, mock } = require('node:test');
const assert = require('node:assert/strict');
const { createLineNotifier, buildAlertText } = require('..');

const event = {
    type: 'SQL_INJECTION',
    ruleId: 'sqli-union-select',
    ip: '203.0.113.5',
    path: '/api/test?q=x',
    payload: "1' UNION SELECT 1--",
    time: new Date('2026-12-16T03:00:00Z'),
};

afterEach(() => mock.restoreAll());
const ok = () => mock.method(globalThis, 'fetch', async () => new Response('{}', { status: 200 }));

describe('createLineNotifier', () => {
    test('does nothing when not configured', async () => {
        const fetchMock = mock.method(globalThis, 'fetch');
        const notify = createLineNotifier({ channelAccessToken: 't' });
        assert.equal(notify.configured(), false);
        assert.deepEqual(await notify(event), { sent: false, reason: 'not_configured' });
        assert.equal(fetchMock.mock.callCount(), 0);
    });

    test('one alert per IP and attack type per cooldown', async () => {
        const fetchMock = ok();
        const notify = createLineNotifier({ channelAccessToken: 't', to: 'U', cooldownSec: 60 });
        assert.deepEqual(await notify(event), { sent: true });
        assert.deepEqual(await notify(event), { sent: false, reason: 'cooldown' });
        await notify({ ...event, type: 'XSS' });
        assert.equal(fetchMock.mock.callCount(), 2);
    });

    test('stops at dailyLimit', async () => {
        const fetchMock = ok();
        const notify = createLineNotifier({ channelAccessToken: 't', to: 'U', dailyLimit: 1 });
        await notify(event);
        assert.deepEqual(await notify({ ...event, ip: '203.0.113.6' }), { sent: false, reason: 'daily_limit' });
        assert.equal(fetchMock.mock.callCount(), 1);
    });

    test('formatMessage changes the text', async () => {
        const fetchMock = ok();
        const notify = createLineNotifier({ channelAccessToken: 't', to: 'U', formatMessage: (e) => `Attack: ${e.type}` });
        await notify(event);
        assert.equal(JSON.parse(fetchMock.mock.calls[0].arguments[1].body).messages[0].text, 'Attack: SQL_INJECTION');
    });

    test('the default text has the details and cuts long payloads', () => {
        const text = buildAlertText(event);
        assert.match(text, /SQL_INJECTION \(sqli-union-select\)/);
        assert.match(text, /203\.0\.113\.5/);
        const long = buildAlertText({ ...event, payload: 'x'.repeat(1000) });
        assert.ok(long.length < 500);
        assert.match(long, /…/);
    });
});

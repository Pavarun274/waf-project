const { test, describe, beforeEach, afterEach, mock } = require('node:test');
const assert = require('node:assert/strict');
const { sendThreatAlert, buildAlertText, resetAlertCooldowns } = require('../src/services/lineService');

const threat = {
    ip_address: '203.0.113.5',
    threat_type: 'SQL_INJECTION',
    rule_id: 'sqli-union-select',
    request_path: '/api/test?q=x',
    payload: "1' UNION SELECT 1--",
};

describe('LINE Messaging API alerts', () => {
    beforeEach(() => {
        resetAlertCooldowns();
        process.env.LINE_CHANNEL_ACCESS_TOKEN = 'token-123';
        process.env.LINE_TO = 'Uxxxxxxxx';
        process.env.LINE_ALERT_COOLDOWN_SEC = '60';
    });
    afterEach(() => {
        mock.restoreAll();
        delete process.env.LINE_CHANNEL_ACCESS_TOKEN;
        delete process.env.LINE_TO;
    });

    test('does nothing when not configured', async () => {
        delete process.env.LINE_TO;
        const fetchMock = mock.method(globalThis, 'fetch');
        assert.deepEqual(await sendThreatAlert(threat), { sent: false, reason: 'not_configured' });
        assert.equal(fetchMock.mock.callCount(), 0);
    });

    test('sends a push message with the right request', async () => {
        const fetchMock = mock.method(globalThis, 'fetch', async () => new Response('{}', { status: 200 }));
        assert.deepEqual(await sendThreatAlert(threat), { sent: true });

        const [url, options] = fetchMock.mock.calls[0].arguments;
        assert.equal(url, 'https://api.line.me/v2/bot/message/push');
        assert.equal(options.headers.Authorization, 'Bearer token-123');
        const body = JSON.parse(options.body);
        assert.equal(body.to, 'Uxxxxxxxx');
        assert.equal(body.messages[0].type, 'text');
        assert.match(body.messages[0].text, /SQL_INJECTION/);
    });

    test('rate-limits repeated alerts for the same IP and type', async () => {
        const fetchMock = mock.method(globalThis, 'fetch', async () => new Response('{}', { status: 200 }));
        await sendThreatAlert(threat);
        assert.deepEqual(await sendThreatAlert(threat), { sent: false, reason: 'cooldown' });
        await sendThreatAlert({ ...threat, threat_type: 'XSS' });
        assert.equal(fetchMock.mock.callCount(), 2);
    });

    test('stops after LINE_DAILY_LIMIT alerts in a day', async () => {
        process.env.LINE_DAILY_LIMIT = '2';
        const fetchMock = mock.method(globalThis, 'fetch', async () => new Response('{}', { status: 200 }));
        try {
            await sendThreatAlert({ ...threat, ip_address: '203.0.113.1' });
            await sendThreatAlert({ ...threat, ip_address: '203.0.113.2' });
            assert.deepEqual(await sendThreatAlert({ ...threat, ip_address: '203.0.113.3' }), { sent: false, reason: 'daily_limit' });
            assert.equal(fetchMock.mock.callCount(), 2);
        } finally {
            delete process.env.LINE_DAILY_LIMIT;
        }
    });

    test('throws on LINE API errors so the caller can log them', async () => {
        mock.method(globalThis, 'fetch', async () => new Response('{"message":"Authentication failed"}', { status: 401 }));
        await assert.rejects(sendThreatAlert(threat), /401/);
    });

    test('truncates long payloads in the message', () => {
        const text = buildAlertText({ ...threat, payload: 'x'.repeat(1000) });
        assert.ok(text.length < 500);
        assert.match(text, /…/);
    });
});

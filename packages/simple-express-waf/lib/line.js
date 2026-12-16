// Sends alerts with the LINE Messaging API (push message).
// (LINE Notify was shut down on 31 March 2025, so it cannot be used any more.)
// Docs: https://developers.line.biz/en/reference/messaging-api/#send-push-message

const LINE_PUSH_URL = 'https://api.line.me/v2/bot/message/push';
const MAX_PAYLOAD_IN_MESSAGE = 200;
const REQUEST_TIMEOUT_MS = 5000;

/** Default alert text (Thai). Pass `formatMessage` to createLineNotifier to change it. */
function buildAlertText(event, options = {}) {
    const now = event.time instanceof Date ? event.time : new Date();
    const time = now.toLocaleString('th-TH', { timeZone: options.timeZone || 'Asia/Bangkok' });
    const payload = event.payload.length > MAX_PAYLOAD_IN_MESSAGE
        ? `${event.payload.slice(0, MAX_PAYLOAD_IN_MESSAGE)}…`
        : event.payload;
    return [
        '🚨 [WAF Alert] ตรวจพบการโจมตี',
        `⏰ เวลา: ${time}`,
        `⚠️ ประเภท: ${event.type} (${event.ruleId})`,
        `🌐 IP: ${event.ip}`,
        `📍 Path: ${event.path}`,
        `📦 Payload: ${payload}`,
    ].join('\n');
}

/**
 * @param {{
 *   channelAccessToken: string, to: string,
 *   cooldownSec?: number,     at most one alert per IP + attack type in this time (default 60)
 *   dailyLimit?: number,      at most this many alerts per day, 0 = no limit (default 0)
 *   timeZone?: string,        for the daily count and the time in the message (default Asia/Bangkok)
 *   formatMessage?: (event) => string,
 * }} options
 */
function createLineNotifier(options = {}) {
    const { channelAccessToken, to } = options;
    const cooldownMs = Math.max(options.cooldownSec ?? 60, 0) * 1000;
    const dailyLimit = options.dailyLimit ?? 0;
    const timeZone = options.timeZone || 'Asia/Bangkok';
    const formatMessage = options.formatMessage || ((event) => buildAlertText(event, { timeZone }));

    // Avoid flooding LINE (and the free message quota) during an attack burst.
    const lastSent = new Map();
    let daily = { day: '', count: 0 };

    function configured() {
        return Boolean(channelAccessToken && to);
    }

    function shouldSend(event, now) {
        const key = `${event.ip}|${event.type}`;
        const previous = lastSent.get(key);
        if (previous !== undefined && now - previous < cooldownMs) return false;
        lastSent.set(key, now);
        // Keep the map from growing without bound.
        if (lastSent.size > 10_000) lastSent.clear();
        return true;
    }

    function underDailyLimit(now) {
        if (!(dailyLimit > 0)) return true;
        const day = new Date(now).toLocaleDateString('en-CA', { timeZone });
        if (daily.day !== day) daily = { day, count: 0 };
        if (daily.count >= dailyLimit) return false;
        daily.count += 1;
        return true;
    }

    /** Resolves { sent: true } or { sent: false, reason }. Rejects if LINE answers with an error. */
    async function notify(event) {
        if (!configured()) return { sent: false, reason: 'not_configured' };
        const now = Date.now();
        if (!shouldSend(event, now)) return { sent: false, reason: 'cooldown' };
        if (!underDailyLimit(now)) return { sent: false, reason: 'daily_limit' };

        const response = await fetch(LINE_PUSH_URL, {
            method: 'POST',
            headers: {
                Authorization: `Bearer ${channelAccessToken}`,
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({ to, messages: [{ type: 'text', text: formatMessage(event) }] }),
            signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        });

        if (!response.ok) {
            const detail = await response.text().catch(() => '');
            throw new Error(`LINE API responded ${response.status}: ${detail.slice(0, 200)}`);
        }
        return { sent: true };
    }

    notify.configured = configured;
    return notify;
}

module.exports = { createLineNotifier, buildAlertText, LINE_PUSH_URL };

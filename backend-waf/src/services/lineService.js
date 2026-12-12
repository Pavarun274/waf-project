// Sends alerts with the LINE Messaging API (push message).
// LINE Notify, used by earlier versions, was shut down on 31 March 2025.
// Docs: https://developers.line.biz/en/reference/messaging-api/#send-push-message

const LINE_PUSH_URL = 'https://api.line.me/v2/bot/message/push';
const MAX_PAYLOAD_IN_MESSAGE = 200;
const REQUEST_TIMEOUT_MS = 5000;

// Avoid flooding LINE (and the free message quota) during an attack burst:
// at most one alert per IP + threat type per cooldown window.
const lastSent = new Map();

function cooldownMs() {
    const seconds = Number.parseInt(process.env.LINE_ALERT_COOLDOWN_SEC ?? '60', 10);
    return Number.isFinite(seconds) && seconds >= 0 ? seconds * 1000 : 60_000;
}

function isConfigured() {
    return Boolean(process.env.LINE_CHANNEL_ACCESS_TOKEN && process.env.LINE_TO);
}

function buildAlertText(threat, now = new Date()) {
    const time = now.toLocaleString('th-TH', { timeZone: 'Asia/Bangkok' });
    const payload = threat.payload.length > MAX_PAYLOAD_IN_MESSAGE
        ? `${threat.payload.slice(0, MAX_PAYLOAD_IN_MESSAGE)}…`
        : threat.payload;
    return [
        '🚨 [WAF Alert] ตรวจพบการโจมตี',
        `⏰ เวลา: ${time}`,
        `⚠️ ประเภท: ${threat.threat_type} (${threat.rule_id})`,
        `🌐 IP: ${threat.ip_address}`,
        `📍 Path: ${threat.request_path}`,
        `📦 Payload: ${payload}`,
    ].join('\n');
}

function shouldSend(threat, now = Date.now()) {
    const key = `${threat.ip_address}|${threat.threat_type}`;
    const previous = lastSent.get(key);
    if (previous !== undefined && now - previous < cooldownMs()) return false;
    lastSent.set(key, now);
    // Keep the map from growing without bound.
    if (lastSent.size > 10_000) lastSent.clear();
    return true;
}

async function sendThreatAlert(threat) {
    if (!isConfigured()) return { sent: false, reason: 'not_configured' };
    if (!shouldSend(threat)) return { sent: false, reason: 'cooldown' };

    const response = await fetch(LINE_PUSH_URL, {
        method: 'POST',
        headers: {
            Authorization: `Bearer ${process.env.LINE_CHANNEL_ACCESS_TOKEN}`,
            'Content-Type': 'application/json',
        },
        body: JSON.stringify({
            to: process.env.LINE_TO,
            messages: [{ type: 'text', text: buildAlertText(threat) }],
        }),
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });

    if (!response.ok) {
        const detail = await response.text().catch(() => '');
        throw new Error(`LINE API responded ${response.status}: ${detail.slice(0, 200)}`);
    }
    return { sent: true };
}

function resetAlertCooldowns() {
    lastSent.clear();
}

module.exports = { sendThreatAlert, buildAlertText, isConfigured, resetAlertCooldowns };

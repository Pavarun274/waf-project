// LINE alerts for this server, configured from the environment.
// The sending itself is in the simple-express-waf package (packages/simple-express-waf/lib/line.js).
const { createLineNotifier, buildAlertText: buildText } = require('simple-express-waf');

// Settings come from the environment; a new notifier (with fresh cooldowns) is made when they change.
let notifier = null;
let notifierKey = '';

function settings() {
    const int = (value, fallback) => {
        const n = Number.parseInt(value ?? '', 10);
        return Number.isFinite(n) && n >= 0 ? n : fallback;
    };
    return {
        channelAccessToken: process.env.LINE_CHANNEL_ACCESS_TOKEN,
        to: process.env.LINE_TO,
        cooldownSec: int(process.env.LINE_ALERT_COOLDOWN_SEC, 60),
        dailyLimit: int(process.env.LINE_DAILY_LIMIT, 0),
    };
}

function getNotifier() {
    const config = settings();
    const key = JSON.stringify(config);
    if (!notifier || key !== notifierKey) {
        notifier = createLineNotifier(config);
        notifierKey = key;
    }
    return notifier;
}

function isConfigured() {
    return Boolean(process.env.LINE_CHANNEL_ACCESS_TOKEN && process.env.LINE_TO);
}

/** This server's log rows (snake_case) -> the package's event shape. */
function toEvent(threat) {
    return {
        type: threat.threat_type,
        ruleId: threat.rule_id,
        ip: threat.ip_address,
        path: threat.request_path,
        payload: threat.payload,
    };
}

function buildAlertText(threat, now = new Date()) {
    return buildText({ ...toEvent(threat), time: now });
}

function sendThreatAlert(threat) {
    return getNotifier()(toEvent(threat));
}

function resetAlertCooldowns() {
    notifier = null;
}

module.exports = { sendThreatAlert, buildAlertText, isConfigured, resetAlertCooldowns };

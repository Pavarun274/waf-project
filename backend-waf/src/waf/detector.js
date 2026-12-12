const { rules } = require('./rules');

const MAX_DEPTH = 10;
const MAX_DECODE_ROUNDS = 3;

const HTML_ENTITIES = { lt: '<', gt: '>', quot: '"', apos: "'", amp: '&', sol: '/', colon: ':', lpar: '(', rpar: ')', tab: '\t', newline: '\n' };

function safeDecodeURIComponent(value) {
    try {
        return decodeURIComponent(value);
    } catch {
        return value;
    }
}

function decodeHtmlEntities(value) {
    return value
        .replace(/&#x([0-9a-f]{1,6});?/gi, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
        .replace(/&#(\d{1,7});?/g, (_, dec) => String.fromCodePoint(Number(dec)))
        .replace(/&([a-z]+);/gi, (match, name) => HTML_ENTITIES[name.toLowerCase()] ?? match);
}

/**
 * Turn one raw string into the variants the rules run against.
 * Attackers hide payloads with URL encoding (often double), HTML entities,
 * inline SQL comments (SEL/ ** /ECT) and odd whitespace, so we undo those first.
 */
function normalize(raw) {
    let value = String(raw);
    for (let i = 0; i < MAX_DECODE_ROUNDS; i++) {
        const decoded = decodeHtmlEntities(safeDecodeURIComponent(value.replace(/\+/g, ' ')));
        if (decoded === value) break;
        value = decoded;
    }
    value = value
        .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '') // control chars
        .toLowerCase();

    const collapsed = value.replace(/\s+/g, ' ');
    // Remove inline comments entirely to catch keyword splitting: SEL/**/ECT -> SELECT
    const noComments = collapsed.replace(/\/\*.*?\*\//g, '');
    // ...and replace them with a space to catch UNION/**/SELECT
    const commentsAsSpace = collapsed.replace(/\/\*.*?\*\//g, ' ').replace(/\s+/g, ' ');
    // javascript:alert() hidden with tabs/newlines: "java\tscript:"
    const noWhitespace = collapsed.replace(/\s+/g, '');

    return { collapsed, noComments, commentsAsSpace, compact: noWhitespace };
}

/** Check a single string. Returns { type, ruleId, payload } or null. */
function inspectString(raw) {
    if (raw === undefined || raw === null || raw === '') return null;
    const variants = normalize(raw);
    const base = [...new Set([variants.collapsed, variants.noComments, variants.commentsAsSpace])];
    for (const rule of rules) {
        const toCheck = rule.extraVariants ? base.concat(rule.extraVariants.map((name) => variants[name])) : base;
        if (toCheck.some((v) => rule.pattern.test(v))) {
            return { type: rule.type, ruleId: rule.id, payload: String(raw) };
        }
    }
    return null;
}

/** Walk strings, arrays and objects (keys too: attacks can hide in param names). */
function inspectValue(data, depth = 0) {
    if (depth > MAX_DEPTH || data === null || data === undefined) return null;
    if (typeof data === 'string') return inspectString(data);
    if (typeof data === 'number' || typeof data === 'boolean') return null;
    if (typeof data === 'object') {
        for (const [key, value] of Object.entries(data)) {
            const threat = inspectString(key) || inspectValue(value, depth + 1);
            if (threat) return threat;
        }
    }
    return null;
}

module.exports = { normalize, inspectString, inspectValue };

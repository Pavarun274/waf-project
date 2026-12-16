const { waf, findThreat, DEFAULT_INSPECTED_HEADERS } = require('./lib/waf');
const { rules, SQL_INJECTION, XSS, PATH_TRAVERSAL } = require('./lib/rules');
const { normalize, inspectString, inspectValue } = require('./lib/detector');
const { createRateLimiter } = require('./lib/rateLimit');
const { createMultipartParser } = require('./lib/multipartBody');
const { createLineNotifier, buildAlertText } = require('./lib/line');
const { getClientIp } = require('./lib/clientIp');

// Main export: const waf = require('simple-express-waf'); app.use(waf());
module.exports = waf;
Object.assign(module.exports, {
    waf,
    // Check any value yourself: inspect('<script>') -> { type: 'XSS', ruleId, payload } or null
    inspect: inspectValue,
    inspectString,
    inspectValue,
    normalize,
    findThreat,
    rules,
    SQL_INJECTION,
    XSS,
    PATH_TRAVERSAL,
    DEFAULT_INSPECTED_HEADERS,
    // Building blocks, for apps that want to put the pieces together themselves.
    createRateLimiter,
    createMultipartParser,
    createLineNotifier,
    buildAlertText,
    getClientIp,
});

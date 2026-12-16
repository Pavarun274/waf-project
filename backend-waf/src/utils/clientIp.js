const { getClientIp: getIp } = require('simple-express-waf');

// Which address is the visitor's? See getClientIp in packages/simple-express-waf/lib/clientIp.js.
//
// CLIENT_IP_HEADER names a header that the edge proxy sets itself and visitors cannot fake,
// e.g. "true-client-ip" or "cf-connecting-ip" on Render (both set by Cloudflare).
// Only use it when every request really passes through that proxy: anywhere else a
// visitor could send the header themselves and pick any IP.

function getClientIp(req) {
    return getIp(req, process.env.CLIENT_IP_HEADER);
}

/** Middleware: sets req.clientIp once so the rate limiter and the WAF log the same address. */
function clientIp(req, res, next) {
    req.clientIp = getClientIp(req);
    next();
}

module.exports = { clientIp, getClientIp };

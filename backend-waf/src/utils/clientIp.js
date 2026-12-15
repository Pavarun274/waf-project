const net = require('net');

// Which address is the visitor's?
//
// Behind a proxy, req.socket.remoteAddress is the proxy, not the visitor. Express can read
// X-Forwarded-For when TRUST_PROXY says how many proxies are in front, but on Render the
// chain is "visitor, Cloudflare, Render (10.x)" and any visitor can add fake entries to the
// left, so the right hop count matters and can change.
//
// CLIENT_IP_HEADER names a header that the edge proxy sets itself and visitors cannot fake,
// e.g. "true-client-ip" or "cf-connecting-ip" on Render (both set by Cloudflare).
// Only use it when every request really passes through that proxy: anywhere else a
// visitor could send the header themselves and pick any IP.

function headerIp(req) {
    const name = process.env.CLIENT_IP_HEADER;
    if (!name) return null;
    const value = req.get(name);
    if (!value) return null;
    // A header like X-Real-IP can hold a list: the first entry is the one the proxy saw.
    const ip = value.split(',')[0].trim();
    return net.isIP(ip) ? ip : null;
}

function getClientIp(req) {
    return headerIp(req) || req.ip || req.socket?.remoteAddress || 'unknown';
}

/** Middleware: sets req.clientIp once so the rate limiter and the WAF log the same address. */
function clientIp(req, res, next) {
    req.clientIp = getClientIp(req);
    next();
}

module.exports = { clientIp, getClientIp };

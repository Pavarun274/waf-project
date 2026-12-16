const net = require('net');

// Which address is the visitor's?
//
// Behind a proxy, req.socket.remoteAddress is the proxy, not the visitor. Express can read
// X-Forwarded-For when its "trust proxy" setting says how many proxies are in front, but any
// visitor can add fake entries to the left of that list.
//
// `header` names a header that the edge proxy sets itself and visitors cannot fake,
// e.g. "true-client-ip" or "cf-connecting-ip" behind Cloudflare (and on Render).
// Only use it when every request really passes through that proxy: anywhere else a
// visitor could send the header themselves and pick any IP.

function headerIp(req, header) {
    if (!header) return null;
    const value = req.get(header);
    if (!value) return null;
    // A header like X-Real-IP can hold a list: the first entry is the one the proxy saw.
    const ip = value.split(',')[0].trim();
    return net.isIP(ip) ? ip : null;
}

/** The visitor's IP: the trusted header if given and valid, else Express's req.ip. */
function getClientIp(req, header) {
    return headerIp(req, header) || req.ip || req.socket?.remoteAddress || 'unknown';
}

module.exports = { getClientIp };

const crypto = require('crypto');
const { isDemoMode } = require('../demo/demoMode');

function safeEqual(a, b) {
    const bufA = Buffer.from(a);
    const bufB = Buffer.from(b);
    return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Protects dashboard endpoints with a shared token (ADMIN_API_TOKEN).
 * Clients send it as `Authorization: Bearer <token>`.
 * If no token is configured the endpoints stay open, which is only meant for local development.
 * In public demo mode (DEMO_MODE=1) the read-only dashboard is open to everyone.
 */
function adminAuth(req, res, next) {
    if (isDemoMode()) return next();
    const expected = process.env.ADMIN_API_TOKEN;
    if (!expected) return next();

    const header = req.get('authorization') || '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : '';
    if (token && safeEqual(token, expected)) return next();

    return res.status(401).json({ success: false, error: 'Unauthorized' });
}

module.exports = adminAuth;

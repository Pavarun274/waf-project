const fs = require('fs');
const path = require('path');
const express = require('express');
const cors = require('cors');
const wafMiddleware = require('./middlewares/wafMiddleware');
const multipartBody = require('./middlewares/multipartBody');
const adminAuth = require('./middlewares/adminAuth');
const { createRateLimiter } = require('./middlewares/rateLimit');
const { clientIp } = require('./utils/clientIp');
const { incrementTotalRequests, getStats, getThreatDistribution, getRecentLogs } = require('./controllers/logController');

const DASHBOARD_PREFIX = '/api/dashboard';

// Built dashboard (frontend-dashboard/dist). When it exists, this server also serves
// the dashboard, so the whole project runs as one web service (e.g. on Render).
const DEFAULT_DASHBOARD_DIR = path.resolve(__dirname, '../../frontend-dashboard/dist');

function dashboardDir() {
    if (process.env.SERVE_DASHBOARD === '0') return null;
    const dir = process.env.DASHBOARD_DIR ? path.resolve(process.env.DASHBOARD_DIR) : DEFAULT_DASHBOARD_DIR;
    return fs.existsSync(path.join(dir, 'index.html')) ? dir : null;
}

// Dashboard polling and static files are not traffic to the protected app.
function isCountedRequest(req) {
    return !req.path.startsWith(DASHBOARD_PREFIX) && !req.path.startsWith('/assets/') && req.path !== '/favicon.svg';
}

function corsOptions() {
    const origins = (process.env.CORS_ORIGINS || 'http://localhost:5173')
        .split(',')
        .map((o) => o.trim())
        .filter(Boolean);
    return { origin: origins.includes('*') ? true : origins };
}

function createApp() {
    const app = express();

    app.disable('x-powered-by');
    // Behind a reverse proxy, TRUST_PROXY is how many proxies to trust in X-Forwarded-For.
    // On Render prefer CLIENT_IP_HEADER (see utils/clientIp.js): the hop count there is not fixed.
    if (process.env.TRUST_PROXY) {
        const value = process.env.TRUST_PROXY;
        app.set('trust proxy', /^\d+$/.test(value) ? Number(value) : value);
    }

    // Health check for the hosting platform: not counted and not logged as traffic.
    app.get('/healthz', (req, res) => {
        res.json({ ok: true });
    });

    app.use(cors(corsOptions()));
    app.use(clientIp);

    // Count traffic to the protected app (dashboard polling is not counted).
    app.use((req, res, next) => {
        if (isCountedRequest(req)) {
            incrementTotalRequests().catch((err) => console.error('❌ Failed to count request:', err.message));
        }
        next();
    });

    // Per-IP rate limit, before the body is parsed so a flood costs as little as possible.
    // Dashboard polling and static files are skipped, so the dashboard never limits itself.
    app.use(createRateLimiter({ skip: (req) => !isCountedRequest(req) }));

    app.use(express.json({ limit: '100kb' }));
    app.use(express.urlencoded({ extended: true, limit: '100kb' }));
    // Form uploads: parsed here so the WAF scans their fields too.
    app.use(multipartBody);

    app.use(wafMiddleware);

    // Dashboard API
    const dashboard = express.Router();
    dashboard.use(adminAuth);
    dashboard.get('/stats', getStats);
    dashboard.get('/threat-distribution', getThreatDistribution);
    dashboard.get('/logs', getRecentLogs);
    app.use(DASHBOARD_PREFIX, dashboard);

    // Demo routes protected by the WAF
    app.get('/api/status', (req, res) => {
        res.json({ message: 'Server is running and protected by WAF.' });
    });
    app.get('/api/test', (req, res) => {
        res.json({ message: 'Request is safe.', query: req.query });
    });
    app.post('/api/test', (req, res) => {
        res.json({ message: 'Request is safe.', body: req.body });
    });

    const staticDir = dashboardDir();
    if (staticDir) {
        app.use(express.static(staticDir, { index: 'index.html', maxAge: '1h' }));
        // Single-page app: unknown non-API pages get the dashboard.
        app.use((req, res, next) => {
            if (req.method !== 'GET' || req.path.startsWith('/api/')) return next();
            res.sendFile(path.join(staticDir, 'index.html'));
        });
    }

    app.use((req, res) => {
        res.status(404).json({ success: false, error: 'Not Found' });
    });

    // JSON errors instead of Express's default HTML page (e.g. malformed JSON bodies).
    // eslint-disable-next-line no-unused-vars
    app.use((err, req, res, next) => {
        const status = err.status || err.statusCode || 500;
        if (status >= 500) console.error('❌ Unhandled error:', err);
        res.status(status).json({ success: false, error: status >= 500 ? 'Internal Server Error' : err.message });
    });

    return app;
}

module.exports = { createApp };

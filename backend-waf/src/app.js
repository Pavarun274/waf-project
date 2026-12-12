const express = require('express');
const cors = require('cors');
const wafMiddleware = require('./middlewares/wafMiddleware');
const adminAuth = require('./middlewares/adminAuth');
const { incrementTotalRequests, getStats, getThreatDistribution, getRecentLogs } = require('./controllers/logController');

const DASHBOARD_PREFIX = '/api/dashboard';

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
    // Behind Render/Railway/nginx, set TRUST_PROXY=1 so req.ip is the real client IP.
    if (process.env.TRUST_PROXY) {
        const value = process.env.TRUST_PROXY;
        app.set('trust proxy', /^\d+$/.test(value) ? Number(value) : value);
    }

    app.use(cors(corsOptions()));
    app.use(express.json({ limit: '100kb' }));
    app.use(express.urlencoded({ extended: true, limit: '100kb' }));

    // Count traffic to the protected app (dashboard polling is not counted).
    app.use((req, res, next) => {
        if (!req.path.startsWith(DASHBOARD_PREFIX)) {
            incrementTotalRequests().catch((err) => console.error('❌ Failed to count request:', err.message));
        }
        next();
    });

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

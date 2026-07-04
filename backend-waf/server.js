require('dotenv').config();
const express = require('express');
const cors = require('cors');
const { getDB } = require('./src/config/db');
const { incrementTotalRequests, getStats, getThreatDistribution } = require('./src/controllers/logController');
const wafMiddleware = require('./src/middlewares/wafMiddleware');

const app = express();
const PORT = process.env.PORT || 5000;

// Initialize Database on startup
getDB();

app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Global middleware to count all incoming requests
app.use((req, res, next) => {
    // ไม่นับ request ที่มาจากหน้า Dashboard ที่ดึงสถิติ
    if (!req.path.startsWith('/api/stats') && !req.path.startsWith('/api/threat-distribution')) {
        incrementTotalRequests();
    }
    next();
});

// WAF Middleware (Global)
app.use(wafMiddleware);

// API Routes for Dashboard
app.get('/api/stats', getStats);
app.get('/api/threat-distribution', getThreatDistribution);

// Routes
app.get('/api/status', (req, res) => {
    res.json({ message: 'Server is running and protected by WAF.' });
});

// Test route for query params /api/test?q=SELECT
app.get('/api/test', (req, res) => {
    res.json({ message: 'Request is safe.', query: req.query });
});

// Test route for body params
app.post('/api/test', (req, res) => {
    res.json({ message: 'Request is safe.', body: req.body });
});

app.listen(PORT, () => {
    console.log(`✅ Backend WAF server running on http://localhost:${PORT}`);
});

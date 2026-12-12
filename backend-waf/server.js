require('dotenv').config({ quiet: true });
const { createApp } = require('./src/app');
const { getDB } = require('./src/config/db');
const { isConfigured: lineConfigured } = require('./src/services/lineService');
const { isDemoMode, seedDemoData } = require('./src/demo/demoMode');

const PORT = process.env.PORT || 5000;

async function main() {
    await getDB();
    console.log('✅ SQLite database ready.');

    if (isDemoMode()) {
        console.log('🎭 DEMO_MODE is on: the dashboard is public (read-only) and IPs are partly hidden.');
        const seeded = await seedDemoData();
        if (seeded) console.log(`🌱 Added ${seeded} sample attacks to the empty database.`);
    } else if (!process.env.ADMIN_API_TOKEN) {
        console.warn('⚠️  ADMIN_API_TOKEN is not set: dashboard API is open to anyone. Set it before deploying.');
    }
    if (!lineConfigured()) {
        console.warn('⚠️  LINE alerts disabled: set LINE_CHANNEL_ACCESS_TOKEN and LINE_TO to enable them.');
    }

    createApp().listen(PORT, () => {
        console.log(`✅ Backend WAF server running on http://localhost:${PORT}`);
    });
}

main().catch((err) => {
    console.error('❌ Failed to start server:', err);
    process.exit(1);
});

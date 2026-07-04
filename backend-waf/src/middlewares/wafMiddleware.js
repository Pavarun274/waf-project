const { sendLineNotify } = require('../services/lineService');
const { saveLog } = require('../controllers/logController');

const SQLI_REGEX = /(?:\b(?:SELECT|UNION|UPDATE|DELETE|INSERT|DROP)\b)|(?:\bOR\b\s+\d+=\d+)|(?:--)/i;
const XSS_REGEX = /(?:<script.*?>)|(?:javascript:)|(?:alert\s*\()/i;

const detectThreat = (data) => {
    if (typeof data === 'string') {
        if (SQLI_REGEX.test(data)) return { type: 'SQL_INJECTION', payload: data };
        if (XSS_REGEX.test(data)) return { type: 'XSS', payload: data };
    } 
    else if (typeof data === 'object' && data !== null) {
        for (let key in data) {
            const threat = detectThreat(data[key]);
            if (threat) return threat;
        }
    }
    return null;
};

const wafMiddleware = (req, res, next) => {
    const incomingData = [req.query, req.params, req.body];

    for (let data of incomingData) {
        const threat = detectThreat(data);
        
        if (threat) {
            const threatData = {
                ip_address: req.ip || req.connection.remoteAddress,
                threat_type: threat.type,
                payload: threat.payload,
                request_path: req.originalUrl,
                user_agent: req.get('User-Agent')
            };

            console.log('\n🚨 [WAF ALERT] ตรวจพบการโจมตี!');
            console.log(threatData);

            // บันทึกลงฐานข้อมูล SQLite
            saveLog(threatData);
            
            // ส่งแจ้งเตือน LINE
            sendLineNotify(threatData);

            return res.status(403).json({
                success: false,
                error: 'Forbidden',
                message: 'WAF Blocked: Malicious request detected.'
            });
        }
    }

    next();
};

module.exports = wafMiddleware;

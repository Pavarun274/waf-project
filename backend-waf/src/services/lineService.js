const axios = require('axios');

const sendLineNotify = async (threatData) => {
    const token = process.env.LINE_NOTIFY_TOKEN;
    
    if (!token || token === 'your_line_notify_token_here') {
        console.warn('⚠️ ข้ามการส่ง LINE: ไม่พบ LINE_NOTIFY_TOKEN ในไฟล์ .env');
        return;
    }

    const time = new Date().toLocaleString('th-TH', { timeZone: 'Asia/Bangkok' });
    
    const message = `
🚨 [WAF Alert] ตรวจพบการโจมตี!
⏰ เวลา: ${time}
⚠️ ประเภท: ${threatData.threat_type}
🌐 IP Address: ${threatData.ip_address}
📦 Payload: ${threatData.payload}
`.trim();

    try {
        await axios({
            method: 'post',
            url: 'https://notify-api.line.me/api/notify',
            headers: {
                'Authorization': `Bearer ${token}`,
                'Content-Type': 'application/x-www-form-urlencoded' 
            },
            data: new URLSearchParams({ message: message }).toString()
        });
        
        console.log('✅ ส่งการแจ้งเตือนไปยัง LINE สำเร็จ');
    } catch (error) {
        console.error('❌ เกิดข้อผิดพลาดในการส่ง LINE Notify:', error.message);
    }
};

module.exports = { sendLineNotify };

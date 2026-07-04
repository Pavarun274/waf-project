# 🛡️ WAF (Web Application Firewall) & Security Dashboard

โปรเจคจบ (Final Year Project) ระบบป้องกันการโจมตีเว็บแอปพลิเคชัน (Web Application Firewall) ที่พัฒนาด้วย **Node.js** พร้อมหน้าจอแสดงผลสถิติแบบ Real-time ด้วย **React**

## ✨ ความสามารถของระบบ (Features)
- **WAF Middleware (Backend):** ดักจับข้อมูลที่ส่งมาทาง `req.query`, `req.params`, และ `req.body`
- **Threat Detection:** ตรวจจับการโจมตียอดฮิตได้แก่:
  - 💉 **SQL Injection** (เช่น SELECT, UNION, OR 1=1, --)
  - 🐛 **Cross-Site Scripting (XSS)** (เช่น `<script>`, `alert()`)
- **LINE Notify Alert:** แจ้งเตือนผู้ดูแลระบบผ่านแอป LINE ทันทีเมื่อตรวจพบการโจมตี
- **Admin Dashboard (Frontend):** หน้าจอมอนิเตอร์แสดงสถิติการป้องกันแบบ Real-time สไตล์ UI ทันสมัย
- **Serverless Database:** บันทึกประวัติการโจมตีด้วย SQLite ฐานข้อมูลฝังตัวที่ไม่ต้องติดตั้งเซิร์ฟเวอร์

## 📁 โครงสร้างโปรเจค (Project Structure)
โปรเจคนี้แบ่งออกเป็น 2 ส่วนหลัก:
1. `backend-waf/` - ระบบหลังบ้าน (Node.js/Express) ทำหน้าที่เป็นตัว WAF และ API Server
2. `frontend-dashboard/` - ระบบหน้าบ้าน (React/Vite) ทำหน้าที่เป็น Dashboard แสดงผลกราฟ

## 🚀 วิธีการติดตั้งและรันโปรเจค (สำหรับทดสอบในเครื่อง)

### 1. การตั้งค่า Backend (ระบบ WAF)
```bash
cd backend-waf
npm install
```
สร้างไฟล์ `.env` ในโฟลเดอร์ `backend-waf` และใส่ Token ของ LINE Notify:
```env
LINE_NOTIFY_TOKEN=ใส่_Token_ของคุณตรงนี้
PORT=5000
```
เริ่มการทำงานของเซิร์ฟเวอร์:
```bash
node server.js
```

### 2. การตั้งค่า Frontend (หน้า Dashboard)
เปิด Terminal หน้าต่างใหม่ แล้วรันคำสั่ง:
```bash
cd frontend-dashboard
npm install
npm run dev
```

## 🎯 วิธีการทดสอบการโจมตี
เมื่อรันเซิร์ฟเวอร์ Backend แล้ว (พอร์ต 5000) สามารถจำลองการโจมตีได้โดยพิมพ์ URL ดังนี้ในเบราว์เซอร์:

- **เข้าปกติ (ผ่าน):** `http://localhost:5000/api/status`
- **ทดสอบ SQL Injection (โดนบล็อก):** `http://localhost:5000/api/status?search=SELECT * FROM users`
- **ทดสอบ XSS (โดนบล็อก):** `http://localhost:5000/api/status?name=<script>alert(1)</script>`

> เมื่อโดนบล็อก จะมีข้อความแจ้งเตือนเด้งเข้า LINE และสถิติในหน้า Dashboard จะอัปเดตอัตโนมัติ

## ☁️ การนำขึ้นเซิร์ฟเวอร์จริง (Deployment)
- **Frontend:** สามารถนำโฟลเดอร์ `frontend-dashboard` ไป Deploy บน **Vercel** หรือ **Netlify** ได้ โดยตั้งค่าตัวแปร `VITE_API_URL` ให้ชี้ไปที่ลิงก์ของ Backend
- **Backend:** สามารถนำโฟลเดอร์ `backend-waf` ไป Deploy บน **Render** หรือ **Railway** ได้ (รองรับการอ่าน/เขียนไฟล์ SQLite)

---
*พัฒนาเพื่อเป็นโปรเจคจบการศึกษา* 🎓

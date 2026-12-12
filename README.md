# 🛡️ WAF (Web Application Firewall) & Security Dashboard

โปรเจกต์ส่วนตัว (personal project) ระบบ Web Application Firewall แบบ middleware สำหรับ **Node.js / Express** ที่ตรวจจับและบล็อกคำขอที่เป็นอันตราย พร้อม Dashboard แสดงสถิติแบบ real-time ด้วย **React**

![Dashboard](docs/dashboard.png)

## ✨ ความสามารถ
- **ตรวจจับการโจมตี 3 ประเภท** ด้วยชุด rule ที่แยกเป็นข้อ ๆ (`backend-waf/src/waf/rules.js`) แต่ละ rule มี id ที่บันทึกลง log
  - 💉 **SQL Injection**: `UNION SELECT`, tautology (`' OR 'a'='a`, `OR 1=1`), comment truncation (`admin'--`), stacked query (`; DROP TABLE`), time-based (`SLEEP(5)`), การสำรวจ schema
  - 🐛 **XSS**: `<script>`, event handler (`onerror=`, `onload=`), `javascript:` URI, `data:text/html`, แท็กอันตราย (`iframe`, `object`, `embed`)
  - 📂 **Path Traversal**: `../`, `/etc/passwd`
- **Normalize ก่อนตรวจ** เพื่อกันการหลบเลี่ยง: URL decode หลายชั้น (double encoding), HTML entity decode, ตัด SQL comment (`SEL/**/ECT`), ตัด whitespace (`java\tscript:`), ไม่สนตัวพิมพ์เล็กใหญ่
- **ตรวจทุกแหล่งข้อมูล**: path, query string, body (JSON / form), ชื่อ key ของ object และ header ที่มักถูกใช้โจมตี (`User-Agent`, `Referer`, `X-Forwarded-For`, `Cookie`)
- **ลด false positive**: rule ต้องเจอรูปแบบ SQL ที่ครบ ไม่ใช่แค่คำเดียว ข้อความปกติอย่าง "Please select your size", "update my profile", "081--234" จึงผ่านได้
- **แจ้งเตือนผ่าน LINE Messaging API** (push message) พร้อม cooldown กันข้อความท่วมเวลาโดนยิงรัว ๆ
- **บันทึก log ลง SQLite** (ประเภท, rule, แหล่งที่เจอ, IP, payload)
- **Dashboard API ป้องกันด้วย token** (`ADMIN_API_TOKEN`) และจำกัด CORS ตาม origin ที่กำหนด
- **Dashboard**: จำนวนคำขอทั้งหมด, จำนวนที่บล็อก, สัดส่วนการโจมตีใน 24 ชั่วโมงล่าสุด, insight ที่คำนวณจากข้อมูลจริง และตารางคำขอที่ถูกบล็อกล่าสุด
- **มีเทสต์อัตโนมัติ** (78 เคส) และ CI บน GitHub Actions

## 📁 โครงสร้างโปรเจกต์
```
backend-waf/
  server.js                    จุดเริ่มต้น (โหลด .env, เปิด DB, listen)
  src/app.js                   สร้าง Express app (แยกไว้เพื่อให้เทสต์ได้)
  src/waf/rules.js             rule ตรวจจับทั้งหมด
  src/waf/detector.js          normalize input + รัน rule
  src/middlewares/wafMiddleware.js   middleware ที่บล็อกคำขอ
  src/middlewares/adminAuth.js       ตรวจ token ของ dashboard API
  src/controllers/logController.js   บันทึก log และ API สถิติ
  src/services/lineService.js        ส่งแจ้งเตือน LINE
  test/                        เทสต์ (node:test + supertest)
frontend-dashboard/            React + Vite + Tailwind + Recharts
```

## 🚀 วิธีรันในเครื่อง
ต้องใช้ Node.js 20 ขึ้นไป

### 1. Backend
```bash
cd backend-waf
npm install
cp .env.example .env   # แล้วแก้ค่าใน .env
npm start              # หรือ npm run dev เพื่อ auto-reload
```

### 2. Frontend
```bash
cd frontend-dashboard
npm install
cp .env.example .env   # ถ้า backend ไม่ได้อยู่ที่ http://localhost:5000
npm run dev
```
เปิด http://localhost:5173 ถ้าตั้ง `ADMIN_API_TOKEN` ไว้ หน้าเว็บจะให้กรอก token ก่อน (เก็บใน sessionStorage ของแท็บนั้นเท่านั้น ไม่ได้ฝังไว้ในโค้ด)

### 3. รันเทสต์
```bash
cd backend-waf && npm test
cd frontend-dashboard && npm run lint && npm run build
```

## ⚙️ ตัวแปร .env ของ backend
| ตัวแปร | ความหมาย |
|---|---|
| `PORT` | พอร์ตของ server (ค่าเริ่มต้น 5000) |
| `ADMIN_API_TOKEN` | token สำหรับเรียก `/api/dashboard/*` ถ้าไม่ตั้ง API จะเปิดให้ทุกคน (ใช้แค่ตอน dev) |
| `CORS_ORIGINS` | origin ที่อนุญาต คั่นด้วย comma (ค่าเริ่มต้น `http://localhost:5173`) |
| `TRUST_PROXY` | ตั้งเป็น `1` เมื่อรันหลัง reverse proxy (Render, Railway, nginx) เพื่อให้ได้ IP จริงของผู้ใช้ |
| `LINE_CHANNEL_ACCESS_TOKEN` | Channel access token ของ LINE Messaging API |
| `LINE_TO` | User ID หรือ Group ID ที่จะรับแจ้งเตือน |
| `LINE_ALERT_COOLDOWN_SEC` | เวลาขั้นต่ำระหว่างแจ้งเตือนซ้ำของ IP + ประเภทเดียวกัน (ค่าเริ่มต้น 60) |
| `DB_PATH` | ตำแหน่งไฟล์ SQLite (ค่าเริ่มต้น `backend-waf/database.sqlite`) |

### ตั้งค่า LINE Messaging API
> LINE Notify ปิดให้บริการไปแล้วเมื่อ 31 มีนาคม 2025 โปรเจกต์นี้จึงใช้ Messaging API แทน
1. สร้าง LINE Official Account และเปิดใช้ Messaging API ที่ [LINE Developers Console](https://developers.line.biz/console/)
2. แท็บ **Messaging API** → ออก **Channel access token (long-lived)** → ใส่ใน `LINE_CHANNEL_ACCESS_TOKEN`
3. แท็บ **Basic settings** → คัดลอก **Your user ID** → ใส่ใน `LINE_TO`
4. แอดบอทเป็นเพื่อนใน LINE (ไม่งั้นจะส่งข้อความไม่ได้)

## 🎯 ลองโจมตี
```bash
curl "http://localhost:5000/api/status"                                   # 200 ผ่าน
curl "http://localhost:5000/api/test?q=Please%20select%20your%20size"     # 200 ผ่าน (ข้อความปกติ)
curl "http://localhost:5000/api/test?q=1'%20OR%20'a'='a"                  # 403 SQL Injection
curl "http://localhost:5000/api/test?q=%3Cimg%20src=x%20onerror=alert(1)%3E"  # 403 XSS
curl -X POST localhost:5000/api/test -H "Content-Type: application/json" -d '{"name":"<svg/onload=alert(1)>"}'  # 403 XSS
curl -A "' UNION SELECT password FROM users--" localhost:5000/api/status  # 403 (ใน header)
```

## 🔌 API
| Method | Path | คำอธิบาย |
|---|---|---|
| GET | `/api/status` | route ตัวอย่างที่ WAF ป้องกัน |
| GET/POST | `/api/test` | route ตัวอย่างสำหรับทดสอบ query / body |
| GET | `/api/dashboard/stats?hours=24` | สถิติรวม (ต้องมี token) |
| GET | `/api/dashboard/threat-distribution?hours=24` | จำนวนการโจมตีแยกตามประเภทในช่วงเวลา |
| GET | `/api/dashboard/logs?limit=20` | log คำขอที่ถูกบล็อกล่าสุด |

## ⚠️ ข้อจำกัดที่รู้อยู่
WAF แบบ rule/regex เป็นการป้องกันแบบ blacklist ซึ่งต้องแลกกันระหว่าง false positive กับการหลบเลี่ยงเสมอ จึงควรใช้เป็น **ชั้นป้องกันเสริม** ไม่ใช่ตัวป้องกันหลัก การป้องกันจริงในแอปยังต้องใช้ parameterized query, output encoding และ Content Security Policy
- ยังมี payload ที่หลบได้ เช่น `1 or true` หรือ SQL ที่ไม่มีเครื่องหมาย quote/comment อย่าง `SELECT name FROM users` (ตั้งใจปล่อยผ่านเพื่อไม่ให้บล็อกข้อความปกติมากเกินไป)
- ข้อความปกติบางแบบอาจโดนบล็อกได้ เช่นประโยคที่มีรูป `... or 5 > 3`
- ยังไม่มี rate limiting และยังไม่รองรับ body แบบ multipart (อัปโหลดไฟล์)
- นับสถิติด้วย SQLite ไฟล์เดียว เหมาะกับ instance เดียว ไม่ได้ออกแบบสำหรับหลาย instance
- ถ้าต้องการระดับ production ควรดู [OWASP Core Rule Set](https://coreruleset.org/) ที่ใช้กับ ModSecurity / Coraza

## ☁️ Deploy
- **Backend**: Render หรือ Railway (ต้องมี disk ที่เขียนไฟล์ SQLite ได้) ตั้ง `ADMIN_API_TOKEN`, `CORS_ORIGINS` (URL ของ frontend) และ `TRUST_PROXY=1`
- **Frontend**: Vercel หรือ Netlify ตั้ง `VITE_API_URL` ให้ชี้ไปที่ URL ของ backend

# 🛡️ WAF (Web Application Firewall) & Security Dashboard

โปรเจกต์ส่วนตัว (personal project) ระบบ Web Application Firewall แบบ middleware สำหรับ **Node.js / Express** ที่ตรวจจับและบล็อกคำขอที่เป็นอันตราย พร้อม Dashboard แสดงสถิติแบบ real-time ด้วย **React**

**🔗 Live demo:** https://waf-dashboard-2fcx.onrender.com (แพลนฟรี ถ้าเว็บหลับอยู่ต้องรอโหลด ~1 นาที)

## 📦 เอาไปใช้กับโปรเจกต์ของคุณ
มี 2 แบบ เลือกตามที่ต้องการ

**แบบที่ 1: ใส่ WAF ในแอป Express ที่มีอยู่แล้ว** (npm package [`simple-express-waf`](packages/simple-express-waf))
```bash
npm install simple-express-waf
```
```js
const express = require('express');
const waf = require('simple-express-waf');

const app = express();
app.use(waf()); // วางก่อน route ทั้งหมด แค่นี้ก็กัน SQLi / XSS / Path Traversal และจำกัด 100 คำขอต่อนาทีต่อ IP

// แจ้งเตือน LINE, บันทึก log เอง, โหมดทดลองที่ไม่บล็อก ฯลฯ:
// app.use(waf({ line: { channelAccessToken, to }, onBlock: (event) => {...}, mode: 'monitor' }))
```
ตัวเลือกทั้งหมดอยู่ใน [README ของ package](packages/simple-express-waf/README.md)

**แบบที่ 2: deploy ทั้งระบบพร้อม dashboard ในคลิกเดียว** (ฟรีบน Render)

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/Pavarun274/waf-project)

กดปุ่ม → ล็อกอิน Render ด้วย GitHub → กด **Apply** (ช่อง LINE เว้นว่างได้) รอ build ~5 นาทีก็ได้เว็บเดโมของตัวเอง รายละเอียดอยู่ที่ [docs/DEPLOY.th.md](docs/DEPLOY.th.md)

![Dashboard](docs/dashboard.png)

## ✨ ความสามารถ
- **ตรวจจับการโจมตี 3 ประเภท** ด้วยชุด rule ที่แยกเป็นข้อ ๆ (`packages/simple-express-waf/lib/rules.js`) แต่ละ rule มี id ที่บันทึกลง log
  - 💉 **SQL Injection**: `UNION SELECT`, tautology (`' OR 'a'='a`, `OR 1=1`, `1 OR TRUE`), comment truncation (`admin'--`), stacked query (`; DROP TABLE`), time-based (`SLEEP(5)`), การสำรวจ schema
  - 🐛 **XSS**: `<script>`, event handler (`onerror=`, `onload=`), `javascript:` URI, `data:text/html`, แท็กอันตราย (`iframe`, `object`, `embed`)
  - 📂 **Path Traversal**: `../`, `/etc/passwd`
- **Normalize ก่อนตรวจ** เพื่อกันการหลบเลี่ยง: URL decode หลายชั้น (double encoding), HTML entity decode, ตัด SQL comment (`SEL/**/ECT`), ตัด whitespace (`java\tscript:`), ไม่สนตัวพิมพ์เล็กใหญ่
- **ตรวจทุกแหล่งข้อมูล**: path, query string, body (JSON / form / multipart), ชื่อ field และชื่อไฟล์ที่อัปโหลด, ชื่อ key ของ object และ header ที่มักถูกใช้โจมตี (`User-Agent`, `Referer`, `X-Forwarded-For`, `Cookie`)
- **ลด false positive**: rule ต้องเจอรูปแบบ SQL ที่ครบ ไม่ใช่แค่คำเดียว ข้อความปกติอย่าง "Please select your size", "update my profile", "081--234" จึงผ่านได้
- **Rate limiting ต่อ IP**: ค่าเริ่มต้น 100 คำขอต่อนาที เกินแล้วตอบ `429 Too Many Requests` พร้อม header `Retry-After` และ `RateLimit-*` บันทึกเป็นประเภท `RATE_LIMIT` บน dashboard (ครั้งเดียวต่อ IP ต่อรอบเวลา กัน log ท่วม) ไม่นับการโหลด dashboard, ไฟล์ static และ health check
- **หา IP จริงของผู้ใช้หลัง proxy ได้ถูกต้อง**: อ่านจาก header ที่ proxy ตั้งเอง (`CLIENT_IP_HEADER`) ซึ่งผู้ใช้ปลอมไม่ได้ ไม่เชื่อ `X-Forwarded-For` ที่ผู้ใช้ใส่มาเอง
- **แจ้งเตือนผ่าน LINE Messaging API** (push message) พร้อม cooldown กันข้อความท่วมเวลาโดนยิงรัว ๆ
- **บันทึก log ลง SQLite** (ประเภท, rule, แหล่งที่เจอ, IP, payload)
- **Dashboard API ป้องกันด้วย token** (`ADMIN_API_TOKEN`) และจำกัด CORS ตาม origin ที่กำหนด
- **Dashboard**: จำนวนคำขอทั้งหมด, จำนวนที่บล็อก, สัดส่วนการโจมตีใน 24 ชั่วโมงล่าสุด, insight ที่คำนวณจากข้อมูลจริง และตารางคำขอที่ถูกบล็อกล่าสุด
- **มีเทสต์อัตโนมัติ** (backend 131 เคส + package 36 เคส) และ CI บน GitHub Actions

## 📁 โครงสร้างโปรเจกต์
```
packages/simple-express-waf/   npm package: ตัว WAF ที่คนอื่นติดตั้งไปใช้ได้ (rule, detector, rate limit, LINE)
  lib/rules.js                 rule ตรวจจับทั้งหมด
  lib/detector.js              normalize input + รัน rule
  lib/waf.js                   middleware waf({...}) ที่รวมทุกอย่าง
  test/                        เทสต์ของ package
backend-waf/                   server เดโม + dashboard API (ใช้ package ข้างบน แล้วเพิ่ม SQLite log)
  server.js                    จุดเริ่มต้น (โหลด .env, เปิด DB, listen)
  src/app.js                   สร้าง Express app (แยกไว้เพื่อให้เทสต์ได้)
  src/middlewares/wafMiddleware.js   ใช้ waf() จาก package + บันทึกลง SQLite + ส่ง LINE
  src/middlewares/rateLimit.js       จำกัดจำนวนคำขอต่อ IP
  src/middlewares/adminAuth.js       ตรวจ token ของ dashboard API
  src/utils/clientIp.js              หา IP จริงของผู้ใช้ (หลัง proxy)
  src/controllers/logController.js   บันทึก log และ API สถิติ
  src/services/lineService.js        ส่งแจ้งเตือน LINE
  test/                        เทสต์ (node:test + supertest)
frontend-dashboard/            React + Vite + Tailwind + Recharts
```

## 🚀 วิธีรันในเครื่อง
ต้องใช้ Node.js 22.13 ขึ้นไป (ใช้ SQLite ที่มากับ Node ในตัว ไม่ต้องติดตั้ง native module)

### 1. Backend
```bash
cd backend-waf
npm install
cp .env.example .env   # แล้วแก้ค่าใน .env
npm start              # หรือ npm run dev เพื่อ auto-reload
```
> backend ติดตั้ง `packages/simple-express-waf` เป็นสำเนา (ตั้ง `install-links=true` ใน `backend-waf/.npmrc` เพื่อให้ deploy บน Render ได้) ถ้าแก้โค้ดใน package แล้ว ให้รัน `npm install` ใน `backend-waf` อีกครั้งเพื่อให้ backend เห็นโค้ดใหม่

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
cd packages/simple-express-waf && npm install && npm test
cd backend-waf && npm test
cd frontend-dashboard && npm run lint && npm run build
```

## ⚙️ ตัวแปร .env ของ backend
| ตัวแปร | ความหมาย |
|---|---|
| `PORT` | พอร์ตของ server (ค่าเริ่มต้น 5000) |
| `ADMIN_API_TOKEN` | token สำหรับเรียก `/api/dashboard/*` ถ้าไม่ตั้ง API จะเปิดให้ทุกคน (ใช้แค่ตอน dev) |
| `CORS_ORIGINS` | origin ที่อนุญาต คั่นด้วย comma (ค่าเริ่มต้น `http://localhost:5173`) |
| `TRUST_PROXY` | จำนวน proxy ที่เชื่อใน `X-Forwarded-For` (เช่น `1` เมื่อมี nginx ตัวเดียวข้างหน้า) |
| `CLIENT_IP_HEADER` | header ที่ proxy ตั้ง IP จริงของผู้ใช้ไว้ และผู้ใช้ปลอมไม่ได้ (บน Render ใช้ `true-client-ip`) ห้ามตั้งถ้าแอปไม่ได้อยู่หลัง proxy แบบนั้น |
| `RATE_LIMIT_MAX` | จำนวนคำขอสูงสุดต่อ IP ต่อรอบ (ค่าเริ่มต้น 100, `0` = ปิด) |
| `RATE_LIMIT_WINDOW_SEC` | ความยาวรอบเวลาเป็นวินาที (ค่าเริ่มต้น 60) |
| `LINE_CHANNEL_ACCESS_TOKEN` | Channel access token ของ LINE Messaging API |
| `LINE_TO` | User ID หรือ Group ID ที่จะรับแจ้งเตือน |
| `LINE_ALERT_COOLDOWN_SEC` | เวลาขั้นต่ำระหว่างแจ้งเตือนซ้ำของ IP + ประเภทเดียวกัน (ค่าเริ่มต้น 60) |
| `DB_PATH` | ตำแหน่งไฟล์ SQLite (ค่าเริ่มต้น `backend-waf/database.sqlite`) |
| `DEMO_MODE` | `1` = เดโมสาธารณะ: dashboard ไม่ต้องใช้ token, ซ่อน IP บางส่วน, เติมข้อมูลตัวอย่าง |
| `MAX_LOG_ROWS` | เก็บ log ไม่เกินจำนวนนี้ (0 = ไม่จำกัด) |
| `LINE_DAILY_LIMIT` | แจ้งเตือน LINE ได้ไม่เกินกี่ครั้งต่อวัน (0 = ไม่จำกัด) |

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
curl -F "id=1 or true" localhost:5000/api/test                            # 403 (ใน multipart form)
for i in $(seq 1 105); do curl -s -o /dev/null -w "%{http_code} " localhost:5000/api/status; done  # คำขอที่ 101 ขึ้นไปได้ 429
```

## 🔌 API
| Method | Path | คำอธิบาย |
|---|---|---|
| GET | `/api/status` | route ตัวอย่างที่ WAF ป้องกัน |
| GET/POST | `/api/test` | route ตัวอย่างสำหรับทดสอบ query / body |
| GET | `/api/dashboard/stats?hours=24` | สถิติรวม (ต้องมี token) |
| GET | `/api/dashboard/threat-distribution?hours=24` | จำนวนการโจมตีแยกตามประเภทในช่วงเวลา |
| GET | `/api/dashboard/logs?limit=20` | log คำขอที่ถูกบล็อกล่าสุด |
| GET | `/healthz` | health check (ไม่ผ่านการนับสถิติ) |

## ⚠️ ข้อจำกัดที่รู้อยู่
WAF แบบ rule/regex เป็นการป้องกันแบบ blacklist ซึ่งต้องแลกกันระหว่าง false positive กับการหลบเลี่ยงเสมอ จึงควรใช้เป็น **ชั้นป้องกันเสริม** ไม่ใช่ตัวป้องกันหลัก การป้องกันจริงในแอปยังต้องใช้ parameterized query, output encoding และ Content Security Policy
- ยังมี payload ที่หลบได้ เช่น SQL ที่ไม่มีเครื่องหมาย quote/comment อย่าง `SELECT name FROM users` (ตั้งใจปล่อยผ่านเพื่อไม่ให้บล็อกข้อความปกติมากเกินไป)
- ข้อความปกติบางแบบอาจโดนบล็อกได้ เช่นประโยคที่มีรูป `... or 5 > 3`
- **Rate limiting ไม่ใช่การป้องกัน DDoS** มันช่วยกับ brute-force หรือสคริปต์ที่ยิงจาก IP เดียว แต่ DDoS จริงมาจากหลายพัน IP และทำให้เครือข่ายเต็มก่อนคำขอจะถึง Node ต้องใช้บริการที่ขอบเครือข่ายอย่าง Cloudflare ช่วย
- ตัวนับ rate limit เก็บในหน่วยความจำของ process เดียว ถ้ารันหลาย instance ต้องย้ายไปเก็บที่ร่วมกันอย่าง Redis และรีเซ็ตทุกครั้งที่ server รีสตาร์ท
- body แบบ multipart: ตรวจ field ข้อความ ชื่อ field และชื่อไฟล์ แต่ไม่ตรวจเนื้อหาในไฟล์ (ไฟล์ส่วนใหญ่เป็น binary และเอกสารปกติก็มีคำอย่าง `select` ได้) ไฟล์ที่อัปโหลดถูกอ่านทิ้ง route ปลายทางได้แค่ข้อมูลไฟล์ใน `req.files` ถ้าจะรับไฟล์จริง (เช่นใช้ multer) ให้ตั้ง `multipart: false` ใน package
- body ที่เกินขนาด (field ละ 100 KB, ไฟล์ละ 5 MB) หรือรูปแบบเสียจะถูกปฏิเสธ (413 / 400) ไม่ปล่อยผ่านโดยตรวจแค่บางส่วน
- นับสถิติด้วย SQLite ไฟล์เดียว เหมาะกับ instance เดียว ไม่ได้ออกแบบสำหรับหลาย instance
- ถ้าต้องการระดับ production ควรดู [OWASP Core Rule Set](https://coreruleset.org/) ที่ใช้กับ ModSecurity / Coraza

## ☁️ Deploy (ฟรีบน Render)
กดปุ่ม **Deploy to Render** ด้านบน หรือใช้ไฟล์ `render.yaml` ผ่าน New → Blueprint ซึ่ง deploy ทั้ง WAF และ dashboard เป็น web service เดียว (backend เสิร์ฟไฟล์ที่ build จาก `frontend-dashboard/dist`) ไม่ต้องตั้ง CORS
คู่มือทีละขั้น (ภาษาไทย รวมการขอ LINE token): [docs/DEPLOY.th.md](docs/DEPLOY.th.md)

**โหมดเดโมสาธารณะ** (`DEMO_MODE=1`, เปิดไว้ใน `render.yaml`)
- เปิด dashboard ได้โดยไม่ต้องใช้ token (อ่านอย่างเดียว) และมีกล่อง **Try an attack** ให้ผู้เข้าชมลองยิง payload
- ซ่อน IP ของผู้เข้าชมบางส่วน (`203.0.x.x`) เพราะทุกคนเห็น log เดียวกัน
- ดิสก์ของแพลนฟรีเป็นแบบชั่วคราว ถ้าฐานข้อมูลว่าง (หลังรีสตาร์ท) จะเติมการโจมตีตัวอย่างให้ (IP จากช่วงสำหรับเอกสาร RFC 5737)
- `MAX_LOG_ROWS` จำกัดจำนวน log และ `LINE_DAILY_LIMIT` จำกัดแจ้งเตือนต่อวัน กันคนยิงรัว ๆ
- ห้ามเปิดโหมดนี้กับเซิร์ฟเวอร์ที่ป้องกันข้อมูลจริง

ตัวแปรเพิ่มเติม: `DEMO_MODE`, `MAX_LOG_ROWS`, `LINE_DAILY_LIMIT`, `SERVE_DASHBOARD=0` (ปิดการเสิร์ฟ dashboard), `DASHBOARD_DIR` (ตำแหน่งไฟล์ build) และมี `/healthz` สำหรับ health check (ไม่นับเป็น traffic)

**ถ้าอยากแยก frontend ไป Vercel/Netlify:** ตั้ง Root Directory เป็น `frontend-dashboard`, ตั้ง `VITE_API_URL` เป็น URL ของ backend และตั้ง `CORS_ORIGINS` ของ backend เป็น URL ของ frontend

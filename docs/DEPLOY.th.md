# 🚀 ขึ้นเว็บจริงฟรีบน Render (ทีละขั้น)

ผลลัพธ์: ได้ลิงก์แบบ `https://waf-dashboard-xxxx.onrender.com` เอาไปใส่ CV ได้เลย
ทั้ง WAF และหน้า dashboard อยู่ในเว็บเดียวกัน คนที่เปิดลิงก์จะเห็น dashboard ทันที (ไม่ต้องใส่ token) และกดปุ่ม **Try an attack** เพื่อลองยิงการโจมตีให้ WAF บล็อกได้

> **ทางลัด:** กดปุ่ม **Deploy to Render** ใน README ของ repo จะข้ามขั้นที่ 2 ข้อ 1–3 ไปเลย (Render เปิดหน้า Blueprint ของ repo นี้ให้เอง)
> ปุ่มนี้ใช้ได้กับคนอื่นเมื่อ repo เป็น **public** เท่านั้น แต่ละคนที่กดจะได้เว็บของตัวเองในบัญชี Render ของเขา ไม่กระทบเว็บของเรา

## 1. สมัคร Render (ประมาณ 3 นาที)
1. ไปที่ https://render.com กด **Get Started**
2. เลือก **GitHub** เพื่อสมัครด้วยบัญชี GitHub (Pavarun274)
3. ไม่ต้องใส่บัตรเครดิต เราใช้แพลน Free

## 2. สร้างเว็บจาก Blueprint (ประมาณ 5–10 นาที รวมเวลา build)
1. ใน Render dashboard กด **New +** → **Blueprint**
2. กด **Connect GitHub** แล้วอนุญาตให้ Render เห็น repo `waf-project` (เลือกเฉพาะ repo นี้ก็ได้)
3. เลือก repo `waf-project` → Render จะเจอไฟล์ `render.yaml` เอง
4. ตั้งชื่อ Blueprint อะไรก็ได้ เช่น `waf`
5. หน้าจะถามค่า `LINE_CHANNEL_ACCESS_TOKEN` กับ `LINE_TO`
   - ถ้ายังไม่มี ปล่อยว่างไปก่อนได้ (เว็บยังใช้ได้ แค่ไม่มีแจ้งเตือน LINE)
   - ถ้ามีแล้ว (ดูหัวข้อ LINE ด้านล่าง) ใส่ได้เลย
6. กด **Deploy Blueprint** แล้วรอจนสถานะเป็น **Live** (สีเขียว)
7. กดเข้า service `waf-dashboard` → ลิงก์อยู่ด้านบน (ลงท้าย `.onrender.com`) เปิดดูได้เลย

### ใส่/แก้ค่า LINE ทีหลัง
service `waf-dashboard` → แท็บ **Environment** → แก้ `LINE_CHANNEL_ACCESS_TOKEN` และ `LINE_TO` → **Save Changes** (Render จะ deploy ใหม่ให้เอง)

### สิ่งที่ควรรู้เรื่องแพลนฟรี
- ถ้าไม่มีคนเข้า ~15 นาที เว็บจะ "หลับ" คนแรกที่เข้าต้องรอประมาณ 1 นาที ก่อนส่งลิงก์ให้ใคร (เช่นก่อนสัมภาษณ์) ให้เปิดลิงก์เองก่อน 1 ครั้ง
- ข้อมูล log จะหายทุกครั้งที่เว็บรีสตาร์ท แต่ระบบจะเติมข้อมูลตัวอย่างให้อัตโนมัติ หน้า dashboard จึงไม่ว่าง
- โหมดเดโมซ่อน IP ของผู้เข้าชมบางส่วน (เช่น `203.0.x.x`) เพราะทุกคนเห็น log เดียวกัน
- แจ้งเตือน LINE จำกัดไว้ 10 ข้อความ/วัน และ IP+ประเภทเดิมแจ้งซ้ำได้ทุก 5 นาที เพื่อไม่ให้โควตาฟรีของ LINE หมด

## 3. ขอ LINE token สำหรับแจ้งเตือน (ประมาณ 10 นาที)
ต้องได้ 2 ค่า: `LINE_CHANNEL_ACCESS_TOKEN` และ `LINE_TO` (User ID ของเราเอง)

**3.1 สร้าง LINE Official Account**
1. ไปที่ https://manager.line.biz → **Log in with LINE account** (ใช้ LINE ส่วนตัวได้)
2. กด **Create a LINE Official Account** (สร้างบัญชี)
3. กรอกชื่อบัญชี เช่น `WAF Alert`, อีเมล, ประเภทธุรกิจเลือกอะไรก็ได้ที่ใกล้เคียง (เช่น IT / Personal) → ยืนยัน
4. แพลนเริ่มต้นเป็น **Free** อยู่แล้ว ไม่ต้องจ่าย

**3.2 เปิด Messaging API**
1. ใน LINE Official Account Manager เข้าบัญชีที่เพิ่งสร้าง → **Settings** (ตั้งค่า, มุมขวาบน)
2. เมนูซ้าย **Messaging API** → กด **Enable Messaging API**
3. ให้เลือก/สร้าง **Provider** → สร้างใหม่ ตั้งชื่ออะไรก็ได้ เช่นชื่อตัวเอง → OK (ช่อง Privacy policy ข้ามได้)

**3.3 เอา token และ User ID**
1. ไปที่ https://developers.line.biz/console/ → login ด้วย LINE เดิม
2. เลือก Provider ที่เพิ่งสร้าง → เลือก channel ชื่อ `WAF Alert`
3. แท็บ **Basic settings** → เลื่อนลงหา **Your user ID** (ขึ้นต้นด้วย `U...`) → คัดลอก → นี่คือ `LINE_TO`
4. แท็บ **Messaging API** → เลื่อนล่างสุดหา **Channel access token (long-lived)** → กด **Issue** → คัดลอก → นี่คือ `LINE_CHANNEL_ACCESS_TOKEN`
5. ในแท็บ **Messaging API** เดียวกัน มี **QR code** → สแกนด้วยมือถือแล้ว **เพิ่มเพื่อน** บอท (ถ้าไม่แอด บอทส่งข้อความหาเราไม่ได้)
6. (แนะนำ) ใน LINE Official Account Manager → **Settings → Response settings** ปิด **Auto-reply messages** จะได้ไม่มีข้อความตอบอัตโนมัติกวน

> ⚠️ token เป็นความลับ อย่าใส่ใน GitHub หรือส่งให้ใคร ใส่ใน Render (Environment) หรือไฟล์ `.env` ในเครื่องเท่านั้น

**3.4 ทดสอบ**
ใส่ 2 ค่าใน Render → รอ deploy เสร็จ → เปิดเว็บ → กดปุ่ม **SQL Injection** ในกล่อง **Try an attack** → ควรมีข้อความ 🚨 [WAF Alert] เด้งใน LINE ภายในไม่กี่วินาที
ถ้าไม่มา: service `waf-dashboard` → แท็บ **Logs** ดูบรรทัด `Failed to send LINE alert` (401 = token ผิด, 400 = `LINE_TO` ผิดหรือยังไม่ได้แอดเพื่อนบอท)

## 4. ใส่ใน CV / README
- ลิงก์เดโม: URL `.onrender.com` ของคุณ
- แก้บรรทัด `Live demo` ใน `README.md` ให้เป็นลิงก์จริง

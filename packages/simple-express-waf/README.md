# simple-express-waf

A small Web Application Firewall (WAF) middleware for **Express**. One line protects your app from:

- 💉 **SQL injection**: `' OR '1'='1`, `UNION SELECT`, `admin'--`, `; DROP TABLE`, `SLEEP(5)`…
- 🐛 **XSS**: `<script>`, `onerror=`, `javascript:` links, `<iframe>`…
- 📂 **Path traversal**: `../../etc/passwd`
- 🚦 **Too many requests** from one IP (rate limit, 429)

and can send you a **LINE** message when it blocks something.

[ภาษาไทยด้านล่าง ⬇️](#ภาษาไทย)

## Quick start

```bash
npm install simple-express-waf
```

```js
const express = require('express');
const waf = require('simple-express-waf');

const app = express();
app.use(waf()); // before your routes

app.get('/search', (req, res) => res.json({ q: req.query.q }));
app.listen(3000);
```

```bash
curl "http://localhost:3000/search?q=hello"                   # 200
curl "http://localhost:3000/search?q=1%20UNION%20SELECT%202"   # 403 Forbidden
```

That's all. `waf()` also reads JSON, form and multipart bodies for you (so you do not need
`express.json()` for the WAF to check them, but keeping it does no harm).

Needs Node.js 18+ and Express 4 or 5.

## What it checks

The URL path, the query string, the body (JSON, `application/x-www-form-urlencoded`,
`multipart/form-data` fields), uploaded file names, object keys, and these headers:
`User-Agent`, `Referer`, `X-Forwarded-For`, `X-Forwarded-Host`, `Cookie`.

Before checking, it undoes common tricks: URL encoding (also double), HTML entities,
SQL comments inside words (`SEL/**/ECT`), extra whitespace and upper/lower case.
Rules need a real attack pattern, not one word, so text like "Please select your size"
or "update my profile" passes.

## Options

```js
app.use(waf({
    mode: 'block',                 // 'monitor' = report only, block nothing (try it first on a live app)
    rateLimit: { max: 100, windowSec: 60 },   // per IP; false = off
    line: {                        // optional LINE alerts (Messaging API)
        channelAccessToken: process.env.LINE_CHANNEL_ACCESS_TOKEN,
        to: process.env.LINE_TO,   // your user ID or a group ID
        cooldownSec: 60,           // at most one alert per IP + attack type per minute
        dailyLimit: 0,             // e.g. 10 to protect the free message quota; 0 = no limit
    },
    onBlock: (event, req) => {     // save to your database, send to Slack, ...
        console.log(event.type, event.ip, event.payload);
    },
    log: true,                     // one console line per block; false = quiet; or your own function
    clientIpHeader: undefined,     // e.g. 'true-client-ip' or 'cf-connecting-ip' behind Cloudflare / Render
    parseBody: true,               // false if you want to parse bodies yourself (put your parsers BEFORE waf())
    bodyLimit: '100kb',
    multipart: true,               // false if you use multer etc. (waf reads and drops the uploaded files)
    skip: (req) => false,          // true = this request skips the WAF
    blockResponse: (req, res, event) => res.status(403).json({ error: 'Forbidden' }),
}));
```

| Option | Default | What it does |
|---|---|---|
| `mode` | `'block'` | `'monitor'` lets every request through but still logs and calls `onBlock` / LINE |
| `rateLimit` | `{ max: 100, windowSec: 60 }` | Requests per IP per window. Over it: `429` with `Retry-After`. `false` turns it off |
| `line` | off | `{ channelAccessToken, to, cooldownSec, dailyLimit, timeZone, formatMessage }` |
| `onBlock` | none | `(event, req) => {}`, may be async. Errors are printed, never shown to the visitor |
| `log` | `true` | Print one line per blocked request |
| `clientIpHeader` | none | Header your proxy sets with the visitor's IP. **Only** set it behind a proxy that always sets it, or visitors can fake their IP |
| `parseBody` | `true` | Parse JSON / form / multipart bodies so they can be checked. Skipped if `req.body` is already set |
| `bodyLimit` | `'100kb'` | Larger JSON / form bodies get `413` |
| `multipart` | `true` | Limits object for multipart, or `false` to leave uploads to your app |
| `inspectHeaders` | see above | Which headers to check |
| `skip` | none | `(req) => true` to skip the WAF for that request |
| `blockResponse` | 403 JSON | Your own reply for blocked requests |

The `event` passed to `onBlock`, `log` and LINE:

```js
{
  type: 'SQL_INJECTION',      // or 'XSS', 'PATH_TRAVERSAL', 'RATE_LIMIT'
  ruleId: 'sqli-union-select',
  source: 'query',            // path, query, body, files, header:user-agent, rate
  payload: "1 UNION SELECT 2",
  ip: '203.0.113.5',
  method: 'GET',
  path: '/search?q=1%20UNION%20SELECT%202',
  userAgent: 'curl/8.5.0',
  blocked: true,              // false in monitor mode
  time: Date,
}
```

### LINE alerts

LINE Notify was shut down in March 2025, so this uses the **LINE Messaging API**:

1. Create a LINE Official Account and enable the Messaging API at <https://developers.line.biz/console/>.
2. In the channel's **Messaging API** tab, issue a **channel access token (long-lived)**.
3. In the **Basic settings** tab, copy **Your user ID** (starts with `U`). Add the bot as a friend.
4. Pass both to `line: { channelAccessToken, to }`, ideally from environment variables, never in your code.

### Behind a proxy (Render, Heroku, nginx, Cloudflare)

Without help every visitor looks like the proxy's IP, so the rate limit would be shared by
everyone. Either set Express's `app.set('trust proxy', 1)` (one proxy in front), or use
`clientIpHeader` with a header the proxy sets itself (`true-client-ip` on Render).

## Other exports

```js
const { inspect, rules, createRateLimiter, createLineNotifier } = require('simple-express-waf');

inspect("1' OR '1'='1");   // { type: 'SQL_INJECTION', ruleId: 'sqli-quote-tautology', payload: ... }
inspect('hello');          // null
```

TypeScript types are included.

## Limits (please read)

This is a regex-based WAF for learning and for small projects. It is a useful extra layer, **not**
a replacement for writing safe code:

- Always use parameterized queries / an ORM and escape output. A determined attacker can find
  payloads that no list of patterns catches.
- It can block legitimate text that looks like code (for example a forum post about SQL).
  Use `mode: 'monitor'` first, `skip` for such routes, and watch the log.
- Rate-limit counters live in memory: with several servers each counts on its own, and it is
  not DDoS protection (use Cloudflare or similar for that).
- Uploaded file contents are not scanned, and other body types (XML, plain text) are not parsed.

## Full project with dashboard

This package comes from [waf-project](https://github.com/Pavarun274/waf-project), which also has a
React dashboard (stats, recent attacks, "try an attack" panel) you can deploy to Render in one click.

---

## ภาษาไทย

middleware WAF สำหรับ Express ใส่บรรทัดเดียวก็กัน SQL Injection, XSS, Path Traversal และจำกัดจำนวนคำขอต่อ IP ได้ พร้อมแจ้งเตือนเข้า LINE

```bash
npm install simple-express-waf
```

```js
const express = require('express');
const waf = require('simple-express-waf');

const app = express();
app.use(waf({
    // ไม่บังคับ: แจ้งเตือน LINE (ใช้ LINE Messaging API)
    line: { channelAccessToken: process.env.LINE_CHANNEL_ACCESS_TOKEN, to: process.env.LINE_TO },
}));
// ...route ของคุณต่อจากนี้
```

- วาง `app.use(waf())` **ก่อน** route ทั้งหมด
- ลองเปิดเว็บจริงด้วย `mode: 'monitor'` ก่อน (บันทึกอย่างเดียว ไม่บล็อก) แล้วค่อยเปลี่ยนเป็น `'block'`
- อยากเก็บ log ลงฐานข้อมูลของตัวเอง ใช้ `onBlock: (event) => { ... }`
- ถ้าเว็บอยู่หลัง proxy (เช่น Render) ตั้ง `clientIpHeader: 'true-client-ip'` ไม่งั้นทุกคนจะได้ IP เดียวกันและโดน rate limit รวมกัน
- WAF นี้เป็นชั้นป้องกันเสริม ยังต้องใช้ parameterized query และ escape output ตามปกติ

ตัวเลือกทั้งหมดอยู่ในตาราง [Options](#options) ด้านบน

## License

MIT

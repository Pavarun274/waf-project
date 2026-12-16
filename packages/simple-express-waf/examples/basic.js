// The smallest app protected by the WAF.
//   node examples/basic.js
//   curl "http://localhost:3000/search?q=hello"                  -> 200
//   curl "http://localhost:3000/search?q=1%20UNION%20SELECT%202"  -> 403
const express = require('express');
const waf = require('..'); // in your own app: require('simple-express-waf')

const app = express();

app.use(waf({
    rateLimit: { max: 100, windowSec: 60 },
    // LINE alerts are optional: set both variables to turn them on.
    line: process.env.LINE_CHANNEL_ACCESS_TOKEN
        ? { channelAccessToken: process.env.LINE_CHANNEL_ACCESS_TOKEN, to: process.env.LINE_TO }
        : undefined,
    onBlock: (event) => {
        // Save it wherever you like: a database, a file, your own logger...
    },
}));

app.get('/search', (req, res) => res.json({ results: [], q: req.query.q }));
app.post('/comments', (req, res) => res.json({ saved: req.body }));

app.listen(3000, () => console.log('http://localhost:3000'));

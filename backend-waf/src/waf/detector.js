// The detector lives in the simple-express-waf package (packages/simple-express-waf/lib/detector.js).
const { normalize, inspectString, inspectValue } = require('simple-express-waf');

module.exports = { normalize, inspectString, inspectValue };

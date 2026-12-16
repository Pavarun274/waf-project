// The rules live in the simple-express-waf package (packages/simple-express-waf/lib/rules.js),
// so this server and anyone who installs the package use the same ones.
const { rules, SQL_INJECTION, XSS, PATH_TRAVERSAL } = require('simple-express-waf');

module.exports = { rules, SQL_INJECTION, XSS, PATH_TRAVERSAL };

// Multipart (form upload) parsing, from the simple-express-waf package
// (packages/simple-express-waf/lib/multipartBody.js): fields go to req.body,
// file metadata to req.files, so the WAF can scan them.
const { createMultipartParser } = require('simple-express-waf');

module.exports = createMultipartParser();

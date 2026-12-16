const busboy = require('busboy');

// Parses multipart/form-data bodies (HTML forms with file uploads) so the WAF can scan them.
// express.json() and express.urlencoded() skip this content type, so without this a payload
// sent as a form field would reach the app unscanned.
//
// - Text fields go to req.body, like urlencoded forms (a repeated name becomes an array).
// - Uploaded files are read and discarded; only their metadata is kept in req.files
//   ({ fieldname, filename, mimeType, size }), so the WAF can scan field names and filenames.
//   File contents are not scanned: uploads are often binary, and documents legitimately
//   contain words like "select" or "<script>".
// - A body the WAF cannot fully read (over a limit, or malformed) is rejected, never passed
//   on half-scanned.
//
// Because the file contents are discarded, an app that needs the uploaded files themselves
// (e.g. with multer) should turn this off with `multipart: false`.

const DEFAULT_LIMITS = {
    fieldNameSize: 200,
    fieldSize: 100 * 1024, // same as the JSON / urlencoded limit
    fields: 200,
    files: 10,
    fileSize: 5 * 1024 * 1024,
    parts: 210,
    headerPairs: 200,
};

function httpError(status, message) {
    const err = new Error(message);
    err.status = status;
    err.expose = true;
    return err;
}

/** @param {Partial<typeof DEFAULT_LIMITS>} limits */
function createMultipartParser(limits = {}) {
    const LIMITS = { ...DEFAULT_LIMITS, ...limits };

    return function multipartBody(req, res, next) {
        if (!req.is('multipart/form-data')) return next();

        let parser;
        try {
            // preservePath: scan the filename as sent ("../../x"), not just its last segment.
            parser = busboy({ headers: req.headers, limits: LIMITS, preservePath: true });
        } catch {
            // e.g. no boundary in the Content-Type header
            return next(httpError(400, 'Malformed multipart body'));
        }

        const fields = new Map();
        const files = [];
        let finished = false;

        const finish = (err) => {
            if (finished) return;
            finished = true;
            if (err) {
                // Stop reading what is left, so the connection can be answered at once.
                req.unpipe(parser);
                req.resume();
                return next(err);
            }
            // Object.fromEntries keeps a field named "__proto__" as a normal (scanned) key.
            req.body = Object.fromEntries(fields);
            req.files = files;
            next();
        };

        const tooLarge = () => finish(httpError(413, 'Multipart body exceeds the allowed limits'));

        parser.on('field', (name, value, info) => {
            if (info.nameTruncated || info.valueTruncated) return tooLarge();
            if (!fields.has(name)) fields.set(name, value);
            else {
                const prev = fields.get(name);
                fields.set(name, Array.isArray(prev) ? [...prev, value] : [prev, value]);
            }
        });

        parser.on('file', (name, stream, info) => {
            const file = { fieldname: name, filename: info.filename ?? '', mimeType: info.mimeType, size: 0 };
            files.push(file);
            stream.on('data', (chunk) => {
                file.size += chunk.length;
            });
            stream.on('limit', tooLarge);
        });

        parser.on('partsLimit', tooLarge);
        parser.on('filesLimit', tooLarge);
        parser.on('fieldsLimit', tooLarge);
        parser.on('error', () => finish(httpError(400, 'Malformed multipart body')));
        parser.on('close', () => finish());

        req.pipe(parser);
    };
}

module.exports = { createMultipartParser, DEFAULT_LIMITS };

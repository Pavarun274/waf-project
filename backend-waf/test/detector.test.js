const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const { inspectString, inspectValue } = require('../src/waf/detector');

const attacks = {
    SQL_INJECTION: [
        'SELECT * FROM users',
        "1' UNION SELECT username, password FROM users--",
        '1 UNION/**/SELECT 1,2,3',
        'SEL/**/ECT * FR/**/OM users',
        "' OR 'a'='a",
        "admin' OR 1=1 --",
        '1 OR 1=1',
        '1 OR 2>1',
        "1' AND '1'='1",
        "admin'--",
        "1'#",
        "1; DROP TABLE users",
        'DROP TABLE users',
        "1' AND SLEEP(5)--",
        "1'; WAITFOR DELAY '0:0:5'--",
        'select table_name from information_schema.tables',
        "INSERT INTO users (name) VALUES ('x')",
        'DELETE FROM users',
        "UPDATE users SET role='admin'",
        '%27%20OR%20%271%27%3D%271', // URL-encoded
        '%2527%2520OR%25201%253D1', // double URL-encoded
        // boolean literal tautologies
        '1 or true',
        'id=1 OR TRUE',
        "' or true--",
        "admin' OR TRUE#",
        '1) or (true)--',
        '1||true',
        '1 AND NOT FALSE',
        '1/**/or/**/true',
        '1%20OR%20TRUE',
        '1 or true=true',
    ],
    XSS: [
        '<script>alert(1)</script>',
        '<SCRIPT SRC=//evil.example/x.js></SCRIPT>',
        '<img src=x onerror=alert(1)>',
        '<svg/onload=prompt(1)>',
        '<body onload=alert(1)>',
        '<a href="javascript:alert(1)">x</a>',
        'java\tscript:alert(1)',
        '<iframe src="data:text/html;base64,PHNjcmlwdD4=">',
        '&lt;script&gt;alert(1)&lt;/script&gt;', // HTML entities
        '%3Cscript%3Ealert(1)%3C%2Fscript%3E', // URL-encoded
        '<details open ontoggle=alert(1)>',
    ],
    PATH_TRAVERSAL: [
        '../../etc/passwd',
        '..\\..\\windows\\win.ini',
        '%2e%2e%2f%2e%2e%2fetc%2fpasswd',
        '/etc/passwd',
    ],
};

const benign = [
    'Please select your size',
    'update my profile',
    'I will drop by later',
    'Delete my account please',
    '081--234-5678',
    'He said "hi" -- then left',
    "It's a nice day, isn't it?",
    "Rock 'n' roll",
    'C# and C++ developer',
    'Union Station, New York',
    'Insert coin to continue',
    'a < b and c > d',
    'email@example.com',
    'สวัสดีครับ ขอสอบถามราคาสินค้า',
    'price: 100-200 baht',
    '1 + 1 = 2',
    'Order #1234',
    'https://example.com/path?x=1',
    'I scored 5 or more',
    'true or false question',
    'Is it true or false?',
    'Answer true or false',
    'Choose 2 or 3 apples',
    '1 or true friends',
];

describe('detector: attacks are detected', () => {
    for (const [type, payloads] of Object.entries(attacks)) {
        for (const payload of payloads) {
            test(`${type}: ${payload}`, () => {
                const result = inspectString(payload);
                assert.ok(result, `expected ${type} to be detected`);
                assert.equal(result.type, type);
                assert.equal(result.payload, payload);
            });
        }
    }
});

describe('detector: ordinary input is allowed (no false positives)', () => {
    for (const text of benign) {
        test(text, () => {
            assert.equal(inspectString(text), null);
        });
    }
});

describe('detector: nested data', () => {
    test('finds payloads deep inside objects and arrays', () => {
        const result = inspectValue({ user: { tags: ['ok', '<script>alert(1)</script>'] } });
        assert.equal(result?.type, 'XSS');
    });

    test('inspects object keys', () => {
        const result = inspectValue({ "name' OR '1'='1": 'x' });
        assert.equal(result?.type, 'SQL_INJECTION');
    });

    test('ignores numbers, booleans, null', () => {
        assert.equal(inspectValue({ a: 1, b: true, c: null, d: [1, 2] }), null);
    });

    test('stops at a maximum depth instead of recursing forever', () => {
        let deep = '<script>';
        for (let i = 0; i < 50; i++) deep = { x: deep };
        assert.equal(inspectValue(deep), null);
    });

    test('handles malformed percent-encoding without throwing', () => {
        assert.equal(inspectString('100% sure %E0%A4%A'), null);
    });
});

describe('detector: performance (ReDoS safety)', () => {
    test('large inputs are scanned quickly', () => {
        const inputs = ['a'.repeat(100_000), `1${' or'.repeat(30_000)}`, `<a${' x'.repeat(50_000)}`, `select ${'a '.repeat(50_000)}`, `'${' '.repeat(100_000)}`];
        for (const input of inputs) {
            const start = process.hrtime.bigint();
            inspectString(input);
            const ms = Number(process.hrtime.bigint() - start) / 1e6;
            assert.ok(ms < 500, `took ${ms.toFixed(0)}ms`);
        }
    });
});

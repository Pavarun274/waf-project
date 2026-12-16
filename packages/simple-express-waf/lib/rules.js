// Detection rules. Each rule targets one attack pattern and is written to
// avoid matching ordinary text (e.g. "please select your size").
// All patterns run against normalized (decoded + lowercased) input variants
// (see detector.js); a rule may opt in to extra variants via `extraVariants`.
// and none use nested quantifiers, to stay safe from ReDoS.

const SQL_INJECTION = 'SQL_INJECTION';
const XSS = 'XSS';
const PATH_TRAVERSAL = 'PATH_TRAVERSAL';

const rules = [
    // --- SQL Injection ---
    { id: 'sqli-union-select', type: SQL_INJECTION, pattern: /\bunion\b[\s(]+(?:all\s+|distinct\s+)?select\b/ },
    { id: 'sqli-select-star', type: SQL_INJECTION, pattern: /\bselect\s*\*\s*from\b/ },
    { id: 'sqli-select-from-clause', type: SQL_INJECTION, pattern: /\bselect\b[^;]{1,100}?\bfrom\s+[\w.`"[\]]+\s*(?:;|--|#|\bwhere\b|\blimit\b|\border\s+by\b|\bjoin\b|\bunion\b)/ },
    { id: 'sqli-quote-tautology', type: SQL_INJECTION, pattern: /['"`)]\s*(?:or|and|\|\||&&)\s*[('"`]?[\w-]*['"`]?\s*(?:=|<|>|!=|<>|\blike\b|\bis\b)/ },
    // 1 or true  /  ' or true--  /  1 || not false  (boolean literal instead of a comparison).
    // Needs a digit, quote or ")" before the operator and the end of the value, a comment or more SQL
    // after the literal, so ordinary text like "true or false question" is not matched.
    { id: 'sqli-boolean-tautology', type: SQL_INJECTION, pattern: /[\d'"`)]\s*(?:\b(?:or|and|xor)\b|\|\||&&)\s*(?:not\s+)?\(?\s*(?:true|false)\s*\)?\s*(?:$|--|#|;|\/\*|=|\b(?:and|or|limit|order|group|union)\b)/ },
    { id: 'sqli-numeric-tautology', type: SQL_INJECTION, pattern: /\b(?:or|and)\s+\(?\d+\s*(?:=|<=|>=|<>|!=|<|>)\s*\d+/ },
    // admin'--  /  1'#  (comment used to cut off the rest of the query)
    { id: 'sqli-quote-comment', type: SQL_INJECTION, pattern: /['"`]\s*(?:--|#)[\s-]*$|['"`]\s*\/\*/ },
    { id: 'sqli-stacked-query', type: SQL_INJECTION, pattern: /;\s*(?:drop|delete|insert|update|alter|create|truncate|exec|shutdown)\b/ },
    { id: 'sqli-drop', type: SQL_INJECTION, pattern: /\bdrop\s+(?:table|database|schema)\b/ },
    { id: 'sqli-insert-into', type: SQL_INJECTION, pattern: /\binsert\s+into\s+[\w.`"[\]]+[^;]{0,200}?\bvalues\s*\(/ },
    { id: 'sqli-delete-from', type: SQL_INJECTION, pattern: /\bdelete\s+from\s+[\w.`"[\]]+/ },
    { id: 'sqli-update-set', type: SQL_INJECTION, pattern: /\bupdate\s+[\w.`"[\]]+\s+set\s+[\w.`"[\]]+\s*=/ },
    { id: 'sqli-time-based', type: SQL_INJECTION, pattern: /\b(?:sleep|benchmark|pg_sleep)\s*\(\s*\d|\bwaitfor\s+delay\s+'/ },
    { id: 'sqli-schema-probe', type: SQL_INJECTION, pattern: /\binformation_schema\b|\bsqlite_master\b|\bpg_catalog\b/ },

    // --- Cross-Site Scripting ---
    { id: 'xss-script-tag', type: XSS, pattern: /<\s*\/?\s*script\b/ },
    { id: 'xss-event-handler', type: XSS, pattern: /<[a-z][^>]*[\s/"'`]on[a-z]+\s*=/ },
    { id: 'xss-js-uri', type: XSS, pattern: /\b(?:javascript|vbscript)\s*:/, extraVariants: ['compact'] },
    { id: 'xss-data-html-uri', type: XSS, pattern: /\bdata\s*:\s*text\/html/ },
    { id: 'xss-dangerous-tag', type: XSS, pattern: /<\s*(?:iframe|object|embed|base|meta|form)\b/ },
    { id: 'xss-srcdoc', type: XSS, pattern: /\bsrcdoc\s*=/ },

    // --- Path Traversal ---
    { id: 'path-traversal', type: PATH_TRAVERSAL, pattern: /(?:^|[\\/])\.\.(?:[\\/]|$)/ },
    { id: 'path-sensitive-file', type: PATH_TRAVERSAL, pattern: /\/etc\/(?:passwd|shadow)\b|\bwin\.ini\b|\bboot\.ini\b/ },
];

module.exports = { rules, SQL_INJECTION, XSS, PATH_TRAVERSAL };

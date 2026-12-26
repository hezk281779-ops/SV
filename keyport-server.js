#!/usr/bin/env node
/**
 * 澜钥 KEYPORT · 卡密后端（零依赖 Node.js）
 * 启动：node keyport-server.js
 * 环境变量：
 *   PORT      监听端口，默认 8788
 *   ORIGIN    允许的前端来源，多个用逗号分隔；默认 *（反射请求来源）
 *   DATA      数据文件路径，默认 ./data/license.json
 *   ADMIN_PWD 管理员密码，首次启动写入，默认 52049577889911
 */
'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = +(process.env.PORT || 8788);
const ORIGINS = (process.env.ORIGIN || '*').split(',').map(s => s.trim()).filter(Boolean);
const DATA = process.env.DATA || path.join(__dirname, 'data', 'license.json');
const ADMIN_PWD = process.env.ADMIN_PWD || '52049577889911';
const DAY = 86400, KB = 'kp_control', KC = 'kp_access';

/* ---------- 存储 ---------- */
const empty = () => ({ password: null, salt: null, seq: 2000, keys: {}, sessions: {}, events: [] });
let db;
function load() {
  try { db = JSON.parse(fs.readFileSync(DATA, 'utf8')); }
  catch (e) { db = empty(); }
  for (const k of Object.keys(empty())) if (db[k] === undefined) db[k] = empty()[k];
  if (!db.password) {
    db.salt = crypto.randomBytes(16).toString('hex');
    db.password = hashPwd(ADMIN_PWD, db.salt);
    save();
    console.log('已初始化管理员密码');
  }
}
let saveTimer = null;
function save() {
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    fs.mkdirSync(path.dirname(DATA), { recursive: true });
    const tmp = DATA + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(db));
    fs.renameSync(tmp, DATA);
  }, 60);
}
function hashPwd(pwd, salt) {
  return crypto.scryptSync(String(pwd), Buffer.from(salt, 'hex'), 32).toString('hex');
}
function now() { return Math.floor(Date.now() / 1000); }
function token() { return crypto.randomBytes(24).toString('base64url'); }
function digest(text) { return crypto.createHash('sha256').update('kp1:' + text).digest('hex'); }

/* ---------- 卡密 ---------- */
const TERMS = { week: 7, month: 30, quarter: 90, year: 365, forever: 0 };
const ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
function makeKey() {
  let s = '';
  const buf = crypto.randomBytes(16);
  for (let i = 0; i < 16; i++) s += ALPHABET[buf[i] % ALPHABET.length];
  return s.match(/.{4}/g).join('-');
}
function normalize(raw) { return String(raw || '').toUpperCase().replace(/[^A-Z0-9]/g, ''); }

/* ---------- 限流 ---------- */
const hits = new Map();
function limited(id, max, period) {
  const t = now();
  const h = hits.get(id);
  if (!h || h.until <= t) { hits.set(id, { n: 1, until: t + period }); return false; }
  h.n++;
  return h.n > max;
}
setInterval(() => { const t = now(); for (const [k, v] of hits) if (v.until <= t) hits.delete(k); }, 60000).unref();

/* ---------- 响应 ---------- */
function json(res, code, body, extra) {
  const head = Object.assign({
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff'
  }, extra || {});
  res.writeHead(code, head);
  res.end(JSON.stringify(body));
}
function cookie(res, name, value, maxAge, pathname) {
  const parts = [`${name}=${value}`, 'Path=' + (pathname || '/'), 'HttpOnly', 'SameSite=Strict'];
  parts.push('Max-Age=' + maxAge);
  if (process.env.SECURE === '1') parts.push('Secure');
  res.setHeader('Set-Cookie', parts.join('; '));
}
function readCookie(req, name) {
  const raw = req.headers.cookie || '';
  const m = raw.match(new RegExp('(?:^|; )' + name + '=([^;]+)'));
  return m ? m[1] : '';
}
function body(req) {
  return new Promise((resolve, reject) => {
    let n = 0, buf = '';
    req.on('data', c => { n += c.length; if (n > 8192) { reject(new Error('too large')); req.destroy(); } else buf += c; });
    req.on('end', () => { try { resolve(buf ? JSON.parse(buf) : {}); } catch (e) { reject(e); } });
    req.on('error', reject);
  });
}
function cors(req, res) {
  const o = req.headers.origin;
  if (!o) return;
  const allow = ORIGINS.includes('*') || ORIGINS.includes(o);
  if (!allow) return false;
  res.setHeader('Access-Control-Allow-Origin', o);
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  res.setHeader('Vary', 'Origin');
  return true;
}

/* ---------- 会话 ---------- */
function issueSession(keyHash, days) {
  const t = token();
  const end = Math.min(now() + 24 * 3600, dawdle());
  db.sessions[t] = { keyHash, end };
  save();
  return t;
  function dawdle() { const k = db.keys[keyHash]; return k && k.expires ? k.expires : now() + 86400; }
}
function authKey(hash) {
  const k = db.keys[hash];
  if (!k) return null;
  if (k.expires && k.expires < now()) return null;
  return k;
}
function profile(k) {
  return {
    number: String(k.id).padStart(6, '0'),
    term: k.term,
    activated: k.activated,
    expires: k.expires,
    now: now()
  };
}

/* ---------- 用户接口 ---------- */
async function userApi(req, res, url, ip) {
  const p = url.pathname;
  if (req.method !== 'POST') return json(res, 405, { error: '不支持该请求' });
  let data;
  try { data = await body(req); } catch { return json(res, 400, { error: '请求格式有误' }); }

  if (p === '/api/verify') {
    if (limited('v:' + ip, 12, 60)) return json(res, 429, { error: '请求过于频繁，请稍后再试' });
    // 客户端传的是卡密的 SHA-256（哈希），明文卡密不上网
    let hash;
    if (data.h) {
      hash = String(data.h).toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(hash)) return json(res, 400, { error: '请求格式有误' });
    } else {
      const key = normalize(data.key);
      if (key.length !== 16) return json(res, 400, { error: '请输入完整的 16 位卡密' });
      hash = digest(key);
    }
    let k = db.keys[hash];
    if (!k || k.disabled) return json(res, 401, { error: '卡密无效或已过期' });
    const dev = String(data.device || '').slice(0, 64);
    if (k.device && dev && k.device !== dev) return json(res, 401, { error: '该卡密已绑定其他设备' });
    if (!k.activated) {
      k.activated = now();
      k.expires = k.term === 'forever' ? 0 : k.activated + TERMS[k.term] * DAY;
    }
    if (k.expires && k.expires < now()) return json(res, 401, { error: '卡密已过期' });
    if (dev && !k.device) k.device = dev;
    k.lastSeen = now();
    k.uses = (k.uses || 0) + 1;
    const t = issueSession(hash, 1);
    save();
    logEvent('验证', k);
    cookie(res, KC, t, 86400);
    const out = profile(k); out.sessionEnd = now() + 86400; out.token = t;
    return json(res, 200, out);
  }

  if (p === '/api/session' || p === '/api/logout') {
    const t = String(data.token || '') || readCookie(req, KC);
    const s = t && db.sessions[t];
    const k = s && db.sessions[t].end > now() ? authKey(s.keyHash) : null;
    if (p === '/api/logout') { if (t) { delete db.sessions[t]; save(); } cookie(res, KC, '', 0); return json(res, 200, true); }
    if (!k) return json(res, 401, { error: '授权已失效，请重新验证' });
    const out = profile(k); out.sessionEnd = s.end;
    return json(res, 200, out);
  }
  return json(res, 404, { error: '接口不存在' });
}

/* ---------- 管理接口 ---------- */
function logEvent(kind, k) {
  db.events.unshift({ kind, at: now(), target: '#' + String(k.id).padStart(6, '0') });
  db.events = db.events.slice(0, 200);
}
async function adminApi(req, res, url) {
  const p = url.pathname;
  if (p === '/admin/api/login') {
    if (req.method !== 'POST') return json(res, 405, { error: '不支持该请求' });
    if (limited('admin', 8, 300)) return json(res, 429, { error: '尝试过于频繁，请五分钟后再试' });
    const data = await body(req).catch(() => ({}));
    if (hashPwd(data.password || '', db.salt) !== db.password) return json(res, 401, { error: '管理员密码不正确' });
    const t = token();
    db.sessions['admin:' + t] = { admin: true, end: now() + 28800 };
    save();
    cookie(res, KB, t, 28800, '/admin/');
    return json(res, 200, { ok: true });
  }
  const t = readCookie(req, KB);
  const s = t && db.sessions['admin:' + t];
  if (!s || s.end <= now()) return json(res, 401, { error: '请先登录' });

  if (p === '/admin/api/info') return json(res, 200, { now: now(), count: Object.keys(db.keys).length });
  if (p === '/admin/api/logout') { delete db.sessions['admin:' + t]; save(); cookie(res, KB, '', 0, '/admin/'); return json(res, 200, true); }
  if (p === '/admin/api/list') {
    const list = Object.entries(db.keys).map(([h, k]) => ({
      id: k.id, number: String(k.id).padStart(6, '0'), prefix: k.prefix, tail: k.tail,
      term: k.term, created: k.created, activated: k.activated || 0, expires: k.expires || 0,
      disabled: !!k.disabled, device: k.device || '', uses: k.uses || 0
    })).sort((a, b) => b.id - a.id);
    return json(res, 200, { total: list.length, cards: list.slice(0, 300), now: now() });
  }
  if (p === '/admin/api/issue') {
    const data = await body(req).catch(() => ({}));
    const term = TERMS[data.term] === undefined ? 'month' : data.term;
    const n = Math.max(1, Math.min(50, +(data.count || 1)));
    const out = [];
    for (let i = 0; i < n; i++) {
      const raw = makeKey();
      const hash = digest(normalize(raw));
      const id = ++db.seq;
      db.keys[hash] = {
        id, prefix: '', tail: raw.slice(-4), term, created: now(),
        activated: 0, expires: 0, disabled: false, device: '', uses: 0
      };
      out.push(raw);
      logEvent('发卡', db.keys[hash]);
    }
    save();
    return json(res, 201, { keys: out });
  }
  if (p === '/admin/api/delete') {
    const data = await body(req).catch(() => ({}));
    for (const [h, k] of Object.entries(db.keys)) if (k.id === +data.id) { delete db.keys[h]; break; }
    save();
    return json(res, 200, true);
  }
  if (p === '/admin/api/toggle') {
    const data = await body(req).catch(() => ({}));
    for (const k of Object.values(db.keys)) if (k.id === +data.id) { k.disabled = !k.disabled; break; }
    save();
    return json(res, 200, true);
  }
  if (p === '/admin/api/events') return json(res, 200, db.events.slice(0, 60));
  return json(res, 404, { error: '接口不存在' });
}

/* ---------- 静态 ---------- */
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.webp': 'image/webp', '.ico': 'image/x-icon', '.exe': 'application/octet-stream', '.mp4': 'video/mp4', '.txt': 'text/plain; charset=utf-8', '.json': 'application/json' };
function serveDir(res, root, rel) {
  let p = decodeURIComponent(rel.split('?')[0]);
  if (p.endsWith('/')) p += 'index.html';
  const file = path.join(root, p);
  if (!file.startsWith(root)) return json(res, 403, { error: '禁止访问' });
  fs.readFile(file, (e, buf) => {
    if (e) return json(res, 404, { error: '文件不存在' });
    const ct = MIME[path.extname(file).toLowerCase()] || 'application/octet-stream';
    const head = { 'Content-Type': ct, 'X-Content-Type-Options': 'nosniff' };
    if (/\.(exe|apk|zip)$/i.test(file)) head['Content-Disposition'] = 'attachment; filename="' + path.basename(file) + '"';
    else head['Cache-Control'] = 'public, max-age=60';
    res.writeHead(200, head);
    res.end(buf);
  });
}

/* ---------- 主服务 ---------- */
function start() {
  load();
  const CLIENT_DIR = path.join(__dirname, '..', 'site', 'client');
  const ADMIN_DIR = path.join(__dirname, '..', 'site', 'admin');

  const app = http.createServer(async (req, res) => {
    const ip = (req.socket.remoteAddress || '').replace(/^::ffff:/, '');
    const url = new URL(req.url, 'http://x');
    const ok = cors(req, res);
    if (req.method === 'OPTIONS') { res.writeHead(204, { 'Access-Control-Max-Age': '600', 'Access-Control-Allow-Headers': 'Content-Type,X-Keyport', 'Access-Control-Allow-Methods': 'POST,GET,OPTIONS' }); return res.end(); }
    if (ok === false) return json(res, 403, { error: '来源不受信任' });
    try {
      if (url.pathname.startsWith('/admin')) {
        if (url.pathname.startsWith('/admin/api/')) return adminApi(req, res, url);
        return serveDir(res, ADMIN_DIR, url.pathname.replace(/^\/admin\/?/, '/') || '/index.html');
      }
      if (url.pathname.startsWith('/api/')) return userApi(req, res, url, ip);
      if (url.pathname === '/health') return json(res, 200, { ok: true, now: now() });
      return serveDir(res, CLIENT_DIR, url.pathname);
    } catch (e) {
      console.error(e);
      json(res, 500, { error: '服务暂不可用' });
    }
  });
  app.listen(PORT, () => {
    console.log('卡密后端已启动 http://0.0.0.0:' + PORT);
    console.log('管理后台  http://127.0.0.1:' + PORT + '/admin/');
    console.log('数据文件  ' + DATA);
  });
}
start();

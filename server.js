'use strict';
/* Servidor da pizzaria: guarda cardápio, configurações, contas e pedidos.
   Sem dependências externas. Precisa do Node 22.13 ou mais novo. */
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');

const PORT = +process.env.PORT || 3000;
const DATA = process.env.DATA_DIR || path.join(__dirname, 'data');
const TZ = process.env.TZ_SHOP || 'America/Sao_Paulo';
fs.mkdirSync(DATA, { recursive: true });
const db = new DatabaseSync(path.join(DATA, 'pizzaria.db'));
db.exec(`PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS orders (id INTEGER PRIMARY KEY, date TEXT NOT NULL, secret TEXT NOT NULL, json TEXT NOT NULL, upd INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS orders_date ON orders(date);
CREATE INDEX IF NOT EXISTS orders_upd ON orders(upd);`);

const kget = k => { const r = db.prepare('SELECT v FROM kv WHERE k=?').get(k); return r ? JSON.parse(r.v) : null; };
const kset = (k, v) => db.prepare('INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').run(k, JSON.stringify(v));

let SECRET = kget('secret'); if (!SECRET) { SECRET = crypto.randomBytes(32).toString('hex'); kset('secret', SECRET); }
let SETUP = process.env.SETUP_CODE || kget('setupcode'); if (!SETUP) { SETUP = crypto.randomBytes(4).toString('hex'); kset('setupcode', SETUP); }
let CV = kget('cv') || 0;
let OV = (db.prepare('SELECT COALESCE(MAX(upd),0) m FROM orders').get().m) || 0;

/* ---------- utilidades ---------- */
const hash = pw => { const s = crypto.randomBytes(16).toString('hex'); return s + ':' + crypto.scryptSync(pw, s, 32).toString('hex'); };
const verify = (pw, h) => { if (!h) return false; const [s, x] = h.split(':'); const y = crypto.scryptSync(pw, s, 32).toString('hex'); return x.length === y.length && crypto.timingSafeEqual(Buffer.from(x), Buffer.from(y)); };
const sign = p => { const b = Buffer.from(JSON.stringify(p)).toString('base64url'); return b + '.' + crypto.createHmac('sha256', SECRET).update(b).digest('base64url'); };
const unsign = t => { if (!t || typeof t !== 'string') return null; const [b, s] = t.split('.'); if (!b || !s) return null; const e = crypto.createHmac('sha256', SECRET).update(b).digest('base64url'); if (e.length !== s.length || !crypto.timingSafeEqual(Buffer.from(e), Buffer.from(s))) return null; try { const p = JSON.parse(Buffer.from(b, 'base64url').toString()); return p.e > Date.now() ? p : null; } catch { return null; } };
const issue = (role, id, name) => sign({ r: role, i: id, n: name || '', e: Date.now() + 30 * 864e5 });
const yesterday = () => new Intl.DateTimeFormat('en-CA', { timeZone: TZ }).format(new Date(Date.now() - 864e5));
const today = () => new Intl.DateTimeFormat('en-CA', { timeZone: TZ }).format(new Date());
const hhmm = () => new Intl.DateTimeFormat('pt-BR', { timeZone: TZ, hour: '2-digit', minute: '2-digit' }).format(new Date());
const hits = new Map();
function limited(ip, key, max, winMs) { const k = key + '|' + ip, now = Date.now(), a = (hits.get(k) || []).filter(t => now - t < winMs); a.push(now); hits.set(k, a); return a.length > max; }
setInterval(() => { const now = Date.now(); for (const [k, a] of hits) { if (!a.some(t => now - t < 3600e3)) hits.delete(k); } }, 600e3).unref();

const getCfg = () => kget('cfg');
function publicCfg(cfg, role) {
  if (!cfg) return null;
  const c = JSON.parse(JSON.stringify(cfg));
  const team = (c.state && c.state.team) || [];
  if (role === 'owner') { team.forEach(m => { delete m.ph; m.pass = ''; }); return c; }
  team.forEach(m => { delete m.ph; delete m.pass; delete m.user; });
  if (c.state) { delete c.state.notes; delete c.state.closedDays; delete c.state.autoClose; delete c.state.closeSnooze; }
  return c;
}

/* ---------- HTTP ---------- */
function body(req, limit = 40e6) {
  return new Promise((ok, no) => {
    const ch = []; let n = 0;
    req.on('data', d => { n += d.length; if (n > limit) { no(Object.assign(new Error('grande'), { code: 413 })); req.destroy(); } else ch.push(d); });
    req.on('end', () => { try { ok(ch.length ? JSON.parse(Buffer.concat(ch).toString()) : {}); } catch { no(Object.assign(new Error('json'), { code: 400 })); } });
    req.on('error', no);
  });
}
const send = (res, code, obj) => { const b = JSON.stringify(obj); res.writeHead(code, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' }); res.end(b); };
const rowOrder = r => { const o = JSON.parse(r.json); o.id = r.id; return o; };
const PATCHABLE = ['status', 'log', 'moto', 'paid', 'tablePaid', 'etaAt', 'etaMin'];

async function api(req, res, url) {
  const ip = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
  const au = unsign((req.headers.authorization || '').replace(/^Bearer /, ''));
  const role = au ? au.r : '', staff = role === 'owner' || role === 'atendente' || role === 'motoboy';
  const p = url.pathname, m = req.method;

  if (p === '/api/ping') return send(res, 200, { ok: true });

  if (p === '/api/state' && m === 'GET') return send(res, 200, { hasOwner: !!kget('owner'), cv: CV, cfg: publicCfg(getCfg(), role), today: today() });

  if (p === '/api/me' && m === 'GET') return send(res, au ? 200 : 401, au ? { role: au.r, id: au.i, name: au.n } : { error: 'sessão expirada' });

  if (p === '/api/setup' && m === 'POST') {
    if (limited(ip, 'setup', 8, 600e3)) return send(res, 429, { error: 'Muitas tentativas. Espere alguns minutos.' });
    if (kget('owner')) return send(res, 409, { error: 'O dono já foi criado.' });
    const b = await body(req, 1e5), email = String(b.email || '').trim().toLowerCase(), pw = String(b.pass || '');
    if (String(b.code || '').trim() !== SETUP) return send(res, 403, { error: 'Código de instalação incorreto.' });
    if (!/^\S+@\S+\.\S+$/.test(email) || pw.length < 6) return send(res, 400, { error: 'E-mail ou senha inválidos.' });
    kset('owner', { email, ph: hash(pw) });
    return send(res, 200, { token: issue('owner', 'owner', email), role: 'owner', id: 'owner', name: email });
  }

  if (p === '/api/login' && m === 'POST') {
    if (limited(ip, 'login', 12, 300e3)) return send(res, 429, { error: 'Muitas tentativas. Espere alguns minutos.' });
    const b = await body(req, 1e5), r = String(b.role || ''), u = String(b.user || '').trim().toLowerCase(), pw = String(b.pass || '');
    if (r === 'owner') {
      const o = kget('owner');
      if (o && u === o.email && verify(pw, o.ph)) return send(res, 200, { token: issue('owner', 'owner', o.email), role: 'owner', id: 'owner', name: o.email });
    } else if (r === 'atendente' || r === 'motoboy') {
      const t = ((getCfg() || {}).state || {}).team || [], mem = t.find(x => x.role === r && String(x.user || '').toLowerCase() === u);
      if (mem && verify(pw, mem.ph)) return send(res, 200, { token: issue(r, mem.id, mem.name), role: r, id: mem.id, name: mem.name });
    }
    return send(res, 401, { error: 'Usuário ou senha incorretos.' });
  }

  if (p === '/api/config' && m === 'PUT') {
    if (role !== 'owner') return send(res, 403, { error: 'Só o dono pode alterar.' });
    const b = await body(req), cfg = b.cfg;
    if (!cfg || typeof cfg !== 'object' || !cfg.state) return send(res, 400, { error: 'Configuração inválida.' });
    const old = (getCfg() || {}).state || {}, oldTeam = old.team || [];
    (cfg.state.team || []).forEach(t => { const o = oldTeam.find(x => x.id === t.id); if (t.pass) t.ph = hash(String(t.pass)); else if (o) t.ph = o.ph; delete t.pass; });
    kset('cfg', cfg); CV++; kset('cv', CV);
    return send(res, 200, { cv: CV });
  }

  if (p === '/api/orders' && m === 'POST') {
    if (limited(ip, 'order', 30, 600e3)) return send(res, 429, { error: 'Muitos pedidos seguidos. Espere um pouco.' });
    const b = await body(req, 2e6), o = b.order;
    if (!o || typeof o !== 'object' || !Array.isArray(o.items) || !o.items.length || o.items.length > 60 || !(o.total >= 0)) return send(res, 400, { error: 'Pedido inválido.' });
    delete o.mine; delete o.id; o.status = 0; o.paid = false; o.moto = ''; o.date = today(); o.time = hhmm(); o.log = [{ s: 0, time: o.time }]; o.tablePaid = false;
    const secret = crypto.randomBytes(8).toString('hex'), id = (db.prepare('SELECT COALESCE(MAX(id),1000) m FROM orders').get().m) + 1;
    db.prepare('INSERT INTO orders(id,date,secret,json,upd) VALUES(?,?,?,?,?)').run(id, o.date, secret, JSON.stringify(o), ++OV);
    return send(res, 200, { id, k: secret, date: o.date, time: o.time });
  }

  let mm = /^\/api\/orders\/(\d+)$/.exec(p);
  if (mm && m === 'GET') {
    const r = db.prepare('SELECT * FROM orders WHERE id=?').get(+mm[1]);
    if (!r || r.secret !== (url.searchParams.get('k') || '')) return send(res, 404, { error: 'Pedido não encontrado.' });
    return send(res, 200, rowOrder(r));
  }
  if (mm && m === 'PATCH') {
    if (!staff) return send(res, 403, { error: 'Só a equipe pode alterar pedidos.' });
    const id = +mm[1], r = db.prepare('SELECT * FROM orders WHERE id=?').get(id); if (!r) return send(res, 404, { error: 'Pedido não encontrado.' });
    const b = await body(req, 2e6), o = JSON.parse(r.json), pt = b.order || {};
    PATCHABLE.forEach(k => { if (k in pt) o[k] = pt[k]; });
    if (!(o.status >= 0 && o.status <= 4)) return send(res, 400, { error: 'Status inválido.' });
    db.prepare('UPDATE orders SET json=?, upd=? WHERE id=?').run(JSON.stringify(o), ++OV, id);
    return send(res, 200, { ov: OV });
  }

  if (p === '/api/sync' && m === 'GET') {
    const q = url.searchParams, cv = +q.get('cv') || 0, ov = +q.get('ov') || 0, out = { cv: CV, ov: OV, today: today() };
    if (cv !== CV) out.cfg = publicCfg(getCfg(), role);
    if (staff) {
      const rows = role === 'owner' ? db.prepare('SELECT * FROM orders WHERE upd>? ORDER BY id').all(ov) : db.prepare("SELECT * FROM orders WHERE upd>? AND (date>=? OR json_extract(json,'$.status')<4 OR (json_extract(json,'$.type')='Mesa' AND json_extract(json,'$.tablePaid')=0)) ORDER BY id").all(ov, yesterday());
      out.orders = rows.map(rowOrder);
    }
    const mine = String(q.get('mine') || '').split(',').filter(Boolean).slice(0, 20), my = [];
    for (const it of mine) { const [i, k] = it.split(':'), r = db.prepare('SELECT * FROM orders WHERE id=?').get(+i); if (r && r.secret === k) { const o = rowOrder(r); my.push({ id: o.id, status: o.status, log: o.log, moto: o.moto, paid: o.paid, tablePaid: o.tablePaid, etaAt: o.etaAt, etaMin: o.etaMin }); } }
    if (my.length) out.my = my;
    return send(res, 200, out);
  }

  return send(res, 404, { error: 'não encontrado' });
}

const INDEX = path.join(__dirname, 'public', 'index.html');
http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x');
    if (url.pathname === '/healthz') { res.writeHead(200); return res.end('ok'); }
    if (url.pathname.startsWith('/api/')) return await api(req, res, url);
    if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405); return res.end(); }
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-cache', 'x-content-type-options': 'nosniff' });
    res.end(fs.readFileSync(INDEX));
  } catch (e) {
    if (res.headersSent) return res.end();
    send(res, e.code === 413 ? 413 : e.code === 400 ? 400 : 500, { error: e.code ? e.message : 'erro no servidor' });
    if (!e.code) console.error(e);
  }
}).listen(PORT, () => {
  console.log('Pizzaria no ar na porta ' + PORT);
  if (!kget('owner')) console.log('CÓDIGO DE INSTALAÇÃO (use na primeira vez, na área do dono): ' + SETUP);
});

'use strict';
/* Servidor da pizzaria: guarda cardápio, configurações, contas e pedidos.
   Sem dependências externas. Precisa do Node 22.13 ou mais novo.
   Versão com endurecimento de segurança (veja SEGURANCA.md). */
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');

const PORT = +process.env.PORT || 3000;
const DATA = process.env.DATA_DIR || path.join(__dirname, 'data');
const TZ = process.env.TZ_SHOP || 'America/Sao_Paulo';
/* Quantos "saltos" de proxy ficam na frente do servidor (no Render, o último é o proxy deles;
   o cliente de verdade é o penúltimo endereço do X-Forwarded-For). Ajuste com TRUST_HOPS se precisar. */
const HOPS = Math.max(1, parseInt(process.env.TRUST_HOPS, 10) || 2);
fs.mkdirSync(path.join(DATA, 'backups'), { recursive: true });
const db = new DatabaseSync(path.join(DATA, 'pizzaria.db'));
db.exec(`PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS orders (id INTEGER PRIMARY KEY, date TEXT NOT NULL, secret TEXT NOT NULL, json TEXT NOT NULL, upd INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS orders_date ON orders(date);
CREATE INDEX IF NOT EXISTS orders_upd ON orders(upd);`);

const kget = k => { const r = db.prepare('SELECT v FROM kv WHERE k=?').get(k); return r ? JSON.parse(r.v) : null; };
const kset = (k, v) => db.prepare('INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').run(k, JSON.stringify(v));

let SECRET = kget('secret'); if (!SECRET) { SECRET = crypto.randomBytes(32).toString('hex'); kset('secret', SECRET); }
let SETUP = process.env.SETUP_CODE || kget('setupcode'); if (!SETUP) { SETUP = crypto.randomBytes(6).toString('hex'); kset('setupcode', SETUP); }
let CV = kget('cv') || 0;
let OV = (db.prepare('SELECT COALESCE(MAX(upd),0) m FROM orders').get().m) || 0;
let CFG = kget('cfg'), OWNER = kget('owner');        // cópias na memória (evita ler o banco a cada requisição)

/* ---------- utilidades ---------- */
const audit = (evt, ip, extra) => { try { console.log(JSON.stringify(Object.assign({ t: new Date().toISOString(), evt, ip }, extra))); } catch { /* ignora */ } };
const safeEq = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };
const hash = pw => { const s = crypto.randomBytes(16).toString('hex'); return s + ':' + crypto.scryptSync(pw, s, 32).toString('hex'); };
const verify = (pw, h) => { if (!h || typeof h !== 'string' || !h.includes(':')) return false; const [s, x] = h.split(':'); const y = crypto.scryptSync(pw, s, 32).toString('hex'); return safeEq(x, y); };
const DUMMY = hash('senha-de-mentira');                // gasta o mesmo tempo quando o usuário não existe
const fp = ph => crypto.createHash('sha256').update(String(ph || '')).digest('hex').slice(0, 16);
const sign = p => { const b = Buffer.from(JSON.stringify(p)).toString('base64url'); return b + '.' + crypto.createHmac('sha256', SECRET).update(b).digest('base64url'); };
const unsign = t => { if (!t || typeof t !== 'string' || t.length > 2000) return null; const [b, s] = t.split('.'); if (!b || !s) return null; const e = crypto.createHmac('sha256', SECRET).update(b).digest('base64url'); if (!safeEq(e, s)) return null; try { const p = JSON.parse(Buffer.from(b, 'base64url').toString()); return p.e > Date.now() ? p : null; } catch { return null; } };
const issue = (role, id, name, ph) => sign({ r: role, i: id, n: name || '', h: fp(ph), e: Date.now() + (role === 'owner' ? 7 : 2) * 864e5 });
const dayStr = d => new Intl.DateTimeFormat('en-CA', { timeZone: TZ }).format(d);
const today = () => dayStr(new Date());
const yesterday = () => dayStr(new Date(Date.now() - 864e5));
const hhmm = () => new Intl.DateTimeFormat('pt-BR', { timeZone: TZ, hour: '2-digit', minute: '2-digit' }).format(new Date());
const r2 = n => Math.round(n * 100) / 100;
const team = () => ((CFG || {}).state || {}).team || [];

function clientIp(req) {
  const xf = String(req.headers['x-forwarded-for'] || '').split(',').map(s => s.trim()).filter(Boolean);
  if (xf.length >= HOPS) return xf[xf.length - HOPS].slice(0, 64);
  return String(req.socket.remoteAddress || '').slice(0, 64);
}

const hits = new Map(), fails = new Map();
function limited(ip, key, max, winMs) { const k = key + '|' + ip, now = Date.now(), a = (hits.get(k) || []).filter(t => now - t < winMs); a.push(now); hits.set(k, a); return a.length > max; }
const failCount = k => { const now = Date.now(), a = (fails.get(k) || []).filter(t => now - t < 900e3); fails.set(k, a); return a.length; };
const addFail = k => { const a = fails.get(k) || []; a.push(Date.now()); fails.set(k, a); };
setInterval(() => { const now = Date.now(); for (const [k, a] of hits) if (!a.some(t => now - t < 3600e3)) hits.delete(k); for (const [k, a] of fails) if (!a.some(t => now - t < 900e3)) fails.delete(k); }, 300e3).unref();

/* sessão válida = assinatura ok + a pessoa ainda existe + a senha não mudou desde que o token foi emitido */
function session(req) {
  const au = unsign((req.headers.authorization || '').replace(/^Bearer /, ''));
  if (!au) return null;
  if (au.r === 'owner') return OWNER && fp(OWNER.ph) === au.h ? au : null;
  if (au.r === 'atendente' || au.r === 'motoboy') { const m = team().find(x => x.id === au.i && x.role === au.r); return m && m.ph && fp(m.ph) === au.h ? au : null; }
  return null;
}

function publicCfg(cfg, role) {
  if (!cfg) return null;
  const c = JSON.parse(JSON.stringify(cfg));
  const tm = (c.state && c.state.team) || [];
  if (role === 'owner') { tm.forEach(m => { delete m.ph; m.pass = ''; }); return c; }
  tm.forEach(m => { delete m.ph; delete m.pass; delete m.user; });
  if (c.state) { delete c.state.notes; delete c.state.closedDays; delete c.state.autoClose; delete c.state.closeSnooze; }
  return c;
}

/* ---------- validação de pedido e cálculo de preço no servidor ---------- */
const BORDAS = { '0': 0, cat: 8, ched: 8, cho: 10 };
const PAYS = ['Pix', 'Cartão', 'Dinheiro', 'No caixa'];
const str = (v, n) => String(v == null ? '' : v).replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, n);
const strml = (v, n) => String(v == null ? '' : v).replace(/[\u0000-\u0009\u000b-\u001f\u007f]/g, ' ').trim().slice(0, n);
const OKTAG = new Set(['svg', 'g', 'path', 'circle', 'ellipse', 'rect', 'polygon', 'polyline', 'line', 'defs', 'clippath', 'lineargradient', 'radialgradient', 'stop', 'text', 'tspan', 'title', 'pattern', 'mask']);
function cleanSvg(s) {
  s = String(s || ''); if (s.length > 80000 || !/^\s*<svg[\s>]/i.test(s)) return '';
  for (const t of (s.match(/<\/?[a-zA-Z][^\s>\/]*/g) || [])) if (!OKTAG.has(t.replace(/^<\/?/, '').toLowerCase())) return '';
  if (/[\s"'\/]on[a-z]+\s*=/i.test(s) || /javascript:|data:|<!|&#|xlink:|\bhref\s*=|url\s*\(\s*["']?\s*(?!#)/i.test(s) || /@import|expression\s*\(/i.test(s)) return '';
  return s;
}

function unitPrice(p, G, S) {
  if (!p || typeof p !== 'object') return null;
  const items = Array.isArray(G.ITEMS) ? G.ITEMS : [], fls = Array.isArray(G.FLAVORS) ? G.FLAVORS : [], sizes = G.SIZES || {}, tier = G.TIER || {};
  const F = id => fls.find(f => f && f.id === id && !f.del);
  const ids = a => Array.isArray(a) && a.every(x => typeof x === 'string') ? a : null;
  const rule = ((S.conf || {}).rule) === 'avg' ? 'avg' : 'max';
  if (p.t === 'i') {
    const it = items.find(i => i && i.id === p.id);
    return it && !it.combo && typeof it.price === 'number' && it.price >= 0 ? it.price : null;
  }
  if (p.t === 'p') {
    const sz = sizes[p.size], fl = ids(p.fl); if (!sz || !fl || !fl.length || fl.length > (+sz.max || 1) || !(p.border in BORDAS)) return null;
    const pr = [];
    for (const id of fl) { const f = F(id); const v = f && tier[f.tier] && tier[f.tier][p.size]; if (typeof v !== 'number') return null; pr.push(v); }
    const base = rule === 'avg' ? Math.round(pr.reduce((x, y) => x + y, 0) / pr.length * 100) / 100 : Math.max(...pr);
    return base + BORDAS[p.border];
  }
  if (p.t === 'c') {
    const it = items.find(i => i && i.id === p.id && i.combo); if (!it || typeof it.price !== 'number') return null;
    const cp = Array.isArray(it.combo.parts) && it.combo.parts.length ? it.combo.parts : [{ size: it.combo.size, kind: 'any', esp: true }];
    if (!Array.isArray(p.parts) || p.parts.length !== cp.length) return null;
    let total = it.price;
    for (let i = 0; i < cp.length; i++) {
      const c = cp[i], q = p.parts[i], sz = sizes[c.size], fl = q && ids(q.fl);
      if (!sz || !fl || !fl.length || fl.length > (+sz.max || 1) || !(q.border in BORDAS)) return null;
      let extra = 0;
      for (const id of fl) {
        const f = F(id); if (!f) return null;
        if (f.tier === 'E' && c.esp === false) return null;
        if (c.kind === 'sal' && f.tier === 'D') return null;
        if (c.kind === 'doce' && f.tier !== 'D') return null;
        if (f.tier === 'E' && tier.E && tier.T) extra = Math.max(extra, Math.max(0, tier.E[c.size] - tier.T[c.size]));
      }
      total += BORDAS[q.border] + extra;
    }
    return total;
  }
  return null;
}

function maxDisc(S, sub, fee) {
  const R = S.roleta || {}, min = +R.min || 0; if (sub < min) return 0;
  const cap = +R.cap || 0; let best = 5;                       // 5 = cupom FORNO5 (código fixo do app)
  const lists = [R.prizes || [], ...Object.values(R.perDay || {})];
  for (const L of lists) for (const p of (Array.isArray(L) ? L : [])) {
    if (!p) continue; const v = +p.value || 0;
    if (p.kind === 'flat') best = Math.max(best, Math.min(v, sub));
    else if (p.kind === 'pct') best = Math.max(best, Math.min(sub * v / 100, cap));
    else if (p.kind === 'frete') best = Math.max(best, fee);
  }
  return best;
}

function cleanOrder(raw) {
  if (!CFG || !CFG.state || !CFG.g) return { error: 'A loja ainda não foi configurada pelo dono.', code: 503 };
  const S = CFG.state, G = CFG.g, o = raw, bad = m => ({ error: m, code: 400 });
  if (!o || typeof o !== 'object' || Array.isArray(o)) return bad('Pedido inválido.');
  const type = ['Entrega', 'Retirada', 'Mesa'].includes(o.type) ? o.type : null; if (!type) return bad('Tipo de pedido inválido.');
  if (type === 'Mesa' && !(S.plan && S.plan.f && S.plan.f.mesa)) return bad('Pedido na mesa não está disponível.');
  if (!Array.isArray(o.items) || !o.items.length || o.items.length > 60) return bad('Pedido sem itens.');
  const items = [];
  for (const it of o.items) {
    if (!it || typeof it !== 'object') return bad('Item inválido.');
    const qty = Math.floor(+it.qty); if (!(qty >= 1 && qty <= 99)) return bad('Quantidade inválida.');
    const unit = unitPrice(it.p, G, S); if (unit === null) return bad('Alguns itens mudaram ou saíram do cardápio. Atualize a página e refaça o pedido.');
    items.push({ qty, name: str(it.name, 140), detail: str(it.detail, 400), unit, cat: str(it.cat, 40) || 'Pizzas' });
  }
  let sub = items.reduce((s, i) => s + i.unit * i.qty, 0); if (!(sub >= 0) || sub > 20000) return bad('Valor do pedido inválido.');
  const pay = type === 'Mesa' ? 'No caixa' : str(o.pay, 20); if (!PAYS.includes(pay) || (type !== 'Mesa' && pay === 'No caixa')) return bad('Escolha a forma de pagamento.');
  const phone = str(o.phone, 30), digits = phone.replace(/\D/g, '');
  if (type !== 'Mesa' && (digits.length < 10 || digits.length > 13)) return bad('Telefone inválido.');
  let who = str(o.who, 90); if (!who) return bad('Falta o nome.');
  let bairro = '', fee = 0, addr = '', comp = '', cep = '';
  if (type === 'Entrega') {
    bairro = str(o.bairro, 60); const bf = (G.BAIRROS || {})[bairro]; if (typeof bf !== 'number') return bad('Bairro fora da área de entrega.');
    fee = bf; addr = str(o.addr, 140); comp = str(o.comp, 60); cep = String(o.cep || '').replace(/\D/g, '').slice(0, 8);
    if (addr.length < 3) return bad('Falta o endereço.');
  }
  const disc = type === 'Mesa' ? 0 : Math.min(Math.max(0, +o.disc || 0), maxDisc(S, sub, fee));
  const pct = type === 'Mesa' ? 0 : (((S.conf || {}).disc || {})[pay] || 0), payDisc = Math.round(sub * pct) / 100;
  const total = Math.round(Math.max(0, sub + fee - disc - payDisc) * 100) / 100;
  const tv = pay === 'Dinheiro' ? Math.max(0, +o.troco || 0) : 0;
  if (Math.abs((+o.total || 0) - total) > 0.05) audit('preco_corrigido', '-', { enviado: +o.total || 0, calculado: total });
  const table = type === 'Mesa' ? Math.floor(+o.table) : 0; if (type === 'Mesa' && !(table >= 1 && table <= 500)) return bad('Mesa inválida.');
  return {
    order: {
      who: type === 'Mesa' ? str('Mesa ' + table + (who.includes(' · ') ? ' · ' + who.split(' · ').slice(1).join(' · ') : ''), 90) : who,
      table, phone, promoOk: !!o.promoOk,
      sum: items.map(i => (i.qty > 1 ? i.qty + '× ' : '') + i.name + (i.detail ? ': ' + i.detail : '')).join(', ').slice(0, 1500),
      items, addr, comp, cep, moto: '', sub, fee, disc, payDisc, obs: strml(o.obs, 300), total, pay, paid: false, type, bairro,
      troco: tv, change: tv >= total && tv > 0 ? r2(tv - total) : 0, sched: str(o.sched, 80), art: cleanSvg(o.art), tablePaid: false
    }
  };
}

/* ---------- permissões de alteração de pedido, por função ---------- */
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
function checkPatch(role, au, old, pt) {
  const deny = m => ({ error: m, code: 403 }), bad = m => ({ error: m, code: 400 });
  const allow = { owner: ['status', 'log', 'moto', 'paid', 'tablePaid', 'etaAt', 'etaMin'], atendente: ['status', 'log', 'moto', 'tablePaid'], motoboy: ['status', 'log', 'etaAt', 'etaMin'] }[role] || [];
  const out = {};
  for (const k of ['status', 'log', 'moto', 'paid', 'tablePaid', 'etaAt', 'etaMin']) {
    if (!(k in pt) || same(pt[k], old[k])) continue;
    if (!allow.includes(k)) return deny('Você não tem permissão para alterar isso.');
    const v = pt[k];
    if (k === 'status') {
      if (!Number.isInteger(v) || v < 0 || v > 4) return bad('Status inválido.');
      if (role !== 'owner' && v < old.status) return deny('Só o dono pode voltar uma etapa.');
    } else if (k === 'log') {
      if (!Array.isArray(v) || v.length > 12 || v.length < (old.log || []).length || !v.every(x => x && Number.isInteger(x.s) && x.s >= 0 && x.s <= 4 && typeof x.time === 'string' && /^\d{1,2}:\d{2}$/.test(x.time))) return bad('Histórico inválido.');
    } else if (k === 'moto') {
      if (typeof v !== 'string' || (v && !team().some(m => m.id === v && m.role === 'motoboy'))) return bad('Motoboy inválido.');
      if (role !== 'owner' && old.status !== 2) return deny('O pedido só pode ser enviado ao motoboy quando a pizza está pronta.');
    } else if (k === 'paid' || k === 'tablePaid') {
      if (typeof v !== 'boolean') return bad('Valor inválido.');
    } else if (k === 'etaAt') {
      if (typeof v !== 'number' || v < Date.now() - 36e5 || v > Date.now() + 6 * 36e5) return bad('Horário inválido.');
    } else if (k === 'etaMin') {
      if (typeof v !== 'number' || v < 0 || v > 300) return bad('Tempo inválido.');
    }
    out[k] = v;
  }
  if (role === 'motoboy' && Object.keys(out).length) {
    if (old.moto !== au.i) return deny('Este pedido não é da sua rota.');
    if ('status' in out && (old.status < 2 || out.status > 4)) return deny('Etapa inválida para o motoboy.');
  }
  if (role === 'atendente' && 'status' in out && old.type === 'Entrega' && out.status >= 3 && !old.moto && !('moto' in out)) return deny('Envie o pedido a um motoboy antes.');
  return { out };
}

/* ---------- backup ---------- */
function makeBackup(file) {
  try { fs.unlinkSync(file); } catch { /* não existia */ }
  db.exec("VACUUM INTO '" + file.replace(/'/g, "''") + "'");
  const c = new DatabaseSync(file); c.exec("DELETE FROM kv WHERE k IN ('secret','setupcode')"); c.close();   // a cópia não leva a chave das sessões
}
function autoBackup() {
  try {
    const dir = path.join(DATA, 'backups'), f = path.join(dir, 'pizzaria-' + today() + '.db');
    if (!fs.existsSync(f)) { makeBackup(f); audit('backup_automatico', '-', { arquivo: path.basename(f) }); }
    const old = fs.readdirSync(dir).filter(n => /^pizzaria-\d{4}-\d{2}-\d{2}\.db$/.test(n)).sort().reverse().slice(7);
    old.forEach(n => { try { fs.unlinkSync(path.join(dir, n)); } catch { /* ignora */ } });
  } catch (e) { console.error('Falha no backup automático:', e.message); }
}
setTimeout(autoBackup, 20e3).unref(); setInterval(autoBackup, 6 * 3600e3).unref();

/* ---------- HTTP ---------- */
const SEC = {
  'x-content-type-options': 'nosniff', 'x-frame-options': 'DENY', 'referrer-policy': 'no-referrer',
  'permissions-policy': 'geolocation=(), microphone=(), payment=(), usb=()', 'cross-origin-opener-policy': 'same-origin',
  'strict-transport-security': 'max-age=31536000'
};
const csp = n => ["default-src 'none'", "script-src 'nonce-" + n + "'", "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com", "img-src 'self' data: blob:", "font-src 'self' data: https://fonts.gstatic.com",
  "connect-src 'self' https://viacep.com.br", "base-uri 'none'", "form-action 'self'", "frame-ancestors 'none'", "object-src 'none'"].join('; ');

function body(req, limit) {
  return new Promise((ok, no) => {
    const ch = []; let n = 0;
    req.on('data', d => { n += d.length; if (n > limit) { no(Object.assign(new Error('Conteúdo grande demais.'), { code: 413 })); req.removeAllListeners("data"); req.resume(); } else ch.push(d); });
    req.on('end', () => { try { const j = ch.length ? JSON.parse(Buffer.concat(ch).toString()) : {}; ok(j && typeof j === 'object' && !Array.isArray(j) ? j : {}); } catch { no(Object.assign(new Error('Dados inválidos.'), { code: 400 })); } });
    req.on('error', no);
  });
}
const send = (res, code, obj, extra) => { const b = JSON.stringify(obj); res.writeHead(code, Object.assign({ 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' }, SEC, extra)); res.end(b); };
const rowOrder = r => { const o = JSON.parse(r.json); o.id = r.id; return o; };
const phoneHits = new Map();

async function api(req, res, url) {
  const ip = clientIp(req), au = session(req);
  const role = au ? au.r : '', staff = !!au;
  const p = url.pathname, m = req.method;

  if (p === '/api/ping') return send(res, 200, { ok: true });
  if (limited(ip, 'geral', 3000, 600e3)) return send(res, 429, { error: 'Muitas requisições. Espere um pouco.' });

  if (p === '/api/state' && m === 'GET') return send(res, 200, { hasOwner: !!OWNER, cv: CV, cfg: publicCfg(CFG, role), today: today() });
  if (p === '/api/me' && m === 'GET') return send(res, au ? 200 : 401, au ? { role: au.r, id: au.i, name: au.n } : { error: 'sessão expirada' });

  if (p === '/api/setup' && m === 'POST') {
    if (limited(ip, 'setup', 8, 600e3) || limited('todos', 'setup', 40, 600e3)) return send(res, 429, { error: 'Muitas tentativas. Espere alguns minutos.' });
    if (OWNER) return send(res, 409, { error: 'O dono já foi criado.' });
    const b = await body(req, 1e5), email = str(b.email, 120).toLowerCase(), pw = String(b.pass || '');
    if (!safeEq(String(b.code || '').trim(), SETUP)) { audit('setup_codigo_errado', ip); return send(res, 403, { error: 'Código de instalação incorreto.' }); }
    if (!/^\S+@\S+\.\S+$/.test(email) || pw.length < 8 || pw.length > 200) return send(res, 400, { error: 'E-mail inválido ou senha com menos de 8 caracteres.' });
    OWNER = { email, ph: hash(pw) }; kset('owner', OWNER); audit('dono_criado', ip, { email });
    return send(res, 200, { token: issue('owner', 'owner', email, OWNER.ph), role: 'owner', id: 'owner', name: email });
  }

  if (p === '/api/login' && m === 'POST') {
    if (limited(ip, 'login', 20, 300e3)) return send(res, 429, { error: 'Muitas tentativas. Espere alguns minutos.' });
    const b = await body(req, 1e5), r = String(b.role || ''), u = str(b.user, 120).toLowerCase(), pw = String(b.pass || '').slice(0, 200), key = r + '|' + u;
    if (failCount(key) >= 10) { audit('login_bloqueado', ip, { r, u }); return send(res, 429, { error: 'Muitas tentativas para este usuário. Espere 15 minutos.' }); }
    let ph = null, ok = null;
    if (r === 'owner') { if (OWNER && u === OWNER.email) { ph = OWNER.ph; ok = { id: 'owner', name: OWNER.email }; } }
    else if (r === 'atendente' || r === 'motoboy') { const mem = team().find(x => x.role === r && str(x.user, 120).toLowerCase() === u); if (mem && mem.ph) { ph = mem.ph; ok = { id: mem.id, name: mem.name }; } }
    const good = verify(pw, ph || DUMMY) && ok;
    if (good) { fails.delete(key); audit('login_ok', ip, { r, u }); return send(res, 200, { token: issue(r, ok.id, ok.name, ph), role: r, id: ok.id, name: ok.name }); }
    addFail(key); audit('login_falhou', ip, { r, u });
    return send(res, 401, { error: 'Usuário ou senha incorretos.' });
  }

  if (p === '/api/config' && m === 'PUT') {
    if (role !== 'owner') return send(res, 403, { error: 'Só o dono pode alterar.' });
    const b = await body(req, 25e6), cfg = b.cfg;
    if (!cfg || typeof cfg !== 'object' || !cfg.state || typeof cfg.state !== 'object' || Array.isArray(cfg.state)) return send(res, 400, { error: 'Configuração inválida.' });
    const oldTeam = team(), tm = cfg.state.team === undefined ? [] : cfg.state.team;
    if (!Array.isArray(tm) || tm.length > 40) return send(res, 400, { error: 'Equipe inválida.' });
    const seen = new Set();
    for (const t of tm) {
      if (!t || typeof t !== 'object' || !['atendente', 'motoboy'].includes(t.role) || typeof t.id !== 'string' || !t.id || t.id.length > 40) return send(res, 400, { error: 'Membro da equipe inválido.' });
      const uk = t.role + '|' + str(t.user, 120).toLowerCase();
      if (!str(t.user, 120)) return send(res, 400, { error: 'Todo membro da equipe precisa de um usuário.' });
      if (seen.has(uk)) return send(res, 400, { error: 'Dois membros da equipe com o mesmo usuário.' });
      seen.add(uk);
      const o = oldTeam.find(x => x.id === t.id); delete t.ph;
      if (t.pass) { if (String(t.pass).length < 6) return send(res, 400, { error: 'A senha da equipe precisa ter pelo menos 6 caracteres.' }); t.ph = hash(String(t.pass)); }
      else if (o && o.ph) t.ph = o.ph;
      else return send(res, 400, { error: 'Defina uma senha para ' + str(t.name || t.user, 40) + '.' });
      delete t.pass;
    }
    CFG = cfg; kset('cfg', cfg); CV++; kset('cv', CV); audit('config_salva', ip);
    return send(res, 200, { cv: CV });
  }

  if (p === '/api/backup' && m === 'GET') {
    if (role !== 'owner') return send(res, 403, { error: 'Só o dono pode baixar o backup.' });
    if (limited(ip, 'backup', 10, 600e3)) return send(res, 429, { error: 'Espere um pouco.' });
    const f = path.join(DATA, 'backups', 'download-' + crypto.randomBytes(6).toString('hex') + '.db');
    try { makeBackup(f); const buf = fs.readFileSync(f); audit('backup_baixado', ip); res.writeHead(200, Object.assign({ 'content-type': 'application/octet-stream', 'content-disposition': 'attachment; filename="pizzaria-' + today() + '.db"', 'cache-control': 'no-store' }, SEC)); return res.end(buf); }
    finally { try { fs.unlinkSync(f); } catch { /* ignora */ } }
  }

  if (p === '/api/orders' && m === 'POST') {
    if (limited(ip, 'order', 30, 600e3) || limited('todos', 'order', 600, 3600e3)) return send(res, 429, { error: 'Muitos pedidos seguidos. Espere um pouco.' });
    const b = await body(req, 3e5), c = cleanOrder(b.order);
    if (c.error) { audit('pedido_recusado', ip, { motivo: c.error }); return send(res, c.code, { error: c.error }); }
    const o = c.order, dg = o.phone.replace(/\D/g, ''), now = Date.now();
    if (dg) { const a = (phoneHits.get(dg) || []).filter(t => now - t < 3600e3); a.push(now); phoneHits.set(dg, a); if (a.length > 10) return send(res, 429, { error: 'Muitos pedidos com este telefone. Espere um pouco ou ligue para a pizzaria.' }); }
    o.status = 0; o.date = today(); o.time = hhmm(); o.log = [{ s: 0, time: o.time }];
    const secret = crypto.randomBytes(8).toString('hex'), id = (db.prepare('SELECT COALESCE(MAX(id),1000) m FROM orders').get().m) + 1;
    db.prepare('INSERT INTO orders(id,date,secret,json,upd) VALUES(?,?,?,?,?)').run(id, o.date, secret, JSON.stringify(o), ++OV);
    return send(res, 200, { id, k: secret, date: o.date, time: o.time });
  }

  const mm = /^\/api\/orders\/(\d+)$/.exec(p);
  if (mm && m === 'GET') {
    if (limited(ip, 'orderget', 600, 600e3)) return send(res, 429, { error: 'Espere um pouco.' });
    const r = db.prepare('SELECT * FROM orders WHERE id=?').get(+mm[1]);
    if (!r || !safeEq(r.secret, url.searchParams.get('k') || '')) return send(res, 404, { error: 'Pedido não encontrado.' });
    return send(res, 200, rowOrder(r));
  }
  if (mm && m === 'PATCH') {
    if (!staff) return send(res, 403, { error: 'Só a equipe pode alterar pedidos.' });
    const id = +mm[1], r = db.prepare('SELECT * FROM orders WHERE id=?').get(id); if (!r) return send(res, 404, { error: 'Pedido não encontrado.' });
    const b = await body(req, 5e4), o = JSON.parse(r.json), ck = checkPatch(role, au, o, b.order && typeof b.order === 'object' ? b.order : {});
    if (ck.error) { audit('alteracao_negada', ip, { role, id, motivo: ck.error }); return send(res, ck.code, { error: ck.error }); }
    Object.assign(o, ck.out);
    if (Object.keys(ck.out).length) db.prepare('UPDATE orders SET json=?, upd=? WHERE id=?').run(JSON.stringify(o), ++OV, id);
    return send(res, 200, { ov: OV });
  }

  if (p === '/api/sync' && m === 'GET') {
    if (limited(ip, 'sync', 2400, 600e3)) return send(res, 429, { error: 'Espere um pouco.' });
    const q = url.searchParams, cv = +q.get('cv') || 0, ov = +q.get('ov') || 0, out = { cv: CV, ov: OV, today: today() };
    if (cv !== CV) out.cfg = publicCfg(CFG, role);
    if (staff) {
      let rows;
      if (role === 'owner') rows = db.prepare('SELECT * FROM orders WHERE upd>? ORDER BY id').all(ov);
      else if (role === 'motoboy') rows = db.prepare("SELECT * FROM orders WHERE upd>? AND json_extract(json,'$.moto')=? AND (date>=? OR json_extract(json,'$.status')<4) ORDER BY id").all(ov, au.i, yesterday());
      else rows = db.prepare("SELECT * FROM orders WHERE upd>? AND (date>=? OR json_extract(json,'$.status')<4 OR (json_extract(json,'$.type')='Mesa' AND json_extract(json,'$.tablePaid')=0)) ORDER BY id").all(ov, yesterday());
      out.orders = rows.map(rowOrder);
    }
    const mine = String(q.get('mine') || '').split(',').filter(Boolean).slice(0, 20), my = [];
    for (const it of mine) { const [i, k] = it.split(':'), r = db.prepare('SELECT * FROM orders WHERE id=?').get(+i); if (r && safeEq(r.secret, k || '')) { const o = rowOrder(r); my.push({ id: o.id, status: o.status, log: o.log, moto: o.moto, paid: o.paid, tablePaid: o.tablePaid, etaAt: o.etaAt, etaMin: o.etaMin }); } }
    if (my.length) out.my = my;
    return send(res, 200, out);
  }

  return send(res, 404, { error: 'não encontrado' });
}

const INDEX = path.join(__dirname, 'public', 'index.html');
const RAW = fs.readFileSync(INDEX, 'utf8');
if ((RAW.match(/<script/g) || []).length !== 1 || !RAW.includes('<script>')) console.warn('ATENÇÃO: o index.html deve ter exatamente um bloco <script>. A proteção (CSP) pode bloquear o app.');

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x');
    if (url.pathname === '/healthz') { res.writeHead(200, SEC); return res.end('ok'); }
    if (url.pathname.startsWith('/api/')) return await api(req, res, url);
    if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405, SEC); return res.end(); }
    const n = crypto.randomBytes(16).toString('base64');
    res.writeHead(200, Object.assign({ 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'content-security-policy': csp(n) }, SEC));
    res.end(req.method === 'HEAD' ? undefined : RAW.replace('<script>', '<script nonce="' + n + '">'));
  } catch (e) {
    if (res.headersSent) return res.end();
    send(res, e.code === 413 ? 413 : e.code === 400 ? 400 : 500, { error: e.code ? e.message : 'erro no servidor' });
    if (!e.code) console.error(e);
  }
});
server.requestTimeout = 60e3; server.headersTimeout = 20e3; server.keepAliveTimeout = 5e3;
server.listen(PORT, () => {
  console.log('Pizzaria no ar na porta ' + PORT + ' (TRUST_HOPS=' + HOPS + ')');
  if (!OWNER) console.log('CÓDIGO DE INSTALAÇÃO (use na primeira vez, na área do dono): ' + SETUP);
});

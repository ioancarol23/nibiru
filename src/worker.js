// Cheia: ticketing anti-fraudă. Cloudflare Worker + Durable Object (SQLite).
// Prototip: toate datele sunt fictive. CNP-ul nu se stochează niciodată: doar HMAC(PEPPER, CNP).
import { DurableObject } from 'cloudflare:workers';

const enc = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const unhex = h => Uint8Array.from(h.match(/../g).map(x => parseInt(x, 16)));
const b64u = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = s => { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; return Uint8Array.from(atob(s), c => c.charCodeAt(0)); };
const sha = async s => hex(await crypto.subtle.digest('SHA-256', typeof s === 'string' ? enc.encode(s) : s));
const rnd = n => crypto.getRandomValues(new Uint8Array(n));
const rid = (p, n = 8) => { const A = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; return p + [...rnd(n)].map(b => A[b % 32]).join(''); };
const EC = { name: 'ECDSA', namedCurve: 'P-256' }, SG = { name: 'ECDSA', hash: 'SHA-256' };
const now = () => Date.now();
const iso = () => new Date().toISOString();

class HttpErr extends Error { constructor(m, s = 400) { super(m); this.s = s; } }
const fail = (m, s = 400) => { throw new HttpErr(m, s); };
const J = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });

const EVENT = {
  name: 'Litoral Fest 2027', note: 'Eveniment fictiv',
  tiers: [
    { id: 'GA', name: 'Acces general', price: 899, total: 5000, desc: '4 zile, toate scenele' },
    { id: 'VIP', name: 'VIP + Golden Circle', price: 1890, total: 800, desc: '4 zile, zonă VIP, intrare separată' },
  ],
};
const WIN = 10000, MAX_TICKETS = 4, CAP = 1.10, HOLD_MS = 15 * 60 * 1000;

/* ---------- CNP (validare format + cifră de control) ---------- */
const CK = '279146358279';
const ctrl = c => { let s = 0; for (let i = 0; i < 12; i++) s += +c[i] * +CK[i]; const r = s % 11; return r === 10 ? 1 : r; };
function cnpParse(c) {
  if (!/^\d{13}$/.test(c || '')) return { err: 'CNP-ul are exact 13 cifre.' };
  const s = +c[0]; if (s < 1) return { err: 'Prima cifră din CNP nu e validă.' };
  if (ctrl(c) !== +c[12]) return { err: 'Cifra de control nu se potrivește.' };
  const base = { 1: 1900, 2: 1900, 3: 1800, 4: 1800, 5: 2000, 6: 2000, 7: 1900, 8: 1900, 9: 1900 }[s];
  const y = base + +c.slice(1, 3), m = +c.slice(3, 5), d = +c.slice(5, 7), j = +c.slice(7, 9);
  const dt = new Date(Date.UTC(y, m - 1, d)); if (dt.getUTCMonth() !== m - 1 || dt.getUTCDate() !== d) return { err: 'Data nașterii din CNP nu există.' };
  if (!((j >= 1 && j <= 46) || j === 51 || j === 52)) return { err: 'Codul de județ din CNP nu e valid.' };
  const age = Math.floor((Date.UTC(2027, 6, 1) - dt) / 31557600000);
  if (age < 14) return { err: 'Vârsta minimă la eveniment este 14 ani.' };
  return { age };
}

/* ---------- Merkle (aceeași funcție rulează și în browser pentru audit) ---------- */
async function merkle(h) { if (!h.length) return '0'.repeat(64); while (h.length > 1) { const n = []; for (let i = 0; i < h.length; i += 2) n.push(await sha(h[i] + (h[i + 1] ?? h[i]))); h = n; } return h[0]; }

/* ---------- Stripe (REST, fără SDK) ---------- */
async function stripe(env, path, params, idem, method = 'POST') {
  const r = await fetch('https://api.stripe.com/v1/' + path, {
    method,
    headers: { Authorization: 'Bearer ' + env.STRIPE_SK, 'Content-Type': 'application/x-www-form-urlencoded', ...(idem ? { 'Idempotency-Key': idem } : {}) },
    body: method === 'POST' && params ? new URLSearchParams(params) : undefined,
  });
  const j = await r.json();
  if (!r.ok) fail('Stripe: ' + (j.error?.message || r.status), 402);
  return j;
}

export default {
  async fetch(req, env) {
    const u = new URL(req.url);
    if (u.pathname.startsWith('/api/')) return env.STORE.get(env.STORE.idFromName('main')).fetch(req);
    return env.ASSETS.fetch(req);
  },
  async scheduled(ev, env, ctx) {
    ctx.waitUntil(env.STORE.get(env.STORE.idFromName('main')).fetch('https://cron/api/anchor', { method: 'POST', headers: { 'x-cron': '1' } }));
  },
};

export class Store extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.env = env; this.sql = ctx.storage.sql; this.chain = Promise.resolve(); this.rl = new Map();
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
      CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, short TEXT, name TEXT, age INT, salt TEXT, pin TEXT, dev_jwk TEXT, dev_fp TEXT, created TEXT);
      CREATE TABLE IF NOT EXISTS sessions(tok TEXT PRIMARY KEY, uid TEXT, created INT);
      CREATE TABLE IF NOT EXISTS tickets(id TEXT PRIMARY KEY, tier TEXT, tname TEXT, face INT, owner TEXT, version INT, fp TEXT, psig TEXT, status TEXT, price INT, buyer TEXT, lock_until INT, scanned_at TEXT, gate TEXT, created TEXT);
      CREATE TABLE IF NOT EXISTS history(tid TEXT, v INT, owner TEXT, price INT, at TEXT);
      CREATE TABLE IF NOT EXISTS ledger(i INTEGER PRIMARY KEY, t TEXT, type TEXT, ticket TEXT, body TEXT, prev TEXT, hash TEXT);
      CREATE TABLE IF NOT EXISTS orders(id TEXT PRIMARY KEY, idem TEXT UNIQUE, kind TEXT, uid TEXT, tier TEXT, tid TEXT, amount INT, status TEXT, pi TEXT, cs TEXT, ticket TEXT, created INT);
      CREATE TABLE IF NOT EXISTS stock(tier TEXT PRIMARY KEY, total INT, taken INT);
      CREATE TABLE IF NOT EXISTS anchors(i INTEGER PRIMARY KEY, t TEXT, n INT, root TEXT, digest TEXT, ots TEXT, calendar TEXT);
    `);
    for (const t of EVENT.tiers) this.sql.exec('INSERT OR IGNORE INTO stock(tier,total,taken) VALUES(?,?,0)', t.id, t.total);
  }
  rows(q, ...a) { return this.sql.exec(q, ...a).toArray(); }
  one(q, ...a) { return this.sql.exec(q, ...a).toArray()[0]; }
  run(q, ...a) { return this.sql.exec(q, ...a).rowsWritten; }
  // Toate scrierile trec printr-o singură coadă: ordine strictă, fără curse pe stoc sau pe registru.
  serial(fn) { const p = this.chain.then(fn, fn); this.chain = p.catch(() => {}); return p; }

  async keys() {
    if (this.k) return this.k;
    const meta = k => this.one('SELECT v FROM meta WHERE k=?', k)?.v;
    let pep = this.env.PEPPER || meta('pepper');
    if (!pep) { pep = hex(rnd(32)); this.run('INSERT INTO meta VALUES(?,?)', 'pepper', pep); }
    let pj = this.env.PLATFORM_JWK || meta('platform');
    if (!pj) { const kp = await crypto.subtle.generateKey(EC, true, ['sign', 'verify']); pj = JSON.stringify(await crypto.subtle.exportKey('jwk', kp.privateKey)); this.run('INSERT INTO meta VALUES(?,?)', 'platform', pj); }
    const priv = JSON.parse(pj), pub = { kty: priv.kty, crv: priv.crv, x: priv.x, y: priv.y };
    this.k = {
      pep: await crypto.subtle.importKey('raw', unhex(pep), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']),
      sign: await crypto.subtle.importKey('jwk', priv, EC, false, ['sign']),
      verify: await crypto.subtle.importKey('jwk', pub, EC, false, ['verify']),
      pub,
    };
    return this.k;
  }
  async idToken(cnp) { return hex(await crypto.subtle.sign('HMAC', (await this.keys()).pep, enc.encode(cnp))); }
  async psign(m) { return b64u(await crypto.subtle.sign(SG, (await this.keys()).sign, enc.encode(m))); }
  async pverify(sig, m) { try { return await crypto.subtle.verify(SG, (await this.keys()).verify, unb64u(sig), enc.encode(m)); } catch { return false; } }

  async ledger(type, ticket, data) {
    const last = this.one('SELECT i,hash FROM ledger ORDER BY i DESC LIMIT 1');
    const i = last ? last.i + 1 : 0, prev = last ? last.hash : '0'.repeat(64), t = iso();
    const body = JSON.stringify({ i, t, type, ticket, data, prev });
    this.run('INSERT INTO ledger(i,t,type,ticket,body,prev,hash) VALUES(?,?,?,?,?,?,?)', i, t, type, ticket, body, prev, await sha(body));
  }
  tmsg(t) { return `${t.id}|${t.version}|${t.owner}|${t.fp}`; }

  limit(ip, key, n, ms) {
    const k = ip + key, t = now(), a = (this.rl.get(k) || []).filter(x => t - x < ms);
    if (a.length >= n) fail('Prea multe cereri. Încearcă din nou în câteva secunde.', 429);
    a.push(t); this.rl.set(k, a);
    if (this.rl.size > 5000) this.rl.clear();
  }
  auth(req) {
    const tok = (req.headers.get('authorization') || '').replace(/^Bearer /, '');
    const u = tok && this.one('SELECT u.* FROM sessions s JOIN users u ON u.id=s.uid WHERE s.tok=?', tok);
    if (!u) fail('Nu ești autentificat.', 401);
    return u;
  }
  pubUser(u) { return { short: u.short, name: u.name, age: u.age, fp: u.dev_fp }; }
  async devKey(jwk) {
    if (!jwk || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || !jwk.x || !jwk.y || jwk.d) fail('Cheia publică a telefonului lipsește sau e invalidă.');
    const clean = { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y };
    await crypto.subtle.importKey('jwk', clean, EC, true, ['verify']);
    return { jwk: JSON.stringify(clean), fp: (await sha(clean.x + clean.y)).slice(0, 16) };
  }
  async pin(pin, salt) {
    const k = await crypto.subtle.importKey('raw', enc.encode(pin), 'PBKDF2', false, ['deriveBits']);
    return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(salt), iterations: 100000 }, k, 256));
  }
  session(uid) { const tok = hex(rnd(24)); this.run('INSERT INTO sessions VALUES(?,?,?)', tok, uid, now()); return tok; }

  expire() {
    const t = now() - HOLD_MS;
    for (const o of this.rows("SELECT * FROM orders WHERE status='pending' AND created<?", t)) {
      this.run("UPDATE orders SET status='expired' WHERE id=?", o.id);
      if (o.kind === 'buy') this.run('UPDATE stock SET taken=taken-1 WHERE tier=?', o.tier);
      else this.run("UPDATE tickets SET status='listed',buyer=NULL,lock_until=NULL WHERE id=? AND status='locked'", o.tid);
      if (this.env.STRIPE_SK && o.pi && !o.pi.startsWith('pi_mock')) stripe(this.env, `payment_intents/${o.pi}/cancel`, {}, 'cancel_' + o.id).catch(() => {});
    }
  }
  heldBy(uid) {
    return this.one("SELECT (SELECT COUNT(*) FROM tickets WHERE owner=?) + (SELECT COUNT(*) FROM orders WHERE uid=? AND status='pending') AS n", uid, uid).n;
  }

  async fetch(req) {
    const u = new URL(req.url), p = u.pathname.replace(/^\/api/, ''), m = req.method;
    const ip = req.headers.get('cf-connecting-ip') || 'local';
    const body = m === 'POST' ? await req.json().catch(() => ({})) : {};
    try {
      if (m === 'GET') return J(await this.get(p, req, u));
      if (m !== 'POST') fail('Metodă nepermisă.', 405);
      this.limit(ip, 'w', 60, 10000);
      return J(await this.serial(() => this.post(p, req, body, ip)));
    } catch (e) {
      if (e instanceof HttpErr) return J({ error: e.message }, e.s);
      console.error(e); return J({ error: 'Eroare internă: ' + e.message }, 500);
    }
  }

  async get(p, req) {
    if (p === '/config') {
      const k = await this.keys();
      return { mode: this.env.STRIPE_SK ? 'stripe' : 'mock', stripePk: this.env.STRIPE_PK || null, event: EVENT, stock: this.rows('SELECT * FROM stock'), platformPub: k.pub, win: WIN, maxTickets: MAX_TICKETS, cap: CAP };
    }
    if (p === '/me') {
      const us = this.auth(req);
      return { user: this.pubUser(us), tickets: this.rows('SELECT id,tier,tname,face,version,fp,psig,status,price,scanned_at,gate FROM tickets WHERE owner=? ORDER BY created', us.id) };
    }
    if (p === '/listings') {
      this.expire();
      return this.rows("SELECT t.id,t.tname,t.face,t.price,t.version,t.status,u.short AS seller,u.name AS sname FROM tickets t JOIN users u ON u.id=t.owner WHERE t.status IN ('listed','locked') ORDER BY t.created")
        .map(r => ({ ...r, sname: r.sname.split(' ')[0] }));
    }
    let mm = p.match(/^\/tickets\/([\w-]+)\/history$/);
    if (mm) {
      return this.rows('SELECT h.v,h.price,h.at,u.short,u.name FROM history h JOIN users u ON u.id=h.owner WHERE h.tid=? ORDER BY h.v', mm[1])
        .map(r => ({ v: r.v, price: r.price, at: r.at, short: r.short, name: r.name.split(' ')[0] }));
    }
    if (p === '/ledger') return this.rows('SELECT i,body,hash FROM ledger ORDER BY i');
    if (p === '/anchors') return this.rows('SELECT i,t,n,root,digest,ots,calendar FROM anchors ORDER BY i');
    if (p === '/stats') return { stock: this.rows('SELECT * FROM stock'), users: this.one('SELECT COUNT(*) n FROM users').n, tickets: this.one('SELECT COUNT(*) n FROM tickets').n, ledger: this.one('SELECT COUNT(*) n FROM ledger').n };
    fail('Nu există.', 404);
  }

  async post(p, req, b, ip) {
    const env = this.env, stripeOn = !!env.STRIPE_SK;
    /* ---- cont ---- */
    if (p === '/signup') {
      this.limit(ip, 'signup', 10, 60000);
      const name = String(b.name || '').trim().slice(0, 60);
      if (name.length < 2) fail('Scrie numele complet.');
      const c = cnpParse(String(b.cnp || '')); if (c.err) fail(c.err);
      if (!/^\d{4,8}$/.test(String(b.pin || ''))) fail('PIN-ul are 4–8 cifre.');
      const id = await this.idToken(b.cnp);   // CNP-ul se oprește aici: nu e salvat și nu e logat
      if (this.one('SELECT id FROM users WHERE id=?', id)) fail('Această identitate are deja un cont. Un om, un cont. Folosește „Intră pe acest telefon”.', 409);
      const dev = await this.devKey(b.devicePub), salt = hex(rnd(16));
      this.run('INSERT INTO users VALUES(?,?,?,?,?,?,?,?,?)', id, 'id_' + id.slice(0, 10), name, c.age, salt, await this.pin(String(b.pin), salt), dev.jwk, dev.fp, iso());
      await this.ledger('CONT', null, { identitate: 'id_' + id.slice(0, 10), cheie_telefon: dev.fp });
      const us = this.one('SELECT * FROM users WHERE id=?', id);
      return { session: this.session(id), user: this.pubUser(us) };
    }
    if (p === '/login') {
      this.limit(ip, 'login', 8, 60000);
      const c = cnpParse(String(b.cnp || '')); if (c.err) fail(c.err);
      const id = await this.idToken(b.cnp), us = this.one('SELECT * FROM users WHERE id=?', id);
      if (!us || await this.pin(String(b.pin || ''), us.salt) !== us.pin) fail('CNP sau PIN greșit.', 401);
      const dev = await this.devKey(b.devicePub);
      if (dev.fp !== us.dev_fp) {
        // Telefon nou: cheia veche e revocată, biletele se re-semnează pe cheia nouă.
        this.run('UPDATE users SET dev_jwk=?,dev_fp=? WHERE id=?', dev.jwk, dev.fp, id);
        for (const t of this.rows("SELECT * FROM tickets WHERE owner=? AND status!='scanned'", id)) {
          t.fp = dev.fp; this.run('UPDATE tickets SET fp=?,psig=? WHERE id=?', dev.fp, await this.psign(this.tmsg(t)), t.id);
        }
        await this.ledger('TELEFON_NOU', null, { identitate: us.short, cheie_veche: us.dev_fp, cheie_noua: dev.fp });
      }
      return { session: this.session(id), user: this.pubUser({ ...us, dev_fp: dev.fp }) };
    }

    /* ---- cumpărare ---- */
    if (p === '/orders') {
      const us = this.auth(req), idem = String(b.idem || '');
      if (!/^[\w-]{8,64}$/.test(idem)) fail('Lipsește cheia de idempotență.');
      const ex = this.one('SELECT * FROM orders WHERE idem=?', idem);
      if (ex) { if (ex.uid !== us.id) fail('Cheie folosită de alt cont.', 409); return { order: ex.id, status: ex.status, pi: ex.pi, clientSecret: ex.cs, amount: ex.amount, replay: true }; }
      const tier = EVENT.tiers.find(t => t.id === b.tier); if (!tier) fail('Categorie necunoscută.');
      this.expire();
      if (this.heldBy(us.id) >= MAX_TICKETS) fail(`Limita e de ${MAX_TICKETS} bilete per identitate.`);
      if (this.run('UPDATE stock SET taken=taken+1 WHERE tier=? AND taken<total', tier.id) !== 1) fail('Sold out pentru această categorie.', 409);
      const id = rid('ord_', 10);
      let pi = 'pi_mock_' + rid('', 14), cs = null;
      try {
        if (stripeOn) {
          const r = await stripe(env, 'payment_intents', { amount: tier.price * 100, currency: 'ron', 'automatic_payment_methods[enabled]': 'true', 'automatic_payment_methods[allow_redirects]': 'never', 'metadata[order]': id, description: `${EVENT.name} · ${tier.name}` }, 'pi_' + idem);
          pi = r.id; cs = r.client_secret;
        }
      } catch (e) { this.run('UPDATE stock SET taken=taken-1 WHERE tier=?', tier.id); throw e; }
      this.run('INSERT INTO orders VALUES(?,?,?,?,?,?,?,?,?,?,?,?)', id, idem, 'buy', us.id, tier.id, null, tier.price, 'pending', pi, cs, null, now());
      return { order: id, status: 'pending', pi, clientSecret: cs, amount: tier.price, replay: false, left: this.one('SELECT total-taken AS l FROM stock WHERE tier=?', tier.id).l };
    }
    let mm = p.match(/^\/orders\/([\w-]+)\/confirm$/);
    if (mm) {
      const us = this.auth(req), o = this.one('SELECT * FROM orders WHERE id=? AND uid=?', mm[1], us.id);
      if (!o || o.kind !== 'buy') fail('Comandă inexistentă.', 404);
      if (o.status === 'paid') return { ticket: this.one('SELECT * FROM tickets WHERE id=?', o.ticket), replay: true };
      if (o.status !== 'pending') fail('Comanda a expirat. Stocul a fost eliberat.', 410);
      if (stripeOn) { const r = await stripe(env, 'payment_intents/' + o.pi, null, null, 'GET'); if (r.status !== 'succeeded') fail('Plata nu e confirmată încă (' + r.status + ').', 402); }
      const tier = EVENT.tiers.find(t => t.id === o.tier);
      const t = { id: rid('LF27-'), tier: tier.id, tname: tier.name, face: tier.price, owner: us.id, version: 1, fp: us.dev_fp };
      t.psig = await this.psign(this.tmsg(t));
      this.run("INSERT INTO tickets(id,tier,tname,face,owner,version,fp,psig,status,created) VALUES(?,?,?,?,?,?,?,?,'valid',?)", t.id, t.tier, t.tname, t.face, t.owner, 1, t.fp, t.psig, iso());
      this.run('INSERT INTO history VALUES(?,?,?,?,?)', t.id, 1, us.id, null, iso());
      this.run("UPDATE orders SET status='paid',ticket=? WHERE id=?", t.id, o.id);
      await this.ledger('EMITERE', t.id, { catre: us.short, v: 1, cheie: us.dev_fp, plata: o.pi });
      return { ticket: this.one('SELECT * FROM tickets WHERE id=?', t.id), replay: false };
    }

    /* ---- revânzare ---- */
    mm = p.match(/^\/tickets\/([\w-]+)\/(list|unlist|buy)$/);
    if (mm) {
      const us = this.auth(req), t = this.one('SELECT * FROM tickets WHERE id=?', mm[1]);
      if (!t) fail('Bilet inexistent.', 404);
      if (mm[2] === 'list') {
        if (t.owner !== us.id) fail('Nu e biletul tău.', 403);
        if (t.status !== 'valid') fail('Biletul nu poate fi listat acum.');
        const price = Math.floor(+b.price), mx = Math.floor(t.face * CAP);
        if (!(price >= 1 && price <= mx)) fail(`Prețul trebuie să fie între 1 și ${mx} RON (nominal + 10%).`);
        this.run("UPDATE tickets SET status='listed',price=? WHERE id=?", price, t.id);
        await this.ledger('LISTARE', t.id, { vanzator: us.short, pret: price });
        return { ok: true };
      }
      if (mm[2] === 'unlist') {
        if (t.owner !== us.id || t.status !== 'listed') fail('Nu poți retrage acest bilet acum.');
        this.run("UPDATE tickets SET status='valid',price=NULL WHERE id=?", t.id);
        await this.ledger('RETRAGERE', t.id, { vanzator: us.short });
        return { ok: true };
      }
      // buy
      const idem = String(b.idem || ''); if (!/^[\w-]{8,64}$/.test(idem)) fail('Lipsește cheia de idempotență.');
      const ex = this.one('SELECT * FROM orders WHERE idem=?', idem);
      if (ex) { if (ex.uid !== us.id) fail('Cheie folosită de alt cont.', 409); return { order: ex.id, status: ex.status, pi: ex.pi, clientSecret: ex.cs, amount: ex.amount, replay: true }; }
      if (await this.idToken(String(b.cnp || '')) !== us.id) fail('CNP-ul introdus nu corespunde contului tău. Revânzarea cere identitatea cumpărătorului.', 403);
      this.expire();
      const cur = this.one('SELECT * FROM tickets WHERE id=?', t.id);
      if (cur.owner === us.id) fail('Nu-ți poți cumpăra propriul bilet.');
      if (cur.status !== 'listed') fail('Biletul nu mai e disponibil (cumpărat sau rezervat de altcineva).', 409);
      if (this.heldBy(us.id) >= MAX_TICKETS) fail(`Ai deja ${MAX_TICKETS} bilete.`);
      this.run("UPDATE tickets SET status='locked',buyer=?,lock_until=? WHERE id=? AND status='listed'", us.id, now() + HOLD_MS, t.id);
      const id = rid('rs_', 10);
      let pi = 'pi_mock_' + rid('', 14), cs = null;
      try {
        if (stripeOn) {
          // capture_method=manual: banii sunt doar blocați pe card (escrow) până la transferul biletului
          const r = await stripe(env, 'payment_intents', { amount: cur.price * 100, currency: 'ron', capture_method: 'manual', 'automatic_payment_methods[enabled]': 'true', 'automatic_payment_methods[allow_redirects]': 'never', 'metadata[order]': id, 'metadata[ticket]': t.id, description: `Revânzare ${t.id}` }, 'pi_' + idem);
          pi = r.id; cs = r.client_secret;
        }
      } catch (e) { this.run("UPDATE tickets SET status='listed',buyer=NULL,lock_until=NULL WHERE id=?", t.id); throw e; }
      this.run('INSERT INTO orders VALUES(?,?,?,?,?,?,?,?,?,?,?,?)', id, idem, 'resale', us.id, cur.tier, t.id, cur.price, 'pending', pi, cs, null, now());
      return { order: id, status: 'pending', pi, clientSecret: cs, amount: cur.price, replay: false };
    }
    mm = p.match(/^\/resale\/([\w-]+)\/complete$/);
    if (mm) {
      const us = this.auth(req), o = this.one('SELECT * FROM orders WHERE id=? AND uid=?', mm[1], us.id);
      if (!o || o.kind !== 'resale') fail('Comandă inexistentă.', 404);
      if (o.status === 'paid') return { ticket: this.one('SELECT * FROM tickets WHERE id=?', o.tid), replay: true };
      if (o.status !== 'pending') fail('Rezervarea a expirat.', 410);
      if (stripeOn) { const r = await stripe(env, 'payment_intents/' + o.pi, null, null, 'GET'); if (r.status !== 'requires_capture' && r.status !== 'succeeded') fail('Banii nu sunt încă blocați în escrow (' + r.status + ').', 402); }
      const t = this.one('SELECT * FROM tickets WHERE id=?', o.tid);
      if (t.status !== 'locked' || t.buyer !== us.id) fail('Rezervarea biletului s-a pierdut.', 409);
      const seller = this.one('SELECT short FROM users WHERE id=?', t.owner).short;
      t.version += 1; t.owner = us.id; t.fp = us.dev_fp;
      this.run("UPDATE tickets SET version=?,owner=?,fp=?,psig=?,status='valid',price=NULL,buyer=NULL,lock_until=NULL WHERE id=?", t.version, t.owner, t.fp, await this.psign(this.tmsg(t)), t.id);
      this.run('INSERT INTO history VALUES(?,?,?,?,?)', t.id, t.version, us.id, o.amount, iso());
      this.run("UPDATE orders SET status='paid' WHERE id=?", o.id);
      await this.ledger('TRANSFER', t.id, { de_la: seller, catre: us.short, pret: o.amount, v: t.version, plata: o.pi });
      let captured = !stripeOn;
      if (stripeOn) { try { await stripe(env, `payment_intents/${o.pi}/capture`, {}, 'cap_' + o.id); captured = true; } catch (e) { console.error('capture', e.message); } }
      return { ticket: this.one('SELECT * FROM tickets WHERE id=?', t.id), captured, replay: false };
    }

    /* ---- poarta ---- */
    if (p === '/gate/scan') {
      this.limit(ip, 'gate', 40, 10000);
      const t0 = performance.now(), steps = []; let reason = null, name = null;
      const ck = (n, good, why) => { steps.push({ n, good }); if (!good && !reason) reason = why; return good; };
      const pr = String(b.payload || '').split('.');
      if (ck('Format valid', pr.length === 5 && pr[0] === 'CH1', 'Cod ilizibil sau care nu e un bilet Cheia.')) {
        const [, id, ver, w, sig] = pr, t = this.one('SELECT * FROM tickets WHERE id=?', id);
        if (ck('Biletul există în registru', !!t, 'Cod fantomă: acest bilet nu a fost emis niciodată.'))
        if (ck('Semnătura platformei pe bilet', await this.pverify(t.psig, this.tmsg(t)), 'Bilet falsificat.'))
        if (ck('Versiunea curentă a biletului', +ver === t.version, `Cod v${ver}, registrul are v${t.version}: biletul a fost revândut, codul vechi e revocat.`))
        if (ck('Nu e listat la revânzare', !['listed', 'locked'].includes(t.status), 'Biletul e scos la revânzare, deci nu poate intra.')) {
          const us = this.one('SELECT * FROM users WHERE id=?', t.owner);
          let good = false;
          try { const k = await crypto.subtle.importKey('jwk', JSON.parse(us.dev_jwk), EC, false, ['verify']); good = await crypto.subtle.verify(SG, k, unb64u(sig), enc.encode(`${id}|${ver}|${w}`)); } catch {}
          if (ck('Semnat de telefonul proprietarului actual', good, 'Semnătura nu e făcută cu cheia telefonului proprietarului: QR copiat sau telefon vechi.'))
          if (ck('Cod proaspăt (se rotește la 10 s)', Math.abs(Math.floor(now() / WIN) - +w) <= 1, `Cod vechi de ${(Math.floor(now() / WIN) - +w) * 10} s: probabil un screenshot.`))
          if (ck('Nu a mai intrat', this.run("UPDATE tickets SET status='scanned',scanned_at=?,gate=? WHERE id=? AND status='valid' AND version=?", iso(), String(b.gate || 'Poarta 3').slice(0, 20), id, t.version) === 1,
            `Deja intrat la ${t.scanned_at ? new Date(t.scanned_at).toLocaleTimeString('ro-RO', { timeZone: 'Europe/Bucharest' }) : '?'}, pe ${t.gate || 'altă poartă'}.`)) {
            name = us.name; await this.ledger('INTRARE', t.id, { poarta: String(b.gate || 'Poarta 3').slice(0, 20), v: t.version });
          }
        }
      }
      return { ok: !reason, reason, name, steps, ms: +(performance.now() - t0).toFixed(1) };
    }

    /* ---- ancorare publică (OpenTimestamps → Bitcoin) ---- */
    if (p === '/anchor') {
      const last = this.one('SELECT * FROM anchors ORDER BY i DESC LIMIT 1');
      if (!req.headers.get('x-cron') && last && now() - Date.parse(last.t) < 60000) fail('Ultima ancorare a fost acum mai puțin de un minut.', 429);
      const hs = this.rows('SELECT hash FROM ledger ORDER BY i').map(r => r.hash);
      if (!hs.length) fail('Registrul e gol.');
      if (last && last.n === hs.length && last.ots) return { skipped: true, anchor: last };
      const retry = last && last.n === hs.length;   // aceeași rădăcină, calendarul nu răspunsese data trecută
      const root = retry ? last.root : await merkle(hs);
      // Fișierul ancorat este textul rădăcinii; digest = SHA-256(rădăcină). Așa poate fi verificat pe opentimestamps.org.
      const digest = await sha(root);
      let ots = null, calendar = null;
      for (const cal of ['https://a.pool.opentimestamps.org', 'https://b.pool.opentimestamps.org', 'https://a.pool.eternitywall.com']) {
        try {
          const r = await fetch(cal + '/digest', { method: 'POST', body: unhex(digest), headers: { Accept: 'application/vnd.opentimestamps.v1', 'User-Agent': 'cheia-prototype' } });
          if (r.ok) { ots = hex(await r.arrayBuffer()); calendar = cal; break; }
        } catch {}
      }
      const i = retry ? last.i : (last ? last.i + 1 : 1);
      if (retry) this.run('UPDATE anchors SET ots=?,calendar=? WHERE i=?', ots, calendar, i);
      else this.run('INSERT INTO anchors VALUES(?,?,?,?,?,?,?)', i, iso(), hs.length, root, digest, ots, calendar);
      return { anchor: this.one('SELECT * FROM anchors WHERE i=?', i) };
    }
    fail('Nu există.', 404);
  }
}

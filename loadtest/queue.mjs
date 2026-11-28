#!/usr/bin/env node
// Test de încărcare pentru coada virtuală Cheia. Fără dependențe (Node 18+).
//
//   node loadtest/queue.mjs <URL> [--event lf27] [--users 2000] [--concurrency 200]
//        [--poll 2000] [--max-wait 120] [--org-key CHEIE --rate 50] [--out rezultate.json] [--label "..."]
//
// Fiecare utilizator virtual: intră în coadă (POST /api/queue/join), apoi verifică locul
// (GET /api/queue/status) la fiecare --poll ms, până primește permisul sau expiră --max-wait.
// Cu --org-key, scriptul pornește coada cu ritmul --rate și o oprește la final.
//
// Atenție la planul gratuit Cloudflare: ~100.000 de cereri pe zi. Un test cu 2.000 de utilizatori
// face aproximativ 2.000 × (1 + max-wait / poll) cereri. Pentru teste mari folosește `wrangler dev` local.
import { writeFileSync } from 'node:fs';

const args = process.argv.slice(2);
const opt = (k, d) => { const i = args.indexOf('--' + k); return i >= 0 ? args[i + 1] : d; };
const BASE = (args.find(a => /^https?:\/\//.test(a)) || 'http://127.0.0.1:8787').replace(/\/$/, '');
const EVENT = opt('event', 'lf27'), USERS = +opt('users', 2000), CONC = +opt('concurrency', 200);
const POLL = +opt('poll', 2000), MAXW = +opt('max-wait', 120) * 1000, ORGKEY = opt('org-key', ''), RATE = +opt('rate', 50);
const OUT = opt('out', ''), LABEL = opt('label', BASE.includes('127.0.0.1') || BASE.includes('localhost') ? 'local (wrangler dev)' : BASE);

const lat = { join: [], poll: [] }, errors = {}, positions = new Set(), waits = [];
let requests = 0, dup = 0, admitted = 0;
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function call(kind, url, init) {
  const t = performance.now(); requests++;
  try {
    const r = await fetch(url, init), j = await r.json().catch(() => ({}));
    lat[kind].push(performance.now() - t);
    if (!r.ok) { errors[r.status] = (errors[r.status] || 0) + 1; return null; }
    return j;
  } catch (e) { errors[e.code || 'net'] = (errors[e.code || 'net'] || 0) + 1; return null; }
}
async function org(body) {
  const r = await fetch(`${BASE}/api/org/events/${EVENT}`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-org-key': ORGKEY }, body: JSON.stringify(body) });
  if (!r.ok) throw new Error('org: ' + (await r.text()));
}
async function join() {
  const j = await call('join', `${BASE}/api/queue/join`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ event: EVENT }) });
  if (!j) return null;
  if (positions.has(j.pos)) dup++; positions.add(j.pos);
  return { ...j, t0: performance.now() };
}
async function waitTurn(j) {
  let st = j;
  while (!st.pass && performance.now() - j.t0 < MAXW) {
    await sleep(POLL * (0.8 + Math.random() * 0.4));
    st = (await call('poll', `${BASE}/api/queue/status?token=${encodeURIComponent(j.token)}`)) || st;
  }
  if (st.pass) { admitted++; waits.push((performance.now() - j.t0) / 1000); }
}
const pct = (a, p) => { if (!a.length) return 0; const s = [...a].sort((x, y) => x - y); return Math.round(s[Math.min(s.length - 1, Math.floor(p / 100 * s.length))]); };

if (/workers\.dev|https:/.test(BASE) && USERS > 3000) console.warn(`! ${USERS} utilizatori pe un Worker live pot consuma cota zilnică gratuită. Continui în 5 s…`), await sleep(5000);
if (ORGKEY) { await org({ queue: 'start', delaySec: 0, queueRate: RATE, ipLimit: 0 }); console.log(`coada pornită: ${RATE}/s`); }
console.log(`→ ${USERS} utilizatori, ${CONC} în paralel, poll ${POLL} ms, țintă ${BASE}, eveniment ${EVENT}`);
const T0 = performance.now(); let next = 0;
// Faza 1: toți utilizatorii intră în coadă cât de repede permite concurența (vârful de la deschidere).
const joined = [];
await Promise.all([...Array(CONC)].map(async () => { while (next < USERS) { next++; const j = await join(); if (j) joined.push(j); } }));
const joinSecs = (performance.now() - T0) / 1000;
console.log(`faza de intrare: ${joined.length} în ${joinSecs.toFixed(1)} s`);
// Faza 2: toți așteaptă în paralel și verifică locul periodic, ca niște browsere reale.
await Promise.all(joined.map(waitTurn));
const secs = (performance.now() - T0) / 1000;
if (ORGKEY) await org({ queue: 'off' }).catch(() => {});
const res = {
  label: LABEL, env: `Node ${process.version}, ${CONC} conexiuni paralele`, when: new Date().toISOString(),
  users: USERS, durationSec: +secs.toFixed(1), requests, errors: Object.values(errors).reduce((a, x) => a + x, 0), errorsBy: errors,
  joinRps: Math.round(joined.length / Math.max(joinSecs, 0.001)), joinPhaseSec: +joinSecs.toFixed(1),
  join: { p50: pct(lat.join, 50), p95: pct(lat.join, 95), p99: pct(lat.join, 99) },
  poll: { p50: pct(lat.poll, 50), p95: pct(lat.poll, 95), p99: pct(lat.poll, 99), n: lat.poll.length },
  admitted, dupPositions: dup, waitSec: { p50: pct(waits, 50), p95: pct(waits, 95), max: pct(waits, 100) },
  note: `Fiecare utilizator a intrat în coadă și a verificat locul la ~${POLL / 1000} s până la admitere (ritm ${ORGKEY ? RATE + '/s' : 'setat de organizator'}).`,
};
console.table({ join: res.join, poll: res.poll });
console.log(JSON.stringify(res, null, 2));
if (OUT) writeFileSync(OUT, JSON.stringify(res, null, 2));

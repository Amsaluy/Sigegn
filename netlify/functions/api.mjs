import { getStore } from '@netlify/blobs';
import crypto from 'node:crypto';

const SECRET = process.env.AUTH_SECRET;
const CURS = ['USD', 'GBP', 'SAR', 'KWD', 'JPY'];
const store = () => getStore({ name: 'sigegn', consistency: 'strong' });
const json = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { 'content-type': 'application/json' } });
const str = (v, n) => String(v ?? '').slice(0, n);
const num = v => { const n = parseFloat(v); return Number.isFinite(n) && n > 0 && n < 1e9 ? n : 0; };
const rid = () => crypto.randomBytes(6).toString('hex');

const mac = x => crypto.createHmac('sha256', SECRET).update(x).digest('base64url');
const sign = p => { const x = Buffer.from(JSON.stringify(p)).toString('base64url'); return x + '.' + mac(x); };
const verify = t => {
  try {
    const [x, s] = String(t).split('.'); const e = mac(x);
    if (s.length !== e.length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(e))) return null;
    const p = JSON.parse(Buffer.from(x, 'base64url')); return p.exp > Date.now() ? p : null;
  } catch { return null; }
};
const hash = (pw, salt) => crypto.scryptSync(pw, salt, 32).toString('hex');
const all = async prefix => {
  const s = store(); const { blobs } = await s.list({ prefix });
  return (await Promise.all(blobs.map(b => s.get(b.key, { type: 'json' })))).filter(Boolean);
};
const session = u => ({ token: sign({ uid: u.uid, exp: Date.now() + 30 * 864e5 }), uid: u.uid, name: u.name });

export default async (req) => {
  if (!SECRET) return json({ error: 'Server not configured: set the AUTH_SECRET environment variable.' }, 500);
  const path = new URL(req.url).pathname.replace(/^\/api\/?/, '').split('/').filter(Boolean);
  const m = req.method, s = store();
  const body = m === 'GET' ? {} : await req.json().catch(() => ({}));
  const me = verify((req.headers.get('authorization') || '').replace('Bearer ', ''));
  const need = () => me || null;

  if (path[0] === 'data' && m === 'GET')
    return json({ jobs: await all('jobs/'), bids: await all('bids/'), pros: await all('pros/') });

  if (path[0] === 'signup' && m === 'POST') {
    const email = str(body.email, 120).trim().toLowerCase(), pw = String(body.password || '');
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return json({ error: 'Enter a valid email.' }, 400);
    if (pw.length < 8) return json({ error: 'Password must be at least 8 characters.' }, 400);
    const key = 'users/' + encodeURIComponent(email);
    if (await s.get(key)) return json({ error: 'An account with this email already exists.' }, 409);
    const salt = crypto.randomBytes(16).toString('hex');
    const u = { uid: rid(), email, name: str(body.name, 60) || email.split('@')[0], salt, hash: hash(pw, salt) };
    await s.setJSON(key, u);
    return json(session(u));
  }

  if (path[0] === 'login' && m === 'POST') {
    const email = str(body.email, 120).trim().toLowerCase();
    const u = await s.get('users/' + encodeURIComponent(email), { type: 'json' });
    const ok = u && crypto.timingSafeEqual(Buffer.from(hash(String(body.password || ''), u.salt)), Buffer.from(u.hash));
    return ok ? json(session(u)) : json({ error: 'Wrong email or password.' }, 401);
  }

  if (!need()) return json({ error: 'Please sign in first.' }, 401);

  if (path[0] === 'jobs' && !path[1] && m === 'POST') {
    const budget = num(body.budget), title = str(body.title, 120).trim();
    if (!title || !budget || !CURS.includes(body.cur)) return json({ error: 'Title, budget and currency are required.' }, 400);
    const id = rid();
    const job = { id, title, cat: str(body.cat, 40), budget, cur: body.cur, desc: str(body.desc, 2000), uid: me.uid, won: null, ts: Date.now() };
    await s.setJSON('jobs/' + id, job); return json(job);
  }

  if (path[0] === 'jobs' && path[2] === 'accept' && m === 'POST') {
    const job = await s.get('jobs/' + path[1], { type: 'json' });
    if (!job) return json({ error: 'Job not found.' }, 404);
    if (job.uid !== me.uid) return json({ error: 'Only the job owner can accept a bid.' }, 403);
    const bid = await s.get('bids/' + str(body.won, 20), { type: 'json' });
    if (!bid || bid.jobId !== job.id) return json({ error: 'Bid not found.' }, 404);
    job.won = bid.id; await s.setJSON('jobs/' + job.id, job); return json(job);
  }

  if (path[0] === 'bids' && m === 'POST') {
    const job = await s.get('jobs/' + str(body.jobId, 20), { type: 'json' }), amt = num(body.amt);
    if (!job || job.won) return json({ error: 'This job is not open for bids.' }, 400);
    if (!amt) return json({ error: 'Enter a bid amount.' }, 400);
    const id = rid();
    const bid = { id, jobId: job.id, uid: me.uid, name: str(body.name, 60) || 'Contractor', amt, note: str(body.note, 500), ts: Date.now() };
    await s.setJSON('bids/' + id, bid); return json(bid);
  }

  if (path[0] === 'pros' && m === 'PUT') {
    const old = await s.get('pros/' + me.uid, { type: 'json' }) || {};
    const work = (Array.isArray(body.work) ? body.work : []).slice(0, 20).map(w => ({
      t: str(w.t, 100), d: str(w.d, 400), amt: num(w.amt), cur: CURS.includes(w.cur) ? w.cur : 'USD' }));
    const p = { id: me.uid, name: str(body.name, 60) || 'Contractor', cat: str(body.cat, 40), loc: str(body.loc, 60),
      rate: num(body.rate), cur: 'USD', lang: str(body.lang, 80),
      skills: (Array.isArray(body.skills) ? body.skills : []).slice(0, 12).map(x => str(x, 30)),
      bio: str(body.bio, 1000), rating: old.rating ?? 'New', jobs: old.jobs ?? 0, work };
    await s.setJSON('pros/' + me.uid, p); return json(p);
  }

  return json({ error: 'Not found.' }, 404);
};

export const config = { path: '/api/*' };

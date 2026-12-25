const crypto = require('crypto');
const SECRET = 'FBC25_APP_SECRET_v1';
const VERSION = 'victim-app-v1';

function sha(s){ return crypto.createHash('sha256').update(s).digest('hex'); }

module.exports = async (req, res) => {
  const u = new URL(req.url, 'http://localhost');
  const q = u.searchParams;
  const op = q.get('op') || 'info';
  const host = req.headers['x-forwarded-host'] || req.headers.host;
  const out = (code, obj, headers={}) => {
    res.statusCode = code;
    for (const [k,v] of Object.entries(headers)) res.setHeader(k, v);
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(obj));
  };
  const ck = (req.headers.cookie||'').split(/;\s*/).reduce((a,p)=>{const i=p.indexOf('='); if(i>0)a[p.slice(0,i)]=p.slice(i+1); return a;},{});
  const session = () => {
    const sid = ck.sid || '';
    const i = sid.lastIndexOf('.');
    if (i < 0) return null;
    const email = Buffer.from(sid.slice(0,i),'base64url').toString();
    if (sid.slice(i+1) !== sha(email + SECRET)) return null;
    return email;
  };
  if (op === 'info') return out(200, {
    served_by: VERSION, host, req_url: req.url, cookie: req.headers.cookie || null,
    VERCEL_ENV: process.env.VERCEL_ENV || null,
    VERCEL_URL: process.env.VERCEL_URL || null,
    VERCEL_BRANCH_URL: process.env.VERCEL_BRANCH_URL || null,
    VERCEL_PROJECT_PRODUCTION_URL: process.env.VERCEL_PROJECT_PRODUCTION_URL || null,
    VERCEL_GIT_COMMIT_REF: process.env.VERCEL_GIT_COMMIT_REF || null,
    VERCEL_GIT_COMMIT_SHA: process.env.VERCEL_GIT_COMMIT_SHA || null,
    VERCEL_GIT_COMMIT_MESSAGE: process.env.VERCEL_GIT_COMMIT_MESSAGE || null
  });
  if (op === 'magic-create') {
    const email = q.get('email') || 'alice@example.test';
    const token = sha(email + '|' + SECRET);
    const base = 'https://' + process.env.VERCEL_BRANCH_URL;
    return out(200, {served_by: VERSION, email, token,
      base_from_VERCEL_BRANCH_URL: base,
      link: base + '/api/app?op=magic-verify&email=' + encodeURIComponent(email) + '&token=' + token});
  }
  if (op === 'magic-verify') {
    const token = q.get('token') || '';
    const email = q.get('email') || '';
    if (!token) return out(400, {error: 'no_token', served_by: VERSION});
    if (token !== sha(email + '|' + SECRET)) return out(400, {error: 'invalid_token', served_by: VERSION});
    const sid = Buffer.from(email).toString('base64url') + '.' + sha(email + SECRET);
    return out(200, {ok: true, signed_in: true, account: email, served_by: VERSION},
      {'set-cookie': 'sid=' + sid + '; Path=/; HttpOnly'});
  }
  if (op === 'account') {
    const email = session(); if (!email) return out(401, {error: 'no_session', served_by: VERSION});
    return out(200, {served_by: VERSION, account: email, signed_in: true});
  }
  if (op === 'account-email') {
    const email = session(); if (!email) return out(401, {error: 'no_session', served_by: VERSION});
    let body = ''; for await (const c of req) body += c;
    let d = {}; try { d = JSON.parse(body || '{}'); } catch (e) {}
    if (!d.email) return out(400, {error: 'no_email', served_by: VERSION});
    const sid = Buffer.from(d.email).toString('base64url') + '.' + sha(d.email + SECRET);
    return out(200, {served_by: VERSION, email_changed: true, changed_from: email, email: d.email},
      {'set-cookie': 'sid=' + sid + '; Path=/; HttpOnly'});
  }
  return out(404, {error: 'unknown_op', served_by: VERSION});
};

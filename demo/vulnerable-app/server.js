/**
 * DEMO TARGET — intentionally vulnerable.
 * Run: node demo/vulnerable-app/server.js  →  http://127.0.0.1:4300
 *
 * Every vulnerability here exists solely so ExtremeVulnFinder can be
 * validated end-to-end in a safe, local, offline lab. Do not deploy.
 */
import http from 'node:http';

const users = new Map([['admin', 'S3cr3t-Admin!']]);

const page = (title, body) => `<!doctype html><html><head><title>${title}</title></head>
<body style="font-family:system-ui;background:#0f1117;color:#e6e6e6;padding:2rem">
<h1>VulnShop ${title}</h1>${body}</body></html>`;

const server = http.createServer((req, res) => {
  const url = new URL(req.url || '/', `http://${req.headers.host}`);
  const send = (status, html, headers = {}) => {
    res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8', ...headers });
    res.end(html);
  };

  // 1) Reflected XSS — reflects `q` unencoded
  if (url.pathname === '/search') {
    const q = url.searchParams.get('q') || '';
    return send(200, page('Search', `<p>Results for: ${q}</p><form action="/search"><input name="q"></form>`));
  }

  // 2) Error-based SQLi — quote in `id` produces a MySQL-style error
  if (url.pathname === '/product') {
    const id = url.searchParams.get('id') || '1';
    if (id.includes("'") || id.includes('"')) {
      return send(500, page('Error', `SQL syntax error near ''' at line 1 — You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version`));
    }
    return send(200, page('Product', `<p>Product #${id}</p>`));
  }

  // 3) SSTI — evaluates {{a*b}} via a tiny template engine
  if (url.pathname === '/report') {
    const tpl = url.searchParams.get('template') || 'Hello';
    const rendered = tpl.replace(/\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}/g, (_, a, b) => String(Number(a) * Number(b)));
    return send(200, page('Report', `<div>${rendered}</div>`));
  }

  // 4) Open redirect
  if (url.pathname === '/out') {
    const to = url.searchParams.get('url') || '/';
    res.writeHead(302, { Location: to });
    return res.end();
  }

  // 5) Missing auth on admin + reflective info disclosure
  if (url.pathname === '/admin') {
    return send(200, page('Admin', `<p>Total users: ${users.size}</p><p>DB: sqlite:///var/data/app.db</p>`));
  }

  // 6) Weak cookie + CORS reflection
  if (url.pathname === '/login') {
    const origin = req.headers.origin;
    const headers = {
      'Set-Cookie': 'session=demo-session-token; Path=/',
      'Access-Control-Allow-Origin': origin || '*',
      'Access-Control-Allow-Credentials': 'true',
    };
    return send(200, page('Login', '<form method="POST" action="/login"><input name="user"><input type="password" name="pass"><button>Sign in</button></form>'), headers);
  }

  // 7) Debug endpoint leaking env
  if (url.pathname === '/debug') {
    return send(200, page('Debug', `<pre>${JSON.stringify({ node: process.version, cwd: process.cwd(), token: 'demo-secret-token' }, null, 2)}</pre>`));
  }

  // 8) Parameterised endpoint used for CSRF detection demo
  if (url.pathname === '/account') {
    return send(200, page('Account', '<form method="POST" action="/account/update"><input name="email"><button>Update</button></form>'));
  }

  // 9) Intentionally exposed .env
  if (url.pathname === '/.env') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    return res.end('DB_PASSWORD=supersecret\nJWT_SECRET=demo-jwt-secret\n');
  }

  if (url.pathname === '/robots.txt') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    return res.end('User-agent: *\nDisallow: /admin\nDisallow: /debug\n');
  }

  return send(200, page('Home', '<p>Welcome</p><a href="/search?q=hello">Search</a> <a href="/product?id=1">Product</a> <a href="/login">Login</a> <a href="/admin">Admin</a>'));
});

const PORT = Number(process.env.PORT || 4300);
const HOST = process.env.HOST || '0.0.0.0';
server.listen(PORT, HOST, () => {
  console.log(`[demo-target] intentionally vulnerable app on http://${HOST}:${PORT}`);
});

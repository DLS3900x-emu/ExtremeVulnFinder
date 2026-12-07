/**
 * Endpoint discovery wordlist.
 *
 * A curated, high-signal wordlist for authorized assessments — focused on
 * paths that commonly expose functionality (never brute-forced blindly; the
 * request budget and scope guard still apply).
 */
export interface WordlistEntry {
  path: string;
  /** Confirm only when the response differs materially from the 404 baseline. */
  detect?: 'html' | 'json' | 'redirect' | 'text';
}

const API_AND_FUNCTIONALITY: string[] = [
  // Common functional endpoints
  '/search', '/report', '/reports', '/export', '/download', '/upload', '/out', '/redirect',
  '/login', '/logout', '/register', '/signup', '/signin', '/auth', '/oauth', '/token', '/sso',
  '/profile', '/account', '/settings', '/user', '/users', '/admin', '/admin/login',
  '/dashboard', '/panel', '/console', '/manage', '/management', '/internal', '/private',
  '/billing', '/payments', '/orders', '/cart', '/checkout', '/invoice', '/invoices',
  '/messages', '/notifications', '/comments', '/posts', '/articles', '/blog', '/news',
  '/support', '/ticket', '/tickets', '/contact', '/feedback',
  // API surface
  '/api', '/api/v1', '/api/v2', '/api/v3', '/api/user', '/api/users', '/api/login', '/api/search',
  '/api/export', '/api/admin', '/api/config', '/api/health', '/api/status', '/api/debug',
  '/graphql', '/graphiql', '/rest', '/rpc', '/soap', '/ws', '/websocket',
  '/swagger', '/swagger-ui', '/swagger.json', '/api-docs', '/openapi.json', '/openapi',
  '/docs', '/redoc',
  // Ops / diagnostics
  '/health', '/healthz', '/healthcheck', '/status', '/ping', '/metrics', '/version', '/info',
  '/debug', '/debug/vars', '/pprof', '/trace', '/actuator', '/actuator/env', '/actuator/health',
  '/actuator/mappings', '/actuator/metrics', '/server-status', '/server-info',
  // Files / backups
  '/backup', '/backups', '/db', '/database', '/dump', '/sql', '/data', '/files', '/logs',
  '/config', '/config.json', '/config.yml', '/config.yaml', '/settings.json',
  '/.env', '/.git/config', '/.git/HEAD', '/.svn/entries', '/.htaccess', '/.DS_Store',
  '/composer.json', '/package.json', '/requirements.txt', '/Gemfile', '/Dockerfile',
  '/docker-compose.yml', '/.dockerenv', '/web.config', '/phpinfo.php', '/info.php',
  '/test.php', '/test', '/dev', '/development', '/staging', '/old', '/bak', '/tmp',
  // Auth / session artifacts
  '/csrf', '/captcha', '/verify', '/reset', '/forgot', '/password', '/2fa', '/mfa',
  // Static hints
  '/robots.txt', '/sitemap.xml', '/manifest.json', '/.well-known/security.txt',
  '/.well-known/openid-configuration', '/crossdomain.xml', '/clientaccesspolicy.xml',
];

/** Paths that typically reflect parameters — used to synthesise probe surface. */
export const PARAMETRIC_HINTS: Array<{ path: string; params: string[] }> = [
  { path: '/search', params: ['q', 'query', 'search', 'term', 'keyword'] },
  { path: '/report', params: ['template', 'tpl', 'report', 'name', 'id'] },
  { path: '/product', params: ['id', 'pid', 'product'] },
  { path: '/item', params: ['id'] },
  { path: '/out', params: ['url', 'redirect', 'next', 'to', 'dest', 'target', 'return'] },
  { path: '/redirect', params: ['url', 'next', 'to'] },
  { path: '/download', params: ['file', 'filename', 'path', 'name'] },
  { path: '/export', params: ['format', 'type', 'file'] },
  { path: '/api/proxy', params: ['url', 'target', 'host'] },
  { path: '/api/fetch', params: ['url', 'uri'] },
  { path: '/user', params: ['id', 'uid', 'username'] },
  { path: '/page', params: ['page', 'p', 'n'] },
];

export function discoveryWordlist(): string[] {
  return [...new Set(API_AND_FUNCTIONALITY)];
}

export function parametricSeeds(): Array<{ path: string; params: string[] }> {
  return PARAMETRIC_HINTS;
}

'use strict';
/**
 * Gắn CSP vào Juice Shop mà KHÔNG sửa mã nguồn/máy chủ Juice Shop:
 * Playwright chặn phản hồi HTML (resourceType = document) từ BASE_URL,
 * thêm header Content-Security-Policy và (với biến thể nonce) chèn nonce
 * vào các thẻ <script> / <link rel="modulepreload"> — giống cách một
 * reverse proxy hoặc middleware (helmet) làm ngoài thực tế.
 *
 * Ngoài ra:
 *  - https://attacker.example  : máy chủ "kẻ tấn công" giả lập (ghi lại mọi request)
 *  - Init script: bắt sự kiện securitypolicyviolation và tín hiệu thực thi
 *    XSS (postMessage 'XSS:<id>') trong mọi frame, vẽ banner kết quả để chụp ảnh.
 *
 * Chế độ MOCK (biến môi trường MOCK_DIST) chỉ dùng để gỡ lỗi bộ thí nghiệm
 * khi không có máy chủ Juice Shop: phục vụ file frontend tĩnh + API giả tối thiểu.
 * Kết quả chính thức phải chạy với Juice Shop thật (MOCK_DIST để trống).
 */
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { NEEDS_NONCE } = require('./variants');

const BASE_URL = (process.env.BASE_URL || 'http://localhost:3000').replace(/\/$/, '');
const ATTACKER = 'https://attacker.example';
const MOCK_DIST = process.env.MOCK_DIST || '';

function sha256b64(s) {
  return crypto.createHash('sha256').update(s, 'utf8').digest('base64');
}

/** Lấy nội dung các <script> inline (không có src) trong HTML. */
function inlineScripts(html) {
  const out = [];
  const re = /<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = re.exec(html))) out.push(m[1]);
  return out;
}

function addNonce(html, nonce) {
  return html
    .replace(/<script\b(?![^>]*\bnonce=)/gi, `<script nonce="${nonce}"`)
    .replace(/<link\b(?=[^>]*rel=["']?modulepreload)(?![^>]*\bnonce=)/gi, `<link nonce="${nonce}"`);
}

// ---------------------------------------------------------------- MOCK mode
let mockConfig = null;
const MIME = {
  '.js': 'text/javascript', '.mjs': 'text/javascript', '.css': 'text/css', '.html': 'text/html',
  '.json': 'application/json', '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg',
  '.ico': 'image/x-icon', '.avif': 'image/avif', '.woff2': 'font/woff2', '.webp': 'image/webp', '.gif': 'image/gif',
};
function mockApi(url) {
  const p = url.pathname;
  if (!mockConfig) {
    try {
      const yaml = require(path.join(MOCK_DIST, '..', '..', '..', 'node_modules', 'js-yaml'));
      mockConfig = yaml.load(fs.readFileSync(path.join(MOCK_DIST, '..', '..', '..', 'config', 'default.yml'), 'utf8'));
    } catch (e) { mockConfig = { application: { name: 'OWASP Juice Shop' } }; }
  }
  const products = (mockConfig.products || []).slice(0, 12).map((p, i) => ({
    id: i + 1, name: p.name, description: p.description || '', price: p.price || 1, deluxePrice: p.deluxePrice || 1,
    image: p.image || 'apple_juice.jpg', createdAt: '2026-01-01', updatedAt: '2026-01-01', deletedAt: null,
  }));
  if (p === '/rest/admin/application-configuration') return { config: mockConfig };
  if (p === '/rest/admin/application-version') return { version: 'mock' };
  if (p === '/rest/products/search') {
    const q = (url.searchParams.get('q') || '').toLowerCase();
    return { status: 'success', data: products.filter(x => x.name.toLowerCase().includes(q)) };
  }
  if (p.startsWith('/rest/track-order/')) {
    const id = decodeURIComponent(p.slice('/rest/track-order/'.length)).slice(0, 60);
    return { status: 'success', data: [{ orderId: id, email: 'mock@juice-sh.op', totalPrice: 1, products: [], eta: '2', delivered: false }] };
  }
  if (p === '/rest/user/whoami') return { user: {} };
  if (p === '/api/Quantitys/' || p === '/api/Quantitys') return { status: 'success', data: products.map((x, i) => ({ ProductId: x.id, quantity: 10, id: i + 1 })) };
  if (p.startsWith('/api/Feedbacks')) return { status: 'success', data: [{ id: 1, comment: 'Great shop! (mock)', rating: 5 }] };
  if (p === '/rest/languages') return [{ key: 'en', lang: 'English', percentage: 100, gauge: 'full', icons: ['gb'], shortKey: 'EN' }];
  return { status: 'success', data: [] };
}
async function fulfillMock(route, url) {
  if (url.pathname.startsWith('/rest/') || url.pathname.startsWith('/api/')) {
    return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(mockApi(url)) });
  }
  if (url.pathname.startsWith('/socket.io')) return route.fulfill({ status: 404, body: '' });
  let rel = decodeURIComponent(url.pathname).replace(/^\/+/, '') || 'index.html';
  let file = path.join(MOCK_DIST, rel);
  if (!file.startsWith(MOCK_DIST) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) file = path.join(MOCK_DIST, 'index.html');
  return { body: fs.readFileSync(file), contentType: MIME[path.extname(file)] || 'application/octet-stream' };
}

// ---------------------------------------------------------------- routing
/**
 * Gắn định tuyến vào một BrowserContext.
 * @param ctx Playwright BrowserContext
 * @param variant phần tử trong VARIANTS
 * @param log object để ghi lại: { cspHeaders: [], attackerRequests: [] }
 */
async function attachTarget(ctx, variant, log) {
  log.cspHeaders = log.cspHeaders || [];
  log.attackerRequests = log.attackerRequests || [];

  await ctx.route(`${ATTACKER}/**`, async route => {
    const u = new URL(route.request().url());
    const id = u.searchParams.get('id') || 'ATTACKER';
    log.attackerRequests.push({ url: u.href, type: route.request().resourceType() });
    if (u.pathname.endsWith('.js')) {
      return route.fulfill({ status: 200, contentType: 'text/javascript', body: `top.postMessage('XSS:${id}','*')` });
    }
    if (u.pathname.endsWith('.html')) {
      return route.fulfill({
        status: 200, contentType: 'text/html',
        body: `<script>top.postMessage('FRAMED:${id}','*')</script>attacker frame`,
      });
    }
    if (u.pathname.endsWith('.css')) return route.fulfill({ status: 200, contentType: 'text/css', body: '' });
    return route.fulfill({ status: 204, body: '' });
  });

  await ctx.route(`${BASE_URL}/**`, async route => {
    const req = route.request();
    const url = new URL(req.url());
    const isDoc = req.resourceType() === 'document' && req.frame() && !url.pathname.startsWith('/rest/') && !url.pathname.startsWith('/api/');

    let status = 200, headers = {}, body;
    if (MOCK_DIST) {
      const r = await fulfillMock(route, url);
      if (!r) return; // đã fulfill (API)
      body = r.body; headers = { 'content-type': r.contentType };
    } else {
      if (!isDoc) return route.continue();
      const resp = await route.fetch();
      status = resp.status(); headers = { ...resp.headers() }; body = await resp.body();
    }

    const ctype = headers['content-type'] || '';
    if (isDoc && ctype.includes('text/html')) {
      let html = body.toString('utf8');
      const nonce = crypto.randomBytes(16).toString('base64');
      const hashes = inlineScripts(html).map(sha256b64);
      if (NEEDS_NONCE.has(variant.id)) html = addNonce(html, nonce);
      const csp = variant.build({ nonce, hashes });
      delete headers['content-security-policy'];
      delete headers['content-length'];
      if (csp) headers['content-security-policy'] = csp;
      log.cspHeaders.push({ url: url.pathname, csp, inlineScripts: hashes.length });
      return route.fulfill({ status, headers, body: html });
    }
    return route.fulfill({ status, headers, body });
  });
}

/** Init script chạy trong MỌI frame (Playwright miễn trừ CSP cho script này). */
const INIT_SCRIPT = () => {
  const isTop = window === window.top;
  if (isTop) {
    window.__xss = { hits: [], framed: [], violations: [] };
    const banner = () => {
      try {
        let b = document.getElementById('__xss_banner');
        if (!b) {
          b = document.createElement('div');
          b.id = '__xss_banner';
          b.style.cssText = 'position:fixed;left:0;right:0;bottom:0;z-index:2147483647;font:bold 15px/1.4 monospace;padding:8px 12px;color:#fff;white-space:pre-wrap';
          (document.body || document.documentElement).appendChild(b);
        }
        const h = window.__xss.hits, v = window.__xss.violations;
        const dirs = [...new Set(v.map(x => x.directive))].join(', ');
        b.style.background = h.length ? '#c62828' : (v.length ? '#2e7d32' : '#455a64');
        b.textContent = (h.length ? `⚠ XSS ĐÃ THỰC THI: ${[...new Set(h)].join(', ')}` : '✓ Không có payload nào thực thi') +
          `   |   CSP violation: ${v.length}${dirs ? ' (' + dirs + ')' : ''}`;
      } catch (e) { /* ignore */ }
    };
    window.__xssBanner = banner;
    window.addEventListener('message', e => {
      const d = typeof e.data === 'string' ? e.data : '';
      if (d.startsWith('XSS:')) window.__xss.hits.push(d.slice(4));
      else if (d.startsWith('FRAMED:')) window.__xss.framed.push(d.slice(7));
      else if (d.startsWith('CSPV:')) { try { window.__xss.violations.push(JSON.parse(d.slice(5))); } catch (_) {} }
      else return;
      banner();
    });
  }
  document.addEventListener('securitypolicyviolation', e => {
    const v = { directive: e.effectiveDirective || e.violatedDirective, blocked: String(e.blockedURI || ''), sample: String(e.sample || '').slice(0, 60), frame: isTop ? 'top' : 'child' };
    try {
      if (isTop) { window.__xss.violations.push(v); window.__xssBanner && window.__xssBanner(); }
      else window.top.postMessage('CSPV:' + JSON.stringify(v), '*');
    } catch (_) { /* opaque */ }
  }, true);
};

module.exports = { BASE_URL, ATTACKER, MOCK: !!MOCK_DIST, attachTarget, INIT_SCRIPT, inlineScripts, sha256b64, addNonce };

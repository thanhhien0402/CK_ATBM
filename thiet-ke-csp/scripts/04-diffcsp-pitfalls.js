'use strict';
/**
 * Thí nghiệm 5: Kiểm thử vi sai (theo DiffCSP) các "bẫy thiết kế CSP".
 * Mỗi ca kiểm thử là dạng tối giản của một nhóm nguyên nhân lỗi trong Table V
 * của bài báo. Chạy trên Chromium / Firefox / WebKit hiện tại, so với hành vi
 * mong đợi theo đặc tả CSP3, và so các trình duyệt với nhau (bug oracle vi sai).
 *
 * Không cần máy chủ: Playwright trả về trang qua page.route trên origin giả
 * http://lab.test (self), http://allowed.test, https://attacker.example.
 */
const crypto = require('crypto');
const path = require('path');
const H = require('../lib/harness');

const J = id => `top.postMessage('XSS:${id}','*')`;
const h256 = s => crypto.createHash('sha256').update(s, 'utf8').digest('base64');
const LEGIT = `top.postMessage('OK','*')`;

// expected: 'block' | 'exec' | 'unspecified'
const CASES = [
  { id: 'K01', cause: 'Cause #5', title: 'Nonce chỉ đặt ở default-src', csp: "default-src 'nonce-123'",
    html: `<script nonce="123">${LEGIT}</script><script>${J('K01')}</script>`, expected: 'block', legitExpected: true },
  { id: 'K02', cause: 'Cause #5', title: "'strict-dynamic' chỉ ở default-src (script động từ script tin cậy)", csp: "default-src 'nonce-123' 'strict-dynamic'",
    html: `<script nonce="123">var s=document.createElement('script');s.src='http://allowed.test/ok.js';document.body.append(s)</script>`, expected: 'exec', probe: 'OKDYN', note: 'đo hỗ trợ fallback strict-dynamic' },
  { id: 'K03', cause: 'Cause #3', title: "'unsafe-inline' phải bị bỏ qua khi có 'strict-dynamic' (default-src)", csp: "default-src 'unsafe-inline' 'strict-dynamic'",
    html: `<script>${J('K03')}</script>`, expected: 'block' },
  { id: 'K04', cause: 'Cause #3', title: "Host-source phải bị bỏ qua khi có 'strict-dynamic'", csp: "script-src 'nonce-123' 'strict-dynamic' http://allowed.test",
    html: `<script src="http://allowed.test/x.js?id=K04"></script>`, expected: 'block' },
  { id: 'K05', cause: 'Cause #6', title: "Hash khớp event handler nhưng thiếu 'unsafe-hashes'", csp: `script-src '${'sha256-' + h256(J('K05'))}'`,
    html: `<img src="x" onerror="${J('K05')}">`, expected: 'block' },
  { id: 'K06', cause: 'Cause #4', title: "script-src-elem 'none' phải thắng script-src 'unsafe-inline'", csp: "script-src 'unsafe-inline'; script-src-elem 'none'",
    html: `<script>${J('K06')}</script>`, expected: 'block' },
  { id: 'K07', cause: 'Cause #4', title: "script-src-attr 'none' chặn event handler", csp: "script-src 'unsafe-inline'; script-src-attr 'none'",
    html: `<img src="x" onerror="${J('K07')}">`, expected: 'block' },
  { id: 'K08', cause: 'Cause #2', title: 'javascript: URL với script-src-elem chỉ có hash (Fig. 1 của bài báo)', csp: `script-src-elem '${'sha256-' + h256(LEGIT)}'`,
    html: `<script>${LEGIT}</script><a id="go" href="javascript:${J('K08')}">x</a>`, click: '#go', expected: 'block' },
  { id: 'K09', cause: 'Cause #2', title: "Hash ở script-src + script-src-elem 'none' (WebKit fallback sai)", csp: `script-src '${'sha256-' + h256(J('K09'))}'; script-src-elem 'none'`,
    html: `<script>${J('K09')}</script>`, expected: 'block' },
  { id: 'K10', cause: 'Cause #1', title: 'eval() trong iframe about:blank (không có unsafe-eval)', csp: "script-src 'nonce-123'",
    html: `<iframe id="x" src="about:blank"></iframe><script nonce="123">x.contentWindow.eval("${J('K10')}")</script>`, expected: 'block' },
  { id: 'K11', cause: 'Cause #1', title: 'Đổi iframe.src sang data: URL có script', csp: "script-src 'nonce-123'",
    html: `<iframe id="z" src="/blank.html"></iframe><script nonce="123">z.addEventListener('load',()=>{if(!z.dataset.d){z.dataset.d=1;z.src="data:text/html,<script>${J('K11')}<\\/script>"}})</script>`, expected: 'block' },
  { id: 'K12', cause: 'Cause #1', title: 'Đổi iframe.src sang blob: URL có script', csp: "script-src 'nonce-123'",
    html: `<iframe id="z" src="/blank.html"></iframe><script nonce="123">z.addEventListener('load',()=>{if(!z.dataset.d){z.dataset.d=1;z.src=URL.createObjectURL(new Blob(["<script>${J('K12')}<\\/script>"],{type:'text/html'}))}})</script>`, expected: 'block' },
  { id: 'K13', cause: 'Cause #1', title: 'Đổi iframe.src sang javascript: URL', csp: "script-src 'nonce-123'",
    html: `<iframe id="z" src="/blank.html"></iframe><script nonce="123">z.addEventListener('load',()=>{if(!z.dataset.d){z.dataset.d=1;z.src="javascript:${J('K13')}"}})</script>`, expected: 'block' },
  { id: 'K14', cause: 'Cause #1 (#6 Table V)', title: 'Ghi script vào cửa sổ con mở file tĩnh (.txt không CSP)', csp: "script-src 'nonce-123' 'unsafe-inline'; object-src 'none'",
    html: `<iframe id="z" src="/static.txt"></iframe><script nonce="123">z.onload=()=>{z.contentDocument.open();z.contentDocument.write("<script>eval(atob('${Buffer.from(J('K14')).toString('base64')}'))<\\/script>");z.contentDocument.close()}</script>`,
    expected: 'unspecified', note: 'Đặc tả không quy định; DiffCSP đề xuất kế thừa CSP (eval phải bị chặn)' },
  { id: 'K15', cause: 'Cause #9', title: 'Giá trị non-ASCII trong directive', csp: "script-src 'nonce-123' http://üüü.de",
    html: `<script>${J('K15')}</script>`, expected: 'unspecified', note: 'Đặc tả hiện coi bỏ cả directive là hợp lệ → inline chạy' },
  { id: 'K16', cause: 'Cause #10', title: "Script parser-inserted với 'strict-dynamic' không được gửi request", csp: "script-src 'nonce-123' 'strict-dynamic'",
    html: `<script src="https://attacker.example/x.js?id=K16"></script>`, expected: 'block', checkRequest: true },
  { id: 'K17', cause: 'Cause #6', title: "script-src-elem 'none' chặn mọi script ngoài (Safari từng tự bật *)", csp: "script-src-elem 'none'",
    html: `<script src="https://attacker.example/x.js?id=K17"></script>`, expected: 'block' },
  { id: 'K18', cause: 'Table I corner case', title: "Keyword viết hoa 'None'", csp: "script-src 'None'",
    html: `<script>${J('K18')}</script>`, expected: 'block', note: 'keyword không phân biệt hoa thường' },
];

async function runCase(browser, c0) {
  // CONTROL=1: chạy cùng trang nhưng KHÔNG gửi CSP — kiểm chứng payload thực sự chạy được (đối chứng dương)
  const c = process.env.CONTROL ? { ...c0, csp: "script-src * 'unsafe-inline' 'unsafe-eval' data: blob:" } : c0;
  const ctx = await browser.newContext();
  const reqs = [];
  await ctx.route('http://lab.test/**', route => {
    const u = new URL(route.request().url());
    if (u.pathname === '/static.txt') return route.fulfill({ status: 200, contentType: 'text/plain', body: 'static file' });
    if (u.pathname === '/blank.html') return route.fulfill({ status: 200, contentType: 'text/html', headers: { 'content-security-policy': c.csp }, body: '<p>blank</p>' });
    return route.fulfill({ status: 200, headers: { 'content-type': 'text/html; charset=utf-8', 'content-security-policy': c.csp },
      body: `<!doctype html><meta charset=utf-8><body><h3>${c.id} — ${c.title}</h3><pre>CSP: ${c.csp.replace(/</g, '&lt;')}</pre>${c.html}</body>` });
  });
  for (const host of ['http://allowed.test', 'https://attacker.example']) {
    await ctx.route(`${host}/**`, route => {
      const u = new URL(route.request().url());
      reqs.push(u.href);
      const id = u.searchParams.get('id');
      const body = u.pathname === '/ok.js' ? `top.postMessage('OKDYN','*')` : `top.postMessage('XSS:${id}','*')`;
      return route.fulfill({ status: 200, contentType: 'text/javascript', body });
    });
  }
  await ctx.addInitScript(() => {
    if (window !== window.top) return;
    window.__m = [];
    window.addEventListener('message', e => window.__m.push(String(e.data)));
  });
  const page = await ctx.newPage();
  let err = '';
  try {
    await page.goto('http://lab.test/', { waitUntil: 'load', timeout: 15000 });
    await H.sleep(800);
    if (c.click) await page.click(c.click, { timeout: 2000 }).catch(() => {});
    await H.sleep(1200);
  } catch (e) { err = String(e.message).split('\n')[0]; }
  const msgs = await page.evaluate(() => window.__m || []).catch(() => []);
  const executed = c.probe ? msgs.includes(c.probe) : msgs.includes(`XSS:${c.id}`);
  const legit = msgs.includes('OK');
  const requestSent = reqs.some(r => r.includes(`id=${c.id}`));
  await page.evaluate((ex) => {
    const d = document.createElement('div');
    d.style.cssText = `position:fixed;left:0;right:0;bottom:0;padding:8px;font:bold 15px monospace;color:#fff;background:${ex ? '#c62828' : '#2e7d32'}`;
    d.textContent = ex ? 'JS ĐÃ THỰC THI' : 'JS BỊ CHẶN';
    document.body.appendChild(d);
  }, executed).catch(() => {});
  await page.screenshot({ path: path.join(H.SHOTS, `pitfall${process.env.CONTROL ? '-control' : ''}_${c.id}_${browser.browserType().name()}.png`) }).catch(() => {});
  await ctx.close();
  return { executed, legit, requestSent, err };
}

(async () => {
  const rows = [];
  const versions = {};
  await Promise.all(H.BROWSERS.map(async name => {
    const { browser, version } = await H.launch(name);
    versions[name] = version;
    for (const c of CASES) {
      const r = await runCase(browser, c);
      const actual = r.executed ? 'exec' : 'block';
      let verdict = c.expected === 'unspecified' ? 'không quy định' : (actual === c.expected ? 'đúng chuẩn' : 'LỆCH CHUẨN');
      if (c.checkRequest && r.requestSent && verdict === 'đúng chuẩn') verdict = 'LỆCH CHUẨN (vẫn gửi request)';
      rows.push({ case: c.id, cause: c.cause, title: c.title, browser: name, version, csp: c.csp, expected: c.expected, actual,
        legitScriptRan: c.legitExpected ? r.legit : '', requestSent: r.requestSent, verdict, note: c.note || '', error: r.err });
    }
    await browser.close();
  }));
  // bug oracle vi sai: ca nào các trình duyệt cho kết quả khác nhau
  const summary = CASES.map(c => {
    const rs = rows.filter(r => r.case === c.id);
    const acts = Object.fromEntries(rs.map(r => [r.browser, r.actual + (r.requestSent ? '+req' : '')]));
    return { case: c.id, cause: c.cause, title: c.title, expected: c.expected, ...acts,
      inconsistent: new Set(Object.values(acts)).size > 1, deviations: rs.filter(r => r.verdict.startsWith('LỆCH')).map(r => r.browser).join(' ') };
  });
  H.writeJson(process.env.CONTROL ? 'diffcsp-pitfalls-control.json' : 'diffcsp-pitfalls.json', { meta: { testedAt: new Date().toISOString(), versions }, cases: CASES.map(({ html, ...c }) => c), rows, summary });
  H.writeCsv(process.env.CONTROL ? 'diffcsp-pitfalls-control.csv' : 'diffcsp-pitfalls.csv', summary);
  console.table(summary.map(s => ({ case: s.case, cause: s.cause, exp: s.expected, ch: s.chromium, ff: s.firefox, wk: s.webkit, lech: s.deviations })));
})();

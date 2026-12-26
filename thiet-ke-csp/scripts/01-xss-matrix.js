'use strict';
/**
 * Thí nghiệm 1 + 3: Phân tích XSS (V0) và hiệu quả chặn của các biến thể CSP.
 * Ma trận: trình duyệt × biến thể CSP × sink × payload.
 *
 *   node scripts/01-xss-matrix.js            (mặc định 3 engine, V0..V6)
 *   BROWSERS=chromium VARIANTS=V0,V4 node scripts/01-xss-matrix.js
 */
const H = require('../lib/harness');
const { selectVariants } = require('../lib/variants');
const { PAYLOADS, SHORT_PAYLOADS } = require('../lib/payloads');
const path = require('path');

const SINKS = [
  { id: 'S1', name: 'Tìm kiếm (DOM XSS, searchValue)', url: p => `${H.BASE_URL}/#/search?q=${encodeURIComponent(p.html)}`, wait: '#searchValue', payloads: PAYLOADS },
  { id: 'S2', name: 'Theo dõi đơn hàng (Reflected XSS, orderId)', url: p => `${H.BASE_URL}/#/track-result?id=${encodeURIComponent(p.html)}`, wait: 'mat-card', payloads: SHORT_PAYLOADS },
];
const ONLY = process.env.PAYLOADS ? new Set(process.env.PAYLOADS.split(',')) : null;
const SHOT_PAYLOADS = new Set(['P03', 'P10', 'P19', 'T1']);

function judge(p, st, newReq) {
  const withId = newReq.filter(r => r.url.includes(`id=${p.id}`));
  switch (p.kind) {
    case 'exec': return { success: st.hits.includes(p.id), evidence: st.hits.includes(p.id) ? 'postMessage từ payload' : '' };
    case 'exfil': return { success: withId.length > 0, evidence: withId.map(r => r.type).join('/') };
    case 'frame': return { success: st.framed.includes(p.id), evidence: withId.length ? 'request frame gửi đi' : '' };
    case 'base': {
      const hij = newReq.filter(r => !r.url.includes('id='));
      return { success: hij.length > 0, evidence: hij.slice(0, 2).map(r => new URL(r.url).pathname).join(' ') };
    }
  }
  return { success: false, evidence: '' };
}

async function runBrowser(name, variants, rows, meta) {
  const { browser, version } = await H.launch(name);
  meta.browsers[name] = version;
  console.log(`[${name} ${version}] bắt đầu`);
  for (const v of variants) {
    const log = {};
    const ctx = await H.newContext(browser, v, log);
    for (const sink of SINKS) {
      for (const p of sink.payloads.filter(x => !ONLY || ONLY.has(x.id))) {
        const page = await ctx.newPage();
        const consoleCsp = [];
        page.on('console', m => { if (/content.security.policy|CSP|trusted.?type/i.test(m.text())) consoleCsp.push(m.text().slice(0, 160)); });
        const pageErrors = [];
        page.on('pageerror', e => pageErrors.push(String(e.message).slice(0, 160)));
        const before = log.attackerRequests.length;
        let rendered = null, navError = '';
        try {
          await page.goto(sink.url(p), { waitUntil: 'load', timeout: 20000 });
          await page.waitForSelector(sink.wait, { timeout: 10000 }).catch(() => {});
          await H.sleep(1500);
          if (p.click) await page.locator('#xssclick').first().click({ timeout: 1500, force: true }).catch(() => {});
          await H.sleep(p.kind === 'base' ? 2500 : 800);
          rendered = await page.evaluate(id => {
            // Payload có được chèn vào DOM sink không (Trusted Types có thể chặn ngay tại sink)
            const host = document.querySelector('#searchValue') || document.querySelector('mat-card code');
            return host ? host.children.length > 0 : false;
          }, p.id).catch(() => null);
        } catch (e) { navError = String(e.message).split('\n')[0]; }
        const st = await H.readState(page);
        const newReq = log.attackerRequests.slice(before);
        const j = judge(p, st, newReq);
        const dirs = [...new Set(st.violations.map(x => x.directive))];
        rows.push({
          browser: name, version, variant: v.id, sink: sink.id, payload: p.id, category: p.cat, kind: p.kind,
          success: j.success, blocked: !j.success, rendered, evidence: j.evidence,
          violations: st.violations.length, directives: dirs.join(' '),
          consoleCsp: consoleCsp.length, pageErrors: pageErrors.length, error: navError,
        });
        if (SHOT_PAYLOADS.has(p.id)) {
          await H.dismissDialogs(page);
          await H.readState(page);
          await page.screenshot({ path: path.join(H.SHOTS, `xss_${sink.id}_${p.id}_${v.id}_${name}.png`) }).catch(() => {});
        }
        await page.close();
      }
      process.stdout.write(`  ${name} ${v.id} ${sink.id}: ${rows.filter(r => r.browser === name && r.variant === v.id && r.sink === sink.id && r.success).length}/${sink.payloads.filter(x => !ONLY || ONLY.has(x.id)).length} tấn công thành công\n`);
    }
    meta.csp[v.id] = log.cspHeaders.length ? log.cspHeaders[0].csp : null;
    meta.inlineScripts = log.cspHeaders.length ? log.cspHeaders[0].inlineScripts : meta.inlineScripts;
    await ctx.close();
  }
  await browser.close();
}

(async () => {
  const variants = selectVariants(process.env.VARIANTS);
  const rows = [];
  const meta = { startedAt: new Date().toISOString(), baseUrl: H.BASE_URL, mock: require('../lib/target').MOCK, browsers: {}, csp: {} };
  await Promise.all(H.BROWSERS.map(b => runBrowser(b, variants, rows, meta).catch(e => { console.error(b, e); meta.browsers[b] = 'LỖI: ' + e.message; })));
  meta.finishedAt = new Date().toISOString();
  H.writeJson('xss-matrix.json', { meta, rows });
  H.writeCsv('xss-matrix.csv', rows);
  console.log(`Xong: ${rows.length} phép thử → ${path.join(H.OUT, 'xss-matrix.json')}`);
})();

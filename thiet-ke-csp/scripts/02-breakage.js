'use strict';
/**
 * Thí nghiệm 2: Mức "hỏng chức năng" (breakage) của từng biến thể CSP.
 * Một CSP hiệu quả phải vừa chặn XSS vừa KHÔNG làm hỏng ứng dụng hợp lệ.
 *
 * Tài khoản đăng nhập là tài khoản mặc định công khai của Juice Shop chạy cục bộ
 * (đổi bằng biến môi trường JS_ADMIN_EMAIL / JS_ADMIN_PASSWORD nếu cần).
 */
const path = require('path');
const H = require('../lib/harness');
const { selectVariants } = require('../lib/variants');
const { MOCK } = require('../lib/target');

const ADMIN_EMAIL = process.env.JS_ADMIN_EMAIL || 'admin@juice-sh.op';
const ADMIN_PASS = process.env.JS_ADMIN_PASSWORD || 'admin123';

const CHECKS = [
  {
    id: 'B1', name: 'Giao diện Angular tải được', run: async page => {
      await page.goto(`${H.BASE_URL}/#/`, { waitUntil: 'load' });
      await page.waitForSelector('app-navbar', { timeout: 15000 }).catch(() => {});
      return page.evaluate(() => { const n = document.querySelector('app-navbar'); return !!n && n.children.length > 0; });
    },
  },
  {
    id: 'B2', name: 'Danh sách sản phẩm hiển thị', run: async page => {
      await page.waitForSelector('mat-card, .mat-mdc-card', { timeout: 12000 }).catch(() => {});
      return (await page.locator('mat-card, .mat-mdc-card').count()) > 0;
    },
  },
  {
    id: 'B3', name: "Cookie consent (script inline #1)", run: async page => {
      await H.sleep(1500);
      return page.locator('.cc-window').first().isVisible().catch(() => false);
    },
  },
  {
    id: 'B4', name: 'CSS chính được bật (script inline #2)', run: async page =>
      page.evaluate(() => { const l = document.querySelector('link[href="styles.css"]'); return !!l && l.media === 'all'; }),
  },
  {
    id: 'B5', name: 'Tìm kiếm hợp lệ hiển thị từ khóa', shot: 'search', run: async page => {
      await page.goto(`${H.BASE_URL}/#/search?q=apple`, { waitUntil: 'load' });
      await page.waitForSelector('#searchValue', { timeout: 12000 }).catch(() => {});
      await H.sleep(800);
      return (await page.locator('#searchValue').first().textContent().catch(() => '') || '').toLowerCase().includes('apple');
    },
  },
  {
    id: 'B6', name: 'Trang About (lazy chunk, carousel)', shot: 'about', run: async page => {
      await page.goto(`${H.BASE_URL}/#/about`, { waitUntil: 'load' });
      await page.waitForSelector('app-about mat-card, app-about h1', { timeout: 12000 }).catch(() => {});
      return (await page.locator('app-about mat-card, app-about h1').count()) > 0;
    },
  },
  {
    id: 'B7', name: 'Đăng nhập (form + REST API)', realOnly: true, run: async (page, ctx) => {
      await page.goto(`${H.BASE_URL}/#/login`, { waitUntil: 'load' });
      await page.waitForSelector('#email', { timeout: 12000 });
      await H.sleep(800);
      await page.locator('#email').click();
      await page.locator('#email').pressSequentially(ADMIN_EMAIL, { delay: 15 });
      await page.locator('#password').click();
      await page.locator('#password').pressSequentially(ADMIN_PASS, { delay: 15 });
      await page.locator('#password').press('Tab');
      const btn = page.locator('#loginButton');
      await btn.waitFor({ state: 'visible', timeout: 5000 });
      const respP = page.waitForResponse(r => r.url().includes('/rest/user/login'), { timeout: 10000 }).catch(() => null);
      await btn.click({ timeout: 5000, force: true });
      const resp = await respP;
      await H.sleep(1500);
      const token = await page.evaluate(() => !!localStorage.getItem('token')).catch(() => false);
      const cookieTok = (await page.context().cookies()).some(c => c.name === 'token');
      page.__b7 = `response=${resp ? resp.status() : 'none'} localStorage=${token} cookie=${cookieTok} url=${page.url().split('#')[1] || ''}`;
      return !!resp && resp.status() === 200 && (token || cookieTok);
    },
  },
];

(async () => {
  const variants = selectVariants(process.env.VARIANTS);
  const rows = [];
  const meta = { startedAt: new Date().toISOString(), mock: MOCK, browsers: {} };
  await Promise.all(H.BROWSERS.map(async name => {
    const { browser, version } = await H.launch(name);
    meta.browsers[name] = version;
    for (const v of variants) {
      const log = {};
      const ctx = await H.newContext(browser, v, log);
      const page = await ctx.newPage();
      const errors = [];
      page.on('pageerror', e => errors.push(String(e.message).slice(0, 200)));
      const consoleCsp = [];
      page.on('console', m => { if (/content.security.policy|CSP|trusted.?type/i.test(m.text())) consoleCsp.push(m.text().slice(0, 200)); });
      const res = {};
      for (const c of CHECKS) {
        if (c.realOnly && MOCK) { res[c.id] = 'n/a'; continue; }
        let ok = false;
        try { ok = !!(await c.run(page)); } catch (e) { ok = false; if (c.id === 'B7') page.__b7 = 'lỗi: ' + String(e.message).split('\n')[0].slice(0, 120); }
        res[c.id] = ok;
        if (c.id === 'B7') res.B7detail = page.__b7 || '';
        if (c.id === 'B3') {
          await H.readState(page);
          await page.screenshot({ path: path.join(H.SHOTS, `breakage_home_${v.id}_${name}.png`) }).catch(() => {});
        }
        if (c.id === 'B7') { await H.readState(page); await page.screenshot({ path: path.join(H.SHOTS, `breakage_login_${v.id}_${name}.png`) }).catch(() => {}); }
        if (c.shot) {
          await H.readState(page);
          await page.screenshot({ path: path.join(H.SHOTS, `breakage_${c.shot}_${v.id}_${name}.png`) }).catch(() => {});
        }
      }
      const st = await H.readState(page);
      const applicable = CHECKS.filter(c => res[c.id] !== 'n/a');
      const failed = applicable.filter(c => res[c.id] !== true);
      rows.push({
        browser: name, version, variant: v.id, ...res,
        passed: applicable.length - failed.length, total: applicable.length,
        breakageRate: +(failed.length / applicable.length).toFixed(3),
        failedChecks: failed.map(c => c.id).join(' '),
        violations: st.violations.length,
        violatedDirectives: [...new Set(st.violations.map(x => x.directive))].join(' '),
        consoleCsp: consoleCsp.length, pageErrors: errors.length,
        sampleError: (errors[0] || consoleCsp[0] || '').slice(0, 160),
      });
      console.log(`${name} ${v.id}: ${applicable.length - failed.length}/${applicable.length} chức năng OK, violation=${st.violations.length}`);
      await ctx.close();
    }
    await browser.close();
  }));
  meta.checks = CHECKS.map(c => ({ id: c.id, name: c.name, realOnly: !!c.realOnly }));
  meta.finishedAt = new Date().toISOString();
  H.writeJson('breakage.json', { meta, rows });
  H.writeCsv('breakage.csv', rows);
})();

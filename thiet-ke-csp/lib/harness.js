'use strict';
const fs = require('fs');
const path = require('path');
const pw = require('@playwright/test');
const { attachTarget, INIT_SCRIPT, BASE_URL } = require('./target');

const ROOT = path.resolve(__dirname, '..');
const OUT = path.resolve(process.env.OUT_DIR || path.join(ROOT, '..', 'results', 'thiet-ke-csp'));
const SHOTS = path.join(OUT, 'screenshots');
fs.mkdirSync(SHOTS, { recursive: true });

const BROWSERS = (process.env.BROWSERS || 'chromium,firefox,webkit').split(',').map(s => s.trim()).filter(Boolean);
const sleep = ms => new Promise(r => setTimeout(r, ms));

async function launch(name) {
  const b = await pw[name].launch({ headless: process.env.HEADED ? false : true });
  return { browser: b, name, version: b.version() };
}

async function newContext(browser, variant, log) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 }, ignoreHTTPSErrors: true });
  // Ẩn hộp thoại chào mừng của Juice Shop để ảnh chụp rõ (không ảnh hưởng CSP)
  await ctx.addCookies([{ name: 'welcomebanner_status', value: 'dismiss', url: BASE_URL }]);
  await ctx.addInitScript(INIT_SCRIPT);
  await attachTarget(ctx, variant, log);
  return ctx;
}

/** Đóng cookie banner/welcome dialog của Juice Shop nếu có, để ảnh chụp rõ. */
async function dismissDialogs(page) {
  for (const sel of ['button[aria-label="Close Welcome Banner"]', 'a.cc-dismiss']) {
    const el = page.locator(sel).first();
    if (await el.isVisible().catch(() => false)) await el.click({ timeout: 1000 }).catch(() => {});
  }
}

async function readState(page) {
  return page.evaluate(() => {
    const s = window.__xss || { hits: [], framed: [], violations: [] };
    window.__xssBanner && window.__xssBanner();
    return JSON.parse(JSON.stringify(s));
  }).catch(() => ({ hits: [], framed: [], violations: [] }));
}

function writeJson(name, data) {
  const f = path.join(OUT, name);
  fs.writeFileSync(f, JSON.stringify(data, null, 2), 'utf8');
  return f;
}

function writeCsv(name, rows) {
  if (!rows.length) return;
  const cols = Object.keys(rows[0]);
  const esc = v => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const s = '﻿' + [cols.join(','), ...rows.map(r => cols.map(c => esc(r[c])).join(','))].join('\n');
  fs.writeFileSync(path.join(OUT, name), s, 'utf8');
}

module.exports = { ROOT, OUT, SHOTS, BROWSERS, BASE_URL, sleep, launch, newContext, dismissDialogs, readState, writeJson, writeCsv };

'use strict';
/**
 * Tổng hợp kết quả → results/thiet-ke-csp/dashboard.html và chụp ảnh từng
 * phần (screenshots/report_*.png) để chèn vào báo cáo.
 *   node scripts/06-report.js
 */
const fs = require('fs');
const path = require('path');
const pw = require('@playwright/test');
const H = require('../lib/harness');
const { VARIANTS } = require('../lib/variants');
const { PAYLOADS, SHORT_PAYLOADS } = require('../lib/payloads');

const read = f => { try { return JSON.parse(fs.readFileSync(path.join(H.OUT, f), 'utf8')); } catch (_) { return null; } };
const xm = read('xss-matrix.json');
const br = read('breakage.json');
const ps = read('persisted-xss.json');
const ev = read('csp-evaluation.json');
const pf = read('diffcsp-pitfalls.json');
const pfc = read('diffcsp-pitfalls-control.json');

const esc = s => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const pct = x => `${(100 * x).toFixed(1)}%`;
const SERIES = { chromium: '#257de0', firefox: '#f47230', webkit: '#00b894' };
const allRows = [...(xm ? xm.rows : []), ...(ps ? ps.rows : [])];
const browsers = [...new Set([...(xm ? xm.rows.map(r => r.browser) : []), ...(br ? br.rows.map(r => r.browser) : [])])];
const vids = VARIANTS.map(v => v.id);

// ------------------------------------------------------------------ metrics
const attack = {}; // attack[v][b] = rate
for (const v of vids) {
  attack[v] = {};
  for (const b of browsers) {
    // Chỉ tính sink S1 (DOM XSS phía client): ở bản Docker, máy chủ đã lọc S2/S3 nên CSP không phải lớp quyết định ở đó
    const rs = allRows.filter(r => r.variant === v && r.browser === b && r.sink === 'S1');
    attack[v][b] = rs.length ? rs.filter(r => r.success).length / rs.length : null;
  }
}
const breakage = {};
for (const v of vids) {
  breakage[v] = {};
  for (const b of browsers) {
    const r = br && br.rows.find(x => x.variant === v && x.browser === b);
    breakage[v][b] = r ? r.breakageRate : null;
  }
}
const avg = o => { const xs = Object.values(o).filter(x => x !== null); return xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : null; };

// Kiểm thử vi sai trên ứng dụng: (biến thể, sink, payload) mà các trình duyệt cho kết quả khác nhau
const diffs = [];
if (browsers.length > 1) {
  const keys = new Set(allRows.map(r => `${r.variant}|${r.sink}|${r.payload}`));
  for (const k of keys) {
    const rs = allRows.filter(r => `${r.variant}|${r.sink}|${r.payload}` === k);
    if (new Set(rs.map(r => r.success)).size > 1) {
      const [variant, sink, payload] = k.split('|');
      diffs.push({ variant, sink, payload, category: rs[0].category, exec: rs.filter(r => r.success).map(r => r.browser).join(', '), block: rs.filter(r => !r.success).map(r => r.browser).join(', ') });
    }
  }
}

// ------------------------------------------------------------------ SVG charts
function groupedBars(id, title, data, yLabel) {
  const W = 760, Hh = 300, L = 48, B = 40, T = 16, R = 12;
  const pw_ = W - L - R, ph = Hh - T - B;
  const gw = pw_ / vids.length, bw = Math.min(22, (gw - 18) / Math.max(1, browsers.length) - 2);
  let s = `<svg viewBox="0 0 ${W} ${Hh}" role="img" aria-label="${esc(title)}" class="chart">`;
  for (const t of [0, 0.25, 0.5, 0.75, 1]) {
    const y = T + ph - t * ph;
    s += `<line x1="${L}" x2="${W - R}" y1="${y}" y2="${y}" class="grid"/><text x="${L - 6}" y="${y + 4}" class="tick" text-anchor="end">${t * 100}%</text>`;
  }
  vids.forEach((v, i) => {
    const gx = L + i * gw + (gw - browsers.length * (bw + 2)) / 2;
    browsers.forEach((b, j) => {
      const val = data[v][b];
      if (val === null || val === undefined) return;
      const h = Math.max(val * ph, val > 0 ? 2 : 0), x = gx + j * (bw + 2), y = T + ph - h;
      if (h > 0) s += `<path d="M${x},${T + ph} V${y + Math.min(4, h)} q0,-4 4,-4 h${bw - 8} q4,0 4,4 V${T + ph} Z" fill="${SERIES[b] || '#888'}"><title>${v} · ${b}: ${pct(val)}</title></path>`;
      if (val === 0) s += `<text x="${x + bw / 2}" y="${T + ph - 3}" class="zero" text-anchor="middle">0</text>`;
    });
    s += `<text x="${L + i * gw + gw / 2}" y="${Hh - 18}" class="tick strong" text-anchor="middle">${v}</text>`;
    s += `<text x="${L + i * gw + gw / 2}" y="${Hh - 4}" class="tick" text-anchor="middle">${esc(VARIANTS[i].short)}</text>`;
  });
  s += `<line x1="${L}" x2="${W - R}" y1="${T + ph}" y2="${T + ph}" class="axis"/></svg>`;
  return `<figure id="${id}"><figcaption>${esc(title)}</figcaption>${legend()}${s}<p class="note">${esc(yLabel)}</p></figure>`;
}
function legend() {
  return `<div class="legend">${browsers.map(b => `<span><i style="background:${SERIES[b]}"></i>${b} ${esc((xm && xm.meta.browsers[b]) || (br && br.meta.browsers[b]) || '')}</span>`).join('')}</div>`;
}
function tradeoff() {
  const W = 760, Hh = 340, L = 56, B = 44, T = 16, R = 24;
  const pw_ = W - L - R, ph = Hh - T - B;
  let s = `<svg viewBox="0 0 ${W} ${Hh}" class="chart" role="img" aria-label="Đánh đổi an toàn – chức năng">`;
  for (const t of [0, 0.25, 0.5, 0.75, 1]) {
    const y = T + ph - t * ph, x = L + t * pw_;
    s += `<line x1="${L}" x2="${W - R}" y1="${y}" y2="${y}" class="grid"/><text x="${L - 6}" y="${y + 4}" class="tick" text-anchor="end">${t * 100}%</text>`;
    s += `<text x="${x}" y="${T + ph + 16}" class="tick" text-anchor="middle">${t * 100}%</text>`;
  }
  s += `<rect x="${L}" y="${T + ph * 0.8}" width="${pw_ * 0.2}" height="${ph * 0.2}" class="sweet"><title>Vùng mục tiêu: ít hỏng, ít bị tấn công</title></rect>`;
  // Gộp các biến thể trùng toạ độ thành một nhãn để không chồng chữ
  const pts = new Map();
  for (const v of vids) {
    const a = avg(attack[v]), b = avg(breakage[v]);
    if (a === null || b === null) continue;
    const k = `${a.toFixed(4)}|${b.toFixed(4)}`;
    if (!pts.has(k)) pts.set(k, { a, b, ids: [] });
    pts.get(k).ids.push(v);
  }
  for (const { a, b, ids } of pts.values()) {
    const x = L + b * pw_, y = T + ph - a * ph;
    s += `<circle cx="${x}" cy="${y}" r="6" class="dot"><title>${ids.join(', ')}: hỏng ${pct(b)}, tấn công thành công ${pct(a)}</title></circle>`;
    s += `<text x="${x + 10}" y="${y - 26}" class="lbl">${ids.join(', ')}</text>`;
    s += `<text x="${x + 10}" y="${y - 10}" class="tick">${pct(a)} tấn công · ${pct(b)} hỏng</text>`;
  }
  s += `<text x="${L + pw_ / 2}" y="${Hh - 4}" class="tick strong" text-anchor="middle">Tỉ lệ chức năng bị hỏng (trung bình 3 trình duyệt) →</text>`;
  s += `<text transform="translate(14 ${T + ph / 2}) rotate(-90)" class="tick strong" text-anchor="middle">Tỉ lệ tấn công thành công →</text></svg>`;
  return `<figure id="fig-tradeoff"><figcaption>Hình 3. Đánh đổi giữa an toàn và chức năng (càng gần góc dưới-trái càng tốt)</figcaption>${s}</figure>`;
}

// ------------------------------------------------------------------ tables
function heatmap() {
  const all = [...PAYLOADS.map(p => ({ ...p, sink: 'S1' })), ...SHORT_PAYLOADS.map(p => ({ ...p, sink: 'S2' })),
    ...(ps ? [...new Set(ps.rows.map(r => r.payload))].map(id => ({ id, sink: 'S3', cat: ps.rows.find(r => r.payload === id).category })) : [])];
  const nb = browsers.length || 1;
  let s = `<table class="heat"><thead><tr><th>Sink</th><th>Payload</th><th>Cách thực thi (Table II)</th>${vids.map(v => `<th>${v}</th>`).join('')}</tr></thead><tbody>`;
  for (const p of all) {
    s += `<tr><td>${p.sink}</td><td>${p.id}</td><td>${esc(p.cat)}</td>`;
    for (const v of vids) {
      const rs = allRows.filter(r => r.variant === v && r.payload === p.id && r.sink === p.sink);
      if (!rs.length) { s += '<td class="na">–</td>'; continue; }
      const k = rs.filter(r => r.success).length;
      const cls = k === 0 ? 'c0' : (k === rs.length ? 'c3' : 'c1');
      s += `<td class="${cls}" title="${esc(rs.map(r => `${r.browser}: ${r.success ? 'thành công' : 'bị chặn'}${r.directives ? ' (' + r.directives + ')' : ''}`).join('\n'))}">${k}/${rs.length}</td>`;
    }
    s += '</tr>';
  }
  return s + `</tbody></table><p class="note">Ô = số trình duyệt mà tấn công thành công / số trình duyệt thử (${nb}). Đỏ: thành công trên mọi trình duyệt · Cam: chỉ một số trình duyệt (bất nhất giữa engine) · Xanh: bị chặn ở mọi trình duyệt.<br>S2 (theo dõi đơn hàng) và S3 (email người dùng ở trang quản trị) không thực thi ngay cả ở V0: Juice Shop tắt 2 thử thách Reflected/Persisted XSS khi chạy trong Docker (disabledEnv: Docker) và máy chủ lọc mọi ký tự ngoài [A-Za-z0-9_-]. Đây là phòng thủ phía máy chủ (lọc đầu vào), độc lập với CSP.</p>`;
}
function breakageTable() {
  if (!br) return '<p>Chưa có dữ liệu.</p>';
  const cks = br.meta.checks;
  let s = `<table><thead><tr><th>Biến thể</th><th>Trình duyệt</th>${cks.map(c => `<th title="${esc(c.name)}">${c.id}</th>`).join('')}<th>Đạt</th><th>Violation</th><th>Directive vi phạm</th></tr></thead><tbody>`;
  for (const r of br.rows.slice().sort((a, b) => a.variant.localeCompare(b.variant) || a.browser.localeCompare(b.browser))) {
    s += `<tr><td>${r.variant}</td><td>${r.browser}</td>${cks.map(c => `<td class="${r[c.id] === true ? 'ok' : r[c.id] === 'n/a' ? 'na' : 'bad'}">${r[c.id] === true ? '✓' : r[c.id] === 'n/a' ? 'n/a' : '✗'}</td>`).join('')}<td>${r.passed}/${r.total}</td><td>${r.violations}</td><td class="mono">${esc(r.violatedDirectives)}</td></tr>`;
  }
  return s + `</tbody></table><p class="note">${cks.map(c => `${c.id}: ${esc(c.name)}`).join(' · ')}</p>`;
}
function evalTable() {
  if (!ev) return '';
  let s = '<table><thead><tr><th>CSP</th><th>Điểm rủi ro</th><th>H/M/L</th><th>Số directive</th><th>Số nguồn</th><th>Phát hiện</th></tr></thead><tbody>';
  for (const r of ev) s += `<tr><td><b>${r.id}</b> ${esc(r.name)}</td><td>${r.score}</td><td>${r.high}/${r.medium}/${r.low}</td><td>${r.complexity.directives}</td><td>${r.complexity.sources}</td><td class="mono small">${r.findings.map(f => `<span class="sev ${f.sev}">${f.sev}</span> ${esc(f.rule)}`).join('<br>')}</td></tr>`;
  return s + '</tbody></table>';
}
function pitfallTable() {
  if (!pf) return '<p>Chưa có dữ liệu.</p>';
  const bs = Object.keys(pf.meta.versions);
  let s = `<table><thead><tr><th>Ca</th><th>Nhóm lỗi DiffCSP</th><th>Bẫy thiết kế</th><th>Mong đợi (CSP3)</th>${bs.map(b => `<th>${b}</th>`).join('')}${pfc ? '<th>Đối chứng (không CSP)</th>' : ''}</tr></thead><tbody>`;
  for (const c of pf.summary) {
    s += `<tr><td>${c.case}</td><td>${esc(c.cause)}</td><td>${esc(c.title)}</td><td>${c.expected === 'block' ? 'chặn' : c.expected === 'exec' ? 'chạy' : 'không quy định'}</td>`;
    for (const b of bs) {
      const r = pf.rows.find(x => x.case === c.case && x.browser === b);
      const bad = r.verdict.startsWith('LỆCH');
      s += `<td class="${bad ? 'bad' : r.verdict === 'không quy định' ? 'warn' : 'ok'}">${r.actual === 'exec' ? 'chạy' : 'chặn'}${r.requestSent ? ' +req' : ''}${bad ? ' ✗' : ''}</td>`;
    }
    if (pfc) {
      const cr = pfc.rows.filter(x => x.case === c.case);
      s += `<td>${cr.filter(x => x.actual === 'exec').length}/${cr.length} chạy</td>`;
    }
    s += '</tr>';
  }
  return s + `</tbody></table><p class="note">✗ = lệch so với đặc tả. "+req" = trình duyệt vẫn gửi request tải script. Cột đối chứng: cùng trang với CSP rất lỏng, xác nhận payload thực sự chạy được (nếu không chạy thì ca đó không đo được).</p>`;
}
function diffTable() {
  if (!diffs.length) return '<p>Không có bộ (biến thể, payload) nào mà các trình duyệt cho kết quả khác nhau.</p>';
  return `<table><thead><tr><th>Biến thể</th><th>Sink</th><th>Payload</th><th>Cách thực thi</th><th>Tấn công thành công trên</th><th>Bị chặn trên</th></tr></thead><tbody>${diffs.map(d => `<tr><td>${d.variant}</td><td>${d.sink}</td><td>${d.payload}</td><td>${esc(d.category)}</td><td class="bad">${d.exec}</td><td class="ok">${d.block}</td></tr>`).join('')}</tbody></table>`;
}

const v0 = avg(attack.V0 || {}), best = vids.filter(v => v !== 'V0').map(v => ({ v, a: avg(attack[v]), b: avg(breakage[v]) })).filter(x => x.a !== null);
best.sort((x, y) => (x.a + x.b) - (y.a + y.b));
const tiles = [
  ['Phép thử XSS (S1+S2+S3)', allRows.length],
  ['Tấn công DOM XSS thành công khi không có CSP (V0, S1)', v0 === null ? '–' : pct(v0)],
  ['Biến thể cân bằng nhất', best[0] ? `${best[0].v} (${pct(best[0].a)} tấn công, ${pct(best[0].b)} hỏng)` : '–'],
  ['Ca bất nhất giữa trình duyệt (ứng dụng)', browsers.length > 1 ? diffs.length : 'cần ≥2 trình duyệt'],
];

const mode = xm && xm.meta.mock ? '<span class="warn-tag">CHẾ ĐỘ MOCK — chỉ để gỡ lỗi, không dùng cho báo cáo</span>' : 'Juice Shop thật';
const html = `<!doctype html><html lang="vi"><head><meta charset="utf-8"><title>Kết quả thiết kế CSP — DT070</title>
<style>
.viz-root{--surface-1:#fff;--text-primary:#191919;--text-secondary:#666;--grid:#e6e6e6;--good:#2e7d32;--bad:#c62828;--warn:#e08a00}
body{margin:0;background:#f4f5f7;font:14px/1.5 "Segoe UI",Roboto,Arial,sans-serif;color:var(--text-primary)}
main{max-width:1100px;margin:0 auto;padding:24px}
section{background:var(--surface-1);border-radius:10px;padding:18px 22px;margin:0 0 18px;box-shadow:0 1px 3px rgba(0,0,0,.08)}
h1{font-size:22px;margin:0 0 4px} h2{font-size:17px;margin:0 0 10px}
.meta{color:var(--text-secondary);font-size:13px}
.tiles{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}
.tile{background:var(--surface-1);border-radius:10px;padding:14px;box-shadow:0 1px 3px rgba(0,0,0,.08)}
.tile .k{font-size:22px;font-weight:700} .tile .l{color:var(--text-secondary);font-size:12px}
figure{margin:0} figcaption{font-weight:600;margin-bottom:6px}
.chart{width:100%;height:auto} .grid{stroke:var(--grid)} .axis{stroke:#999}
.tick{font-size:11px;fill:var(--text-secondary)} .strong{font-weight:600;fill:var(--text-primary)} .zero{font-size:10px;fill:var(--text-secondary)}
.dot{fill:#257de0;stroke:#fff;stroke-width:2} .lbl{font-size:12px;font-weight:700} .sweet{fill:#2e7d32;opacity:.08}
.legend{display:flex;gap:16px;font-size:12px;margin-bottom:4px} .legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:5px}
table{border-collapse:collapse;width:100%;font-size:12.5px} th,td{border:1px solid #e3e3e3;padding:4px 7px;text-align:left;vertical-align:top} th{background:#fafafa}
td.ok{color:var(--good);font-weight:600} td.bad{color:var(--bad);font-weight:600} td.warn{color:var(--warn);font-weight:600} td.na{color:#aaa}
.heat td{text-align:center} .heat td:nth-child(3){text-align:left}
.heat td.c0{background:#e8f5e9;color:#1b5e20} .heat td.c1{background:#fff3e0;color:#8a4b00;font-weight:700} .heat td.c3{background:#ffebee;color:#b71c1c;font-weight:700}
.mono{font-family:Consolas,monospace} .small{font-size:11.5px} .note{color:var(--text-secondary);font-size:12px;margin:6px 0 0}
.sev{display:inline-block;min-width:58px;font-size:10px;font-weight:700;border-radius:3px;padding:0 4px;color:#fff;text-align:center}
.sev.CRITICAL,.sev.HIGH{background:#c62828} .sev.MEDIUM{background:#e08a00} .sev.LOW{background:#607d8b} .sev.INFO{background:#9e9e9e}
.warn-tag{background:#c62828;color:#fff;padding:1px 6px;border-radius:4px}
code.csp{display:block;white-space:pre-wrap;font-size:11.5px;background:#f6f8fa;padding:6px;border-radius:4px}
</style></head><body class="viz-root"><main>
<section id="sec-header"><h1>Phân tích XSS và thiết kế CSP hiệu quả trên OWASP Juice Shop</h1>
<div class="meta">Tham chiếu: DiffCSP (NDSS 2023) · Môi trường: ${mode} · ${esc(H.BASE_URL)} · Trình duyệt: ${browsers.map(b => `${b} ${esc((xm && xm.meta.browsers[b]) || '')}`).join(', ')} · Lập lúc ${new Date().toLocaleString('vi-VN')}</div></section>
<div class="tiles" id="sec-tiles">${tiles.map(([l, k]) => `<div class="tile"><div class="k">${esc(k)}</div><div class="l">${esc(l)}</div></div>`).join('')}</div><br>
<section id="sec-variants"><h2>Bảng 1. Các biến thể CSP được thiết kế</h2><table><thead><tr><th>ID</th><th>Biến thể</th><th>Nhóm giá trị (Table I)</th><th>CSP thực gửi</th><th>Lý do thiết kế</th></tr></thead><tbody>
${VARIANTS.map(v => `<tr><td><b>${v.id}</b></td><td>${esc(v.name)}</td><td>${esc(v.group)}</td><td><code class="csp">${esc((xm && xm.meta.csp[v.id]) || v.build({ nonce: '{nonce}', hashes: ['{hash1}', '{hash2}'] }) || '(không có)')}</code></td><td class="small">${esc(v.rationale)}</td></tr>`).join('')}
</tbody></table></section>
<section id="sec-attack">${groupedBars('fig-attack', 'Hình 1. Tỉ lệ tấn công XSS thành công theo biến thể CSP và trình duyệt', attack, `Tính trên ${PAYLOADS.length} payload của sink S1 (DOM XSS ở ô tìm kiếm) cho mỗi cột. S2/S3 xem Bảng 2: máy chủ Juice Shop bản Docker đã lọc ký tự nên 0% ở mọi cấu hình. Thấp hơn = tốt hơn.`)}</section>
<section id="sec-breakage">${groupedBars('fig-breakage', 'Hình 2. Tỉ lệ chức năng hợp lệ bị hỏng theo biến thể CSP và trình duyệt', breakage, 'Tính trên các kiểm tra chức năng B1–B7. Thấp hơn = tốt hơn.')}</section>
<section id="sec-tradeoff">${tradeoff()}</section>
<section id="sec-heatmap"><h2>Bảng 2. Ma trận payload × biến thể CSP (phân tích XSS chi tiết)</h2>${heatmap()}</section>
<section id="sec-diff"><h2>Bảng 3. Kiểm thử vi sai trên ứng dụng: các ca trình duyệt bất nhất</h2>${diffTable()}</section>
<section id="sec-breaktable"><h2>Bảng 4. Kiểm tra chức năng (breakage) chi tiết</h2>${breakageTable()}</section>
<section id="sec-eval"><h2>Bảng 5. Đánh giá tĩnh: CSP Evaluator + DiffCSP-lint</h2>${evalTable()}</section>
<section id="sec-pitfalls"><h2>Bảng 6. Bẫy thiết kế CSP rút ra từ DiffCSP — kiểm thử vi sai trên trình duyệt hiện tại</h2>${pitfallTable()}</section>
</main></body></html>`;

const out = path.join(H.OUT, 'dashboard.html');
fs.writeFileSync(out, html, 'utf8');
console.log('Đã ghi', out);

(async () => {
  const b = await pw.chromium.launch();
  const p = await b.newPage({ viewport: { width: 1150, height: 900 }, deviceScaleFactor: 1.5 });
  await p.goto(require('url').pathToFileURL(out).href);
  await p.screenshot({ path: path.join(H.SHOTS, 'report_dashboard_full.png'), fullPage: true });
  for (const id of ['sec-variants', 'sec-attack', 'sec-breakage', 'sec-tradeoff', 'sec-heatmap', 'sec-diff', 'sec-breaktable', 'sec-eval', 'sec-pitfalls']) {
    await p.locator('#' + id).screenshot({ path: path.join(H.SHOTS, `report_${id.replace('sec-', '')}.png`) }).catch(() => {});
  }
  await b.close();
  console.log('Đã chụp ảnh báo cáo vào', H.SHOTS);
})();

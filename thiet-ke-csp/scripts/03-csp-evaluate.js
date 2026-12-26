'use strict';
/**
 * Thí nghiệm 4: Đánh giá tĩnh độ mạnh & độ phức tạp của từng CSP.
 *  - Nhóm luật "CSP Evaluator" (theo các kiểm tra của Google CSP Evaluator).
 *  - Nhóm luật "DiffCSP-lint" (đóng góp của đề tài): cảnh báo các cấu hình
 *    rơi vào vùng mà DiffCSP đã chứng minh các trình duyệt hiểu KHÁC NHAU.
 * Không cần trình duyệt; chạy:  node scripts/03-csp-evaluate.js
 */
const H = require('../lib/harness');
const { VARIANTS } = require('../lib/variants');

const SEV = { CRITICAL: 15, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };

function parse(csp) {
  const dirs = {};
  const raw = [];
  for (const part of (csp || '').split(';')) {
    const toks = part.trim().split(/\s+/).filter(Boolean);
    if (!toks.length) continue;
    raw.push(toks[0]);
    const name = toks[0].toLowerCase();
    if (!(name in dirs)) dirs[name] = toks.slice(1);
  }
  return { dirs, raw };
}

const isNonce = s => /^'nonce-/i.test(s);
const isHash = s => /^'sha(256|384|512)-/i.test(s);
const RISKY_HOSTS = ['cdnjs.cloudflare.com', 'ajax.googleapis.com', 'cdn.jsdelivr.net', 'unpkg.com', 'www.google.com', 'accounts.google.com'];

function evaluate(csp) {
  const f = [];
  const add = (sev, rule, msg, src) => f.push({ sev, rule, msg, src });
  if (!csp) { add('CRITICAL', 'CE-NO-CSP', 'Không có CSP: mọi payload XSS đều có thể chạy.', 'CSP Evaluator'); return f; }
  const { dirs, raw } = parse(csp);
  const script = dirs['script-src'] || dirs['default-src'];
  const scriptDirName = dirs['script-src'] ? 'script-src' : 'default-src';

  // ---------------- CSP Evaluator
  if (!script) add('HIGH', 'CE-MISSING-SCRIPT', 'Thiếu script-src và default-src.', 'CSP Evaluator');
  else {
    const hasNH = script.some(s => isNonce(s) || isHash(s));
    const sd = script.some(s => s.toLowerCase() === "'strict-dynamic'");
    if (script.includes("'unsafe-inline'") && !hasNH && !sd)
      add('HIGH', 'CE-UNSAFE-INLINE', `'unsafe-inline' trong ${scriptDirName} cho phép script inline/event handler bị chèn.`, 'CSP Evaluator');
    if (script.includes("'unsafe-eval'")) add('MEDIUM', 'CE-UNSAFE-EVAL', "'unsafe-eval' cho phép eval()/Function()/setTimeout(chuỗi).", 'CSP Evaluator');
    if (!sd) {
      for (const s of script) {
        if (s === '*' || /^(https?|data|blob):$/i.test(s)) add('HIGH', 'CE-WILDCARD', `Nguồn quá rộng '${s}' trong ${scriptDirName}.`, 'CSP Evaluator');
        const host = s.replace(/^https?:\/\//, '').split('/')[0];
        if (RISKY_HOSTS.includes(host)) add('HIGH', 'CE-BYPASS-HOST', `Host ${host} chứa thư viện/JSONP dùng để vượt CSP allowlist.`, 'CSP Evaluator');
      }
      if (!hasNH && script.includes("'self'")) add('LOW', 'CE-SELF', "Allowlist 'self': file tải lên/JSONP cùng origin có thể bị lợi dụng.", 'CSP Evaluator');
    }
    if (hasNH && !dirs['base-uri']) add('MEDIUM', 'CE-BASE-URI', 'Có nonce/hash nhưng thiếu base-uri: chèn <base> làm script tương đối tải từ host lạ.', 'CSP Evaluator');
  }
  const obj = dirs['object-src'] || dirs['default-src'];
  if (!obj || !obj.includes("'none'")) {
    if (!(obj && obj.length === 1 && obj[0] === "'self'")) add('HIGH', 'CE-OBJECT-SRC', "object-src chưa là 'none' (plugin/<object>/<embed> chạy nội dung).", 'CSP Evaluator');
    else add('MEDIUM', 'CE-OBJECT-SRC', "object-src kế thừa 'self' từ default-src; nên đặt 'none'.", 'CSP Evaluator');
  }
  if (!dirs['require-trusted-types-for']) add('INFO', 'CE-TT', "Chưa bật Trusted Types (require-trusted-types-for 'script').", 'CSP Evaluator');

  // ---------------- DiffCSP-lint
  if (!dirs['script-src'] && dirs['default-src'] && dirs['default-src'].some(s => isNonce(s) || isHash(s) || /strict-dynamic/i.test(s)))
    add('HIGH', 'DC5-DEFAULT-FALLBACK', 'Nonce/hash/strict-dynamic chỉ nằm trong default-src: Firefox/Safari từng KHÔNG fallback (DiffCSP Cause #5) → nên ghi tường minh vào script-src.', 'DiffCSP');
  if (dirs['default-src'] && dirs['default-src'].some(s => /strict-dynamic/i.test(s)) && dirs['default-src'].includes("'unsafe-inline'"))
    add('HIGH', 'DC3-NOT-IGNORED', "'unsafe-inline' + 'strict-dynamic' trong default-src: Chromium từng không bỏ qua 'unsafe-inline' (Cause #3).", 'DiffCSP');
  const ss = dirs['script-src'] || [];
  if (ss.some(s => /strict-dynamic/i.test(s)) && ss.some(s => /^https?:\/\/[^*]/i.test(s)))
    add('LOW', 'DC3-HOST-IGNORED', "Host-source bị bỏ qua khi có 'strict-dynamic' (Safari từng không bỏ qua — Cause #3).", 'DiffCSP');
  if ((dirs['script-src-elem'] || dirs['script-src-attr']) && ss.some(isHash))
    add('MEDIUM', 'DC2-HASH-FALLBACK', 'Hash trong script-src cùng lúc có script-src-elem/attr: WebKit từng dùng nhầm hash của script-src (Cause #2) → giữ giá trị nhất quán.', 'DiffCSP');
  if (ss.some(isHash) && !dirs['script-src-attr'] && !ss.includes("'unsafe-hashes'"))
    add('MEDIUM', 'DC6-UNSAFE-HASHES', "Có hash nhưng không khóa script-src-attr: Firefox từng tự bật 'unsafe-hashes' cho event handler (Cause #6) → thêm script-src-attr 'none'.", 'DiffCSP');
  if (/[^\x20-\x7e]/.test(csp))
    add('HIGH', 'DC9-NON-ASCII', 'Có ký tự non-ASCII: Chromium/Safari bỏ CẢ directive (Cause #9) → CSP mất tác dụng.', 'DiffCSP');
  if (raw.some(d => d !== d.toLowerCase()) || /'(None|Self|Nonce-|Unsafe)/.test(csp))
    add('LOW', 'DC-CASE', 'Directive/keyword viết hoa: corner case (Table I) dễ bị hiểu khác nhau.', 'DiffCSP');
  if (!dirs['frame-src'] && !dirs['child-src'] && !(dirs['default-src'] || []).includes("'none'"))
    add('MEDIUM', 'DC1-FRAMES', 'Không giới hạn frame-src: frame con data:/blob:/about: là nơi phát sinh lỗi kế thừa CSP (Cause #1, 8/29 lỗi bảo mật).', 'DiffCSP');
  if (!dirs['img-src'] && !dirs['default-src']) add('LOW', 'EXFIL-IMG', 'Không giới hạn img-src/connect-src: dữ liệu có thể bị rò rỉ qua request ra ngoài.', 'Đề tài');
  return f;
}

function complexity(csp) {
  if (!csp) return { directives: 0, sources: 0, length: 0 };
  const { dirs } = parse(csp);
  return { directives: Object.keys(dirs).length, sources: Object.values(dirs).reduce((a, b) => a + b.length, 0), length: csp.length };
}

const SAMPLE = { nonce: 'R4nd0mN0nce==', hashes: ['HASH_INLINE_1=', 'HASH_INLINE_2='] };
const EXTRA = [
  { id: 'JS-profile', name: "CSP gốc trang /profile của Juice Shop", csp: "img-src 'self' https://example.com/x.png; script-src 'self' 'unsafe-eval'" },
  { id: 'D-bad1', name: 'Ví dụ sai: nonce chỉ ở default-src (Cause #5)', csp: "default-src 'nonce-abc' 'strict-dynamic' 'unsafe-inline'" },
  { id: 'D-bad2', name: 'Ví dụ sai: URL non-ASCII (Cause #9)', csp: "script-src 'self' http://üüü.de; object-src 'none'" },
];

const rows = [];
for (const v of VARIANTS) {
  const csp = v.build(SAMPLE);
  rows.push({ id: v.id, name: v.name, csp, findings: evaluate(csp), complexity: complexity(csp) });
}
for (const e of EXTRA) rows.push({ id: e.id, name: e.name, csp: e.csp, findings: evaluate(e.csp), complexity: complexity(e.csp) });
for (const r of rows) {
  r.score = r.findings.reduce((a, x) => a + SEV[x.sev], 0);
  r.high = r.findings.filter(x => x.sev === 'HIGH').length;
  r.medium = r.findings.filter(x => x.sev === 'MEDIUM').length;
  r.low = r.findings.filter(x => x.sev === 'LOW').length;
}
H.writeJson('csp-evaluation.json', rows);
H.writeCsv('csp-evaluation.csv', rows.map(r => ({
  id: r.id, name: r.name, riskScore: r.score, high: r.high, medium: r.medium, low: r.low,
  directives: r.complexity.directives, sources: r.complexity.sources, length: r.complexity.length,
  rules: r.findings.map(x => x.rule).join(' '), csp: r.csp,
})));
for (const r of rows) console.log(`${r.id.padEnd(10)} rủi ro=${String(r.score).padStart(2)} (H${r.high}/M${r.medium}/L${r.low})  directive=${r.complexity.directives}  ${r.findings.map(x => x.rule).join(', ')}`);
module.exports = { evaluate, parse };

'use strict';
/**
 * Các biến thể CSP được thiết kế và đánh giá trên OWASP Juice Shop.
 *
 * Mỗi biến thể là một hàm nhận ngữ cảnh { nonce, hashes } và trả về chuỗi CSP
 * (hoặc null = không gửi CSP). nonce được sinh mới cho mỗi phản hồi HTML,
 * hashes là SHA-256 (base64) của các script inline thật trong index.html,
 * được tính lúc chạy (mô phỏng bước tính hash lúc build).
 *
 * Lựa chọn các biến thể bám theo các nhóm giá trị trong Table I của DiffCSP
 * (keyword / host-source / nonce-source / hash-source / strict-dynamic) và
 * theo các "bài học thiết kế" rút ra từ 10 nhóm nguyên nhân lỗi trong Table V.
 */

const FONT = 'https://fonts.gstatic.com';

const VARIANTS = [
  {
    id: 'V0',
    name: 'Không có CSP',
    short: 'Không CSP',
    group: 'Đối chứng',
    rationale: 'Mốc so sánh: ứng dụng chạy như mặc định, không có lớp phòng thủ CSP.',
    build: () => null,
  },
  {
    id: 'V1',
    name: "Allowlist yếu ('unsafe-inline' + 'unsafe-eval')",
    short: 'Allowlist',
    group: 'Keyword + host-source',
    rationale:
      "Dạng CSP phổ biến ngoài thực tế (≈95% CSP thu thập được theo Weichselbaum et al., " +
      "56% site có 'unsafe-inline' theo Roth et al.). Dễ triển khai, gần như không hỏng chức năng.",
    build: () =>
      [
        "default-src 'self'",
        "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdnjs.cloudflare.com",
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
        `font-src 'self' ${FONT}`,
        'img-src * data:',
        'connect-src *',
      ].join('; '),
  },
  {
    id: 'V2',
    name: "Chỉ 'self' (bỏ 'unsafe-inline')",
    short: "Chỉ 'self'",
    group: 'Keyword',
    rationale:
      'Chặn mọi script inline và event handler. Chặt nhưng làm hỏng 2 script inline có sẵn của Juice Shop.',
    build: () =>
      [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self' 'unsafe-inline'",
        `font-src 'self' ${FONT}`,
        "img-src 'self' data:",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'self'",
      ].join('; '),
  },
  {
    id: 'V3',
    name: 'Hash-based (SHA-256 cho script inline hợp lệ)',
    short: 'Hash',
    group: 'Hash-source',
    rationale:
      "Như V2 nhưng cho phép đúng 2 script inline hợp lệ qua hash; giữ nguyên chức năng mà vẫn chặn script chèn vào.",
    build: ({ hashes }) =>
      [
        "default-src 'self'",
        `script-src 'self' ${hashes.map(h => `'sha256-${h}'`).join(' ')}`,
        "style-src 'self' 'unsafe-inline'",
        `font-src 'self' ${FONT}`,
        "img-src 'self' data:",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'self'",
      ].join('; '),
  },
  {
    id: 'V4',
    name: "Strict CSP: nonce + 'strict-dynamic'",
    short: 'Nonce+SD',
    group: 'Nonce-source + strict-dynamic',
    rationale:
      "Mẫu 'strict CSP' do Google khuyến nghị. https:/'unsafe-inline' chỉ là dự phòng cho trình duyệt cũ " +
      "(bị bỏ qua khi có nonce/strict-dynamic — đúng điểm DiffCSP Cause #3 kiểm tra).",
    build: ({ nonce }) =>
      [
        `script-src 'nonce-${nonce}' 'strict-dynamic' https: http: 'unsafe-inline'`,
        "object-src 'none'",
        "base-uri 'none'",
      ].join('; '),
  },
  {
    id: 'V5',
    name: 'Strict CSP + Trusted Types',
    short: 'Strict+TT',
    group: 'Nonce + strict-dynamic + TT',
    rationale:
      "Thêm require-trusted-types-for 'script'; chỉ cho phép policy 'angular' (không cho 'angular#unsafe-bypass'), " +
      'nên mọi lệnh bypassSecurityTrustHtml (gốc rễ XSS của Juice Shop) bị khóa ở tầng DOM sink.',
    build: ({ nonce }) =>
      [
        `script-src 'nonce-${nonce}' 'strict-dynamic' https: http: 'unsafe-inline'`,
        "object-src 'none'",
        "base-uri 'none'",
        "require-trusted-types-for 'script'",
        'trusted-types angular angular#bundler',
      ].join('; '),
  },
  {
    id: 'V6',
    name: 'Cứng hóa theo bài học DiffCSP',
    short: 'Cứng hóa',
    group: 'Nonce + strict-dynamic + directive tường minh',
    rationale:
      'Ghi tường minh script-src-elem/script-src-attr (tránh phụ thuộc fallback — Cause #2,#5,#7), ' +
      "script-src-attr 'none' (tránh auto 'unsafe-hashes' — Cause #6), frame-src/object-src 'none' " +
      '(chặn đường kế thừa CSP qua frame con — Cause #1), không dùng giá trị non-ASCII (Cause #9), ' +
      'chặn exfiltration qua img-src/connect-src.',
    build: ({ nonce }) =>
      [
        "default-src 'self'",
        `script-src 'nonce-${nonce}' 'strict-dynamic'`,
        `script-src-elem 'nonce-${nonce}' 'strict-dynamic'`,
        "script-src-attr 'none'",
        "style-src 'self' 'unsafe-inline'",
        `font-src 'self' ${FONT}`,
        "img-src 'self' data:",
        "connect-src 'self'",
        "frame-src 'none'",
        "worker-src 'self'",
        "object-src 'none'",
        "base-uri 'none'",
        "form-action 'self'",
        "frame-ancestors 'self'",
      ].join('; '),
  },
];

/** Biến thể nào cần chèn nonce vào thẻ <script>/<link rel=modulepreload>. */
const NEEDS_NONCE = new Set(['V4', 'V5', 'V6']);

function selectVariants(filter) {
  if (!filter) return VARIANTS;
  const ids = filter.split(',').map(s => s.trim().toUpperCase());
  return VARIANTS.filter(v => ids.includes(v.id));
}

module.exports = { VARIANTS, NEEDS_NONCE, selectVariants };

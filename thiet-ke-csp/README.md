# DT070 – Phân tích XSS và thiết kế CSP hiệu quả (lớp B)

Phần này nối tiếp bản tái hiện DiffCSP ở `D:\DiffCSP` (lớp A: tìm lỗi thực thi CSP
trong trình duyệt bằng kiểm thử vi sai). Ở đây, các bài học của DiffCSP được dùng để
**thiết kế và đánh giá CSP cho một ứng dụng thật – OWASP Juice Shop**.

## Câu hỏi nghiên cứu

| RQ | Câu hỏi | Thí nghiệm |
|----|---------|-----------|
| RQ1 | Juice Shop có những sink XSS nào, payload nào thực thi được khi chưa có CSP? | `01-xss-matrix.js` (V0), `05-persisted-xss.js` |
| RQ2 | Mỗi kiểu CSP chặn được bao nhiêu % payload, trên từng engine? | `01-xss-matrix.js` |
| RQ3 | CSP nào làm hỏng chức năng hợp lệ? Đánh đổi an toàn – chức năng ra sao? | `02-breakage.js` |
| RQ4 | Các bẫy cấu hình mà DiffCSP chỉ ra còn tồn tại trên trình duyệt hiện tại không? | `04-diffcsp-pitfalls.js` |
| RQ5 | Độ mạnh / độ phức tạp tĩnh của từng CSP (CSP Evaluator + DiffCSP-lint)? | `03-csp-evaluate.js` |

## Cách gắn CSP

Không sửa Juice Shop. Playwright chặn phản hồi HTML, thêm header
`Content-Security-Policy` và chèn `nonce` (giống middleware/reverse proxy). Hash của 2 script
inline có sẵn trong `index.html` được tính lúc chạy. Payload báo hiệu thực thi bằng
`top.postMessage('XSS:<id>')`; violation được bắt bằng sự kiện `securitypolicyviolation`.
Máy chủ "kẻ tấn công" `https://attacker.example` được giả lập để đo rò rỉ dữ liệu, nhúng frame, `<base>`.

## Biến thể CSP (lib/variants.js)

V0 không CSP · V1 allowlist yếu (`unsafe-inline`+`unsafe-eval`) · V2 chỉ `'self'` · V3 hash ·
V4 nonce + `strict-dynamic` · V5 V4 + Trusted Types · V6 cứng hóa theo bài học DiffCSP.

## Chạy

1. Chạy Juice Shop ở `http://localhost:3000` (Docker: `docker run --rm -p 3000:3000 bkimminich/juice-shop`,
   hoặc bản Node đã cài).
2. Nhấp đúp `run-all.bat` (hoặc `npm install` rồi chạy từng script trong `scripts/`).
3. Kết quả: `..\results\thiet-ke-csp\` – JSON/CSV, `dashboard.html`, ảnh chụp trong `screenshots\`.

Biến môi trường: `BASE_URL`, `BROWSERS=chromium,firefox,webkit`, `VARIANTS=V0,V4`,
`PAYLOADS=P03,P10`, `JS_ADMIN_EMAIL`/`JS_ADMIN_PASSWORD` (tài khoản quản trị mặc định của bản lab).
`MOCK_DIST` chỉ dùng để gỡ lỗi bộ thí nghiệm khi không có máy chủ – **không dùng cho số liệu báo cáo**.

## Ảnh chụp sinh ra

- `xss_<sink>_<payload>_<biến thể>_<trình duyệt>.png` – trang Juice Shop sau khi chèn payload, banner đỏ = XSS chạy, xanh = bị CSP chặn.
- `breakage_{home,search,about}_<biến thể>_<trình duyệt>.png` – chức năng dưới từng CSP.
- `persisted_admin_<biến thể>_<trình duyệt>.png` – stored XSS trang quản trị.
- `pitfall_K..` / `pitfall-control_K..` – các bẫy thiết kế DiffCSP và đối chứng.
- `report_*.png` – các bảng/hình tổng hợp để chèn thẳng vào báo cáo.

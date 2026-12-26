# DT070 – Phân tích XSS và thiết kế CSP hiệu quả

Tái hiện bài báo **DiffCSP (NDSS 2023)** và dùng phương pháp của nó để thiết kế, đánh giá CSP cho ứng dụng thật **OWASP Juice Shop**.

> Bài báo: S. Wi, T. T. Nguyen, J. Kim, B. Stock, S. Son, *"DiffCSP: Finding Browser Bugs in Content Security Policy Enforcement through Differential Testing"*, NDSS 2023.

---

## 1. Mục tiêu

| Lớp | Nội dung | Thư mục |
|-----|----------|---------|
| **A** | Tái hiện DiffCSP: Generator → Executor → Analyzer, chạy trên trình duyệt mới nhất | `D:\DiffCSP` |
| **B** | Phân tích XSS trên Juice Shop, thiết kế 7 CSP, đo hiệu quả chặn / hỏng chức năng / độ phức tạp trên 3 trình duyệt | `D:\DT070-XSS-CSP\thiet-ke-csp` |

Câu hỏi nghiên cứu:

| RQ | Câu hỏi |
|----|---------|
| RQ1 | Juice Shop có những chỗ bị XSS nào? Bao nhiêu tấn công thành công khi chưa có CSP? |
| RQ2 | Mỗi CSP chặn được bao nhiêu % tấn công, trên từng trình duyệt? |
| RQ3 | CSP nào làm hỏng chức năng? Đánh đổi an toàn – chức năng? |
| RQ4 | Các lỗi bài báo tìm ra còn trên trình duyệt hiện tại không? |
| RQ5 | Chấm điểm CSP khi chỉ đọc có khớp kết quả chạy thử không? |

## 2. Môi trường

| Thành phần | Phiên bản |
|------------|-----------|
| Hệ điều hành | Windows |
| Juice Shop | 20.5.0 (Docker, `localhost:3000`) |
| Node.js / Playwright (lớp B) | Node 18+ / `@playwright/test` 1.64.1 |
| Python (lớp A) | 3.12 |
| Trình duyệt | Chromium 156.0.8078.4 · Firefox 157.0 · WebKit 27.2 |

## 3. Cấu trúc thư mục

```
D:\DT070-XSS-CSP
├── thiet-ke-csp\                 # Lớp B – bộ thí nghiệm chính
│   ├── lib\
│   │   ├── variants.js           # 7 biến thể CSP (V0–V6)
│   │   ├── payloads.js           # 30 mẫu tấn công (theo Table II của DiffCSP)
│   │   ├── target.js             # Gắn CSP + nonce/hash vào Juice Shop, máy chủ giả attacker.example
│   │   └── harness.js            # Khởi chạy trình duyệt, ghi kết quả JSON/CSV
│   ├── scripts\
│   │   ├── 00-check.js           # Kiểm tra Juice Shop đang chạy
│   │   ├── 01-xss-matrix.js      # Ma trận tấn công × CSP × trình duyệt (RQ1, RQ2)
│   │   ├── 02-breakage.js        # 7 kiểm tra chức năng B1–B7 (RQ3)
│   │   ├── 03-csp-evaluate.js    # Chấm điểm tĩnh: CSP Evaluator + DiffCSP-lint (RQ5)
│   │   ├── 04-diffcsp-pitfalls.js# 18 bẫy cấu hình + đối chứng (RQ4)
│   │   ├── 05-persisted-xss.js   # XSS lưu trữ ở trang quản trị (S3)
│   │   └── 06-report.js          # Tổng hợp, vẽ biểu đồ, chụp ảnh
│   ├── run-all.bat               # Chạy toàn bộ (≈30 phút)
│   └── run-lai-breakage.bat      # Chạy lại riêng kiểm tra chức năng
├── results\thiet-ke-csp\         # Kết quả: *.json, *.csv, dashboard.html, KET_QUA.md
│   └── screenshots\              # Ảnh chụp minh chứng và bảng/biểu đồ tổng hợp
└── tests\, results\*.json        # Thử nghiệm ban đầu (Playwright test, trước lớp B)

D:\DiffCSP                        # Lớp A – tái hiện DiffCSP
├── diffcsp\generator|executor|analyzer
├── main.py, requirements.txt
└── data\report\                  # BAO_CAO.md, cause_classification.md, confirm_bugs.md …
```

## 4. Cách chạy

### Lớp B (Juice Shop)

```bat
:: 1. Bật Juice Shop
docker run --rm -p 3000:3000 bkimminich/juice-shop

:: 2. Nhấp đúp hoặc chạy
D:\DT070-XSS-CSP\thiet-ke-csp\run-all.bat
```

Chạy từng phần:

```bat
cd D:\DT070-XSS-CSP\thiet-ke-csp
npm install
npx playwright install chromium firefox webkit
node scripts\01-xss-matrix.js
```

Biến môi trường tùy chọn:

| Biến | Ý nghĩa | Mặc định |
|------|---------|----------|
| `BASE_URL` | Địa chỉ Juice Shop | `http://localhost:3000` |
| `BROWSERS` | Trình duyệt chạy | `chromium,firefox,webkit` |
| `VARIANTS` | Biến thể CSP | `V0,...,V6` |
| `PAYLOADS` | Lọc mẫu tấn công | tất cả |
| `JS_ADMIN_EMAIL`, `JS_ADMIN_PASSWORD` | Tài khoản quản trị của bản lab | tài khoản mặc định Juice Shop |

### Lớp A (DiffCSP)

Xem `D:\DiffCSP\README.md`.

## 5. Phương pháp tóm tắt

- **Gắn CSP:** Playwright chặn phản hồi HTML, thêm header `Content-Security-Policy`, chèn nonce ngẫu nhiên; hash SHA-256 của 2 script inline được tính lúc chạy. Không sửa mã Juice Shop.
- **Oracle:** mỗi payload gửi `top.postMessage('XSS:<id>')` khi chạy được; ghi lại sự kiện `securitypolicyviolation`.
- **Sink:** S1 ô tìm kiếm (DOM XSS) · S2 theo dõi đơn hàng (Reflected) · S3 email trang quản trị (Stored).
- **7 CSP:**

| ID | Biến thể |
|----|----------|
| V0 | Không CSP |
| V1 | Allowlist yếu (`'unsafe-inline'` + `'unsafe-eval'`) |
| V2 | Chỉ `'self'` |
| V3 | Hash |
| V4 | Nonce + `'strict-dynamic'` (strict CSP của Google) |
| V5 | V4 + Trusted Types |
| V6 | Cứng hóa theo DiffCSP (directive tường minh, chặn frame/plugin/exfil) |

## 6. Kết quả chính

**Lớp A:** 1.006 CSP · 49.900 lần chạy (mẫu) · 802 ca trình duyệt bất nhất · recall 0,985 · 73 nhánh. Nhóm C1 (kế thừa CSP sai ở khung con) chiếm 693/802 (86%).

**Lớp B** (S1, 28 payload, trung bình 3 trình duyệt):

| CSP | Tấn công thành công | Hỏng chức năng | Điểm rủi ro tĩnh |
|-----|--------------------:|---------------:|-----------------:|
| V0 | 86,9% | 0% | 15 |
| V1 | 58,3% | 0% | 13 |
| V2 | 0% | 28,6% | 3 |
| V3 | 0% | 0% | 4 |
| V4 | 10,7% | 0% | 3 |
| V5 | 0% | 28,6% | 3 |
| **V6** | **0%** | **0%** | **0** |

- S2, S3: 0% ở mọi CSP – bản Docker của Juice Shop lọc ký tự đặc biệt ở máy chủ.
- 18 bẫy cấu hình: 16/16 ca có quy định được cả 3 trình duyệt xử lý đúng; **K14** (khung con mở tệp tĩnh) và **K15** (ký tự non-ASCII) vẫn vượt CSP trên cả 3 trình duyệt.
- Chỉ 1/630 ca bất nhất giữa trình duyệt (chèn `<base>`, chỉ Chromium).

Chi tiết: `results\thiet-ke-csp\KET_QUA.md` và `dashboard.html`.

## 7. Giới hạn

- Lớp A chỉ chạy mẫu (~1% quy mô bài báo); không dùng trình duyệt đời cũ; không làm phần mobile.
- Juice Shop chạy Docker nên chỉ S1 đánh giá được hiệu quả CSP.
- CSP gắn qua Playwright (mô phỏng reverse proxy), chưa cài vào mã nguồn ứng dụng.
- WebKit qua Playwright, không phải Safari thật.



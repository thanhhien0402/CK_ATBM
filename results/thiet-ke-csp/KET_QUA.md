# Kết quả lớp B – Phân tích XSS và thiết kế CSP hiệu quả trên OWASP Juice Shop

*Chạy ngày 15/12/2026 trên máy cá nhân · Juice Shop (Docker) tại http://localhost:3000 ·
Chromium 156.0.8078.4, Firefox 157.0, WebKit 27.2 (Playwright 1.64.1) · 630 phép thử XSS ở ô tìm kiếm và theo dõi đơn hàng + 42 phép thử XSS lưu trữ ở trang quản trị + 21 lượt kiểm tra chức năng (7 kiểm tra × 7 biến thể × 3 trình duyệt = 147 phép kiểm) + 54 phép thử bẫy cấu hình (và 54 phép đối chứng).*

Toàn bộ số liệu thô: `xss-matrix.json/csv`, `persisted-xss.json/csv`, `breakage.json/csv`,
`csp-evaluation.json/csv`, `diffcsp-pitfalls*.json/csv`. Ảnh chụp: thư mục `screenshots\`.

---

## 1. Phân tích XSS (RQ1)

### 1.1. Sink XSS tìm được trong mã nguồn Juice Shop

Phân tích tĩnh bundle frontend cho thấy gốc rễ XSS của Juice Shop là các lệnh
`DomSanitizer.bypassSecurityTrustHtml(...)` của Angular, gắn dữ liệu người dùng thẳng vào `innerHTML`:

| Sink | Vị trí | Loại XSS | Nguồn dữ liệu |
|------|--------|----------|---------------|
| S1 | `/#/search?q=` → `#searchValue` | DOM-based | tham số URL, xử lý hoàn toàn ở client |
| S2 | `/#/track-result?id=` → `orderId` | Reflected | máy chủ phản chiếu `id` qua `/rest/track-order/:id` |
| S3 | `/#/administration` → email người dùng | Stored (persisted) | email lưu qua `POST /api/Users` |

### 1.2. Payload thực thi khi chưa có CSP (V0)

28 payload ở S1 được chia theo các cách thực thi JS trong **Table II của DiffCSP**.

| Kết quả V0 (S1) | Chromium | Firefox | WebKit |
|---|---|---|---|
| Tấn công thành công | **25/28 (89,3%)** | 24/28 (85,7%) | 24/28 (85,7%) |
| Trong đó payload chạy JS (24 payload) | 21/24 | 21/24 | 21/24 |

- 3 payload không chạy kể cả khi không có CSP: P01 `<script>` inline, P02 `<script src>` (cả hai bị chèn bằng `innerHTML`, mà trình duyệt không chạy `<script>` chèn kiểu này) và P04 `<svg onload>`. Đây là đối chứng âm, đúng như mong đợi.
- Mọi nhóm còn lại đều chạy được: event handler (H4), URL `javascript:`/`data:` (H3), `<object>`/`<embed>`, `iframe srcdoc` (H5), `eval`/`setTimeout(chuỗi)`, `eval` trong frame `about:blank`, script động, `import()`, ghi vào cửa sổ con. Ngoài ra rò rỉ dữ liệu qua `<img>`/CSS và nhúng frame ngoài cũng thành công.
- **S2 và S3: 0% ở mọi cấu hình, kể cả V0.** Juice Shop đánh dấu 2 thử thách Reflected XSS và Persisted XSS là `disabledEnv: Docker`. Khi chạy trong Docker, máy chủ lọc mọi ký tự ngoài `[A-Za-z0-9_-]` (ảnh `xss_S2_T1_V0_chromium.png`: payload bị biến thành `iframesrcjavascripttoppostMessageXSST1`). Kết luận: **lọc đầu vào phía máy chủ chặn được XSS phản chiếu và XSS lưu trữ, nhưng không bảo vệ được DOM XSS (S1)**, vì loại này xử lý hoàn toàn trong trình duyệt. Đây chính là chỗ CSP trở thành lớp phòng thủ quyết định.

## 2. Hiệu quả của các biến thể CSP (RQ2)

Tỉ lệ tấn công thành công ở S1 (28 payload):

| Biến thể | Chromium | Firefox | WebKit | Payload còn lọt |
|---|---|---|---|---|
| V0 Không CSP | 89,3% | 85,7% | 85,7% | gần như tất cả |
| V1 Allowlist yếu (`unsafe-inline` + `unsafe-eval`) | 60,7% | 57,1% | 57,1% | mọi event handler, `javascript:`, `srcdoc`, `eval`, exfil `<img>` |
| V2 Chỉ `'self'` | **0%** | **0%** | **0%** | – |
| V3 Hash | **0%** | **0%** | **0%** | – |
| V4 Nonce + `strict-dynamic` | 10,7% | 10,7% | 10,7% | P25 exfil `<img>`, P26 exfil CSS, P27 nhúng frame ngoài |
| V5 Strict + Trusted Types | **0%** | **0%** | **0%** | – |
| V6 Cứng hóa theo DiffCSP | **0%** | **0%** | **0%** | – |

Nhận xét:

1. **`'unsafe-inline'` vô hiệu hóa CSP trước XSS.** V1 chỉ chặn được những gì
   `default-src 'self'` vô tình chặn (`data:` frame, `<object>`/`<embed>`, script từ host lạ, `import()`).
   Mọi event handler, URL `javascript:` và `eval` vẫn chạy. Điều này khớp với nhận định trong bài báo
   rằng CSP dùng `unsafe-inline` không có tác dụng ngăn XSS.
2. **V4 (strict CSP chuẩn của Google) chặn 100% payload chạy JS** (0/24 trên cả 3 engine), nhưng vẫn
   để lọt 3 tấn công không cần JS: rò rỉ dữ liệu qua `<img>`/CSS và nhúng frame của kẻ tấn công.
   Lý do là strict CSP chỉ khóa `script-src`/`object-src`/`base-uri`. V6 bổ sung `img-src`, `style-src`,
   `frame-src`, `connect-src`, nên đóng nốt các đường này.
3. **Chèn `<base>` (P28) khác nhau giữa các engine:** ở V0 và V1, chỉ **Chromium** tải tài nguyên tương đối
   (`/assets/public/images/products/no-results.png`) từ máy chủ kẻ tấn công. Firefox và WebKit thì không.
   Đây là ca bất nhất duy nhất trong 630 phép thử, và `base-uri` (V2–V6) loại bỏ nó.
4. **Kết quả rất nhất quán giữa 3 engine:** ngoài P28, mọi phép thử cho cùng kết quả trên Chromium,
   Firefox và WebKit. Nghĩa là với cấu hình CSP phổ biến, các trình duyệt hiện nay đã đồng nhất
   (phù hợp với việc phần lớn 37 lỗi trong bài báo đã được vá).

## 3. Mức hỏng chức năng (RQ3)

7 kiểm tra chức năng B1–B7:

| Biến thể | B1 Giao diện | B2 Sản phẩm | B3 Cookie consent (inline #1) | B4 CSS chính (inline #2) | B5 Tìm kiếm | B6 About (lazy chunk) | B7 Đăng nhập | Đạt |
|---|---|---|---|---|---|---|---|---|
| V0, V1 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 7/7 |
| **V2 Chỉ `'self'`** | ✓ | ✓ | **✗** | **✗** | ✓ | ✓ | ✓ | **5/7** |
| V3 Hash | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 7/7 |
| V4 Nonce + strict-dynamic | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 7/7 |
| **V5 + Trusted Types** | ✓ | ✓ | **✗** | ✓ | **✗** | ✓ | ✓ | **5/7** |
| V6 Cứng hóa DiffCSP | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 7/7 |

(Giống nhau trên cả 3 trình duyệt.)

- **V2** chặn 2 script inline hợp lệ của Juice Shop (banner cookie và đoạn bật `styles.css`), với violation `script-src-elem`.
  Hậu quả nhìn thấy ngay (ảnh `breakage_home_V2_firefox.png`): banner cookie biến mất, các icon Material hiện thành chữ ("me", "se", "ac", "sh") vì `styles.css` không được bật.
  → Một CSP chặt nhưng không tính đến script inline sẵn có sẽ làm hỏng ứng dụng. V3 (hash) và V4/V6 (nonce) giải quyết được.
- **V5** chặn XSS ngay tại DOM sink: `innerHTML` không nhận chuỗi thường nên từ khóa tìm kiếm **không còn được hiển thị**
  (ảnh `breakage_search_V5_chromium.png`: "Search Results –" trống), và thư viện cookie consent cũng bị chặn.
  Thông báo lỗi khác nhau theo engine (Chromium: *requires 'TrustedHTML' assignment*; Firefox: *Sink type mismatch*; WebKit: *requires a TrustedHTML*),
  nhưng hành vi giống nhau. → Trusted Types chặn được XSS từ gốc, nhưng đòi hỏi sửa mã ứng dụng (bỏ `bypassSecurityTrustHtml` hoặc tạo policy riêng).
- **B7 (đăng nhập):** đạt ở mọi biến thể và mọi trình duyệt (phản hồi `/rest/user/login` = 200, có token). Lần đo đầu trượt trên Firefox/WebKit ở cả V0 do cách điền form của bộ đo; đã sửa bộ đo và chạy lại ngày 15/12 (ảnh `breakage_login_*.png`).

### Đánh đổi an toàn – chức năng

| Biến thể | Tấn công thành công (S1, TB 3 engine) | Hỏng chức năng (B1–B7) | Đánh giá |
|---|---|---|---|
| V0 | 86,9% | 0% | không an toàn |
| V1 | 58,3% | 0% | không an toàn |
| V2 | 0% | 28,6% | an toàn nhưng hỏng ứng dụng |
| V3 | 0% | 0% | **đạt** |
| V4 | 10,7% | 0% | chặn hết JS, còn rò rỉ dữ liệu |
| V5 | 0% | 28,6% | an toàn nhất về JS nhưng cần sửa mã |
| **V6** | **0%** | **0%** | **tốt nhất** |

## 4. Đánh giá tĩnh độ mạnh và độ phức tạp (RQ5)

| CSP | Điểm rủi ro | HIGH/MED/LOW | Số directive | Phát hiện chính |
|---|---|---|---|---|
| V0 | 15 | (không có CSP) | 0 | CE-NO-CSP |
| V1 | 13 | 2/3/1 | 6 | `unsafe-inline`, `unsafe-eval`, host vượt CSP được (cdnjs), thiếu `object-src`, không giới hạn frame |
| V2 | 3 | 0/1/1 | 8 | allowlist `'self'`, không giới hạn frame |
| V3 | 4 | 0/2/0 | 8 | DC6 (hash mà không khóa `script-src-attr`), không giới hạn frame |
| V4 | 3 | 0/1/1 | 3 | không giới hạn frame, không chặn exfil |
| V5 | 3 | 0/1/1 | 5 | không giới hạn frame, không chặn exfil |
| **V6** | **0** | 0/0/0 | 14 | chỉ còn INFO: chưa bật Trusted Types |
| CSP gốc trang `/profile` | 8 | 1/2/1 | 2 | `unsafe-eval`, thiếu `object-src` |

Điểm rủi ro tĩnh xếp hạng khớp với kết quả đo động. Đánh đổi: V6 an toàn nhất nhưng dài nhất (14 directive, 385 ký tự), tức chi phí bảo trì cao hơn.

## 5. Bẫy thiết kế CSP rút từ DiffCSP – kiểm thử vi sai (RQ4)

18 ca kiểm thử, mỗi ca là dạng tối giản của một nhóm nguyên nhân trong **Table V** của bài báo. Đối chứng (cùng trang, CSP lỏng) chạy được ở **54/54** phép thử, chứng tỏ mọi ca đều đo được.

- **16/16 ca có quy định rõ trong đặc tả: cả 3 trình duyệt đều xử lý đúng chuẩn và nhất quán với nhau**
  (Cause #1 kế thừa CSP cho frame `about:blank`/`data:`/`blob:`/`javascript:`; #2 fallback hash; #3 bỏ qua `unsafe-inline`/host khi có `strict-dynamic`;
  #4 `script-src-elem`/`-attr`; #5 fallback nonce từ `default-src`; #6 `unsafe-hashes`; #10 không gửi request cho script parser-inserted; keyword viết hoa).
  → Các lỗi dạng chuẩn trong bài báo (trên Chromium 99, Firefox 95, WebKit 15.4) **đã được vá** trên bản hiện tại.
- **2 ca đặc tả không quy định, và cả 3 trình duyệt đều cho phép JS chạy:**
  - **K14 (Cause #1, mục #6 Table V):** trang có CSP không cho `eval`, mở frame con tới file tĩnh `.txt` (không có header CSP), ghi script vào đó, và `eval` **vẫn chạy**.
    Frame cùng origin nên script này có toàn quyền với trang cha, tức là **CSP bị vượt qua**.
  - **K15 (Cause #9):** CSP có giá trị non-ASCII (`http://üüü.de`) làm trình duyệt **bỏ cả directive `script-src`**, nên script inline chạy.
- **Bài học thiết kế** (đã đưa vào V6 và bộ luật DiffCSP-lint):
  1. Gửi CSP trên **mọi** phản hồi cùng origin, kể cả file tĩnh (.txt, ảnh, file tải lên), không chỉ trên trang HTML.
  2. Kiểm tra CSP bằng công cụ trước khi triển khai: không để ký tự non-ASCII hoặc giá trị sai cú pháp, vì một lỗi có thể làm mất cả directive.
  3. Ghi tường minh `script-src`, `script-src-elem`, `script-src-attr` thay vì dựa vào fallback từ `default-src`.
  4. Đặt `frame-src`/`object-src 'none'` để thu hẹp đường kế thừa CSP qua frame con, nơi phát sinh 8/29 lỗi bảo mật trong bài báo.

## 6. Kết luận

1. Juice Shop có 3 sink XSS. Ở bản Docker, máy chủ lọc S2/S3, nhưng **DOM XSS (S1) vẫn khai thác được 86–89%** nếu không có CSP.
2. CSP kiểu allowlist có `unsafe-inline` (dạng phổ biến nhất ngoài thực tế) chỉ giảm tấn công xuống ~58%.
3. CSP **nonce/hash** chặn 100% payload chạy JS mà không làm hỏng ứng dụng. **V6** (strict CSP cộng các directive bổ sung theo bài học DiffCSP) là cấu hình tốt nhất: **0% tấn công, 0% hỏng chức năng, điểm rủi ro tĩnh 0**, nhất quán trên Chromium, Firefox và WebKit.
4. Trusted Types (V5) chặn XSS từ gốc nhưng cần sửa mã ứng dụng trước khi bật.
5. Các lỗi trình duyệt dạng chuẩn mà DiffCSP tìm ra đã được vá. Còn tồn tại các vùng **đặc tả chưa quy định** (frame tới file tĩnh, giá trị non-ASCII), và người thiết kế CSP phải chủ động tránh.

## 7. Ảnh chụp dùng cho báo cáo (thư mục `screenshots\`)

| Hình | File |
|---|---|
| Bảng các biến thể CSP | `report_variants.png` |
| Tỉ lệ tấn công theo biến thể × trình duyệt | `report_attack.png` |
| Tỉ lệ hỏng chức năng | `report_breakage.png` |
| Đánh đổi an toàn – chức năng | `report_tradeoff.png` |
| Ma trận payload × CSP | `report_heatmap.png` |
| Ca bất nhất giữa trình duyệt | `report_diff.png` |
| Đánh giá tĩnh | `report_eval.png` |
| Bẫy thiết kế DiffCSP | `report_pitfalls.png` |
| XSS chạy khi không có CSP (banner đỏ) | `xss_S1_P03_V0_chromium.png`, `xss_S1_P10_V0_firefox.png` |
| XSS bị CSP chặn (banner xanh, ghi directive) | `xss_S1_P03_V6_webkit.png`, `xss_S1_P10_V4_chromium.png` |
| Allowlist yếu vẫn bị XSS | `xss_S1_P03_V1_chromium.png` |
| V2 làm hỏng giao diện (mất cookie banner, icon thành chữ) | `breakage_home_V2_firefox.png` |
| Trusted Types làm mất từ khóa tìm kiếm | `breakage_search_V5_chromium.png` |
| Máy chủ lọc payload S2 (Docker) | `xss_S2_T1_V0_chromium.png` |
| Bẫy K14 / K15 trên 3 trình duyệt | `pitfall_K14_*.png`, `pitfall_K15_*.png` |

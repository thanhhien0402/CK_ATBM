@echo off
chcp 65001 >nul
cd /d "%~dp0"
title DT070 - Thiet ke CSP
if "%BASE_URL%"=="" set BASE_URL=http://localhost:3000
echo [0/7] Kiem tra Juice Shop tai %BASE_URL% ...
node scripts\00-check.js || goto :end
echo [1/7] Cai thu vien va trinh duyet Playwright (chromium, firefox, webkit)...
call npm install --no-audit --no-fund
call npx playwright install chromium firefox webkit
echo [2/7] Danh gia tinh CSP...
node scripts\03-csp-evaluate.js
echo [3/7] Bay thiet ke CSP tu DiffCSP (3 trinh duyet)...
node scripts\04-diffcsp-pitfalls.js
set CONTROL=1
node scripts\04-diffcsp-pitfalls.js
set CONTROL=
echo [4/7] Kiem tra hong chuc nang (breakage)...
node scripts\02-breakage.js
echo [5/7] Ma tran XSS x CSP x trinh duyet (khoang 15-25 phut)...
node scripts\01-xss-matrix.js
echo [6/7] Persisted XSS trang quan tri...
node scripts\05-persisted-xss.js
echo [7/7] Tong hop bao cao va chup anh...
node scripts\06-report.js
echo.
echo XONG. Ket qua: %~dp0..\results\thiet-ke-csp
:end
pause

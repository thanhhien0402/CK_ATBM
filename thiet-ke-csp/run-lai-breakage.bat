@echo off
chcp 65001 >nul
cd /d "%~dp0"
title DT070 - Chay lai kiem tra chuc nang
if "%BASE_URL%"=="" set BASE_URL=http://localhost:3000
node scripts\00-check.js || goto :end
echo [1/2] Kiem tra hong chuc nang (breakage), khoang 3-5 phut...
node scripts\02-breakage.js
echo [2/2] Tong hop bao cao va chup anh...
node scripts\06-report.js
echo XONG.
:end
pause

@echo off
chcp 65001 >nul
title Camgöz SIEM
cd /d "%~dp0"

echo.
echo  Kütüphaneler kontrol ediliyor, ilk seferde 1-2 dakika sürebilir...
py -m pip install -q --disable-pip-version-check -r requirements.txt
if errorlevel 1 (
  echo  Kurulum tamamlanamadı. İnternet bağlantını ve "py --version" çıktısını kontrol et.
  pause
  exit /b 1
)
py run.py serve
pause

@echo off
chcp 65001 >nul
set PYTHONUTF8=1
set PYTHONIOENCODING=utf-8
cd /d %~dp0
if "%~1"=="" (
  python -X utf8 -u e2e-retest.py --candidates candidates.txt
) else (
  python -X utf8 -u e2e-retest.py %*
)
pause

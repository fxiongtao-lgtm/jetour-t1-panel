@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo Starting Jetour T1 local web bridge ...
.venv-mcp\Scripts\python.exe local\web_server.py --open
pause

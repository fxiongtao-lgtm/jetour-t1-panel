@echo off
setlocal
cd /d "%~dp0.."

rem ===== 公网版启动脚本。按需修改下面的环境变量后运行 =====
rem 反代模式(Caddy/Nginx 终结 TLS)：保持 127.0.0.1，并设 JETOUR_TRUST_PROXY=1
rem 直连公网模式：JETOUR_BIND=0.0.0.0，并务必配 JETOUR_TLS_CERT / JETOUR_TLS_KEY
if not defined JETOUR_BIND set JETOUR_BIND=127.0.0.1
if not defined JETOUR_PUBLIC_PORT set JETOUR_PUBLIC_PORT=8790

rem set JETOUR_TRUST_PROXY=1
rem set JETOUR_TLS_CERT=C:\jetour\cert.pem
rem set JETOUR_TLS_KEY=C:\jetour\key.pem
rem set JETOUR_ALLOW_IPS=1.2.3.4,5.6.7.8

python local\public_server.py
endlocal

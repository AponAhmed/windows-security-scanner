@echo off
title Security Scanner
echo Starting the security scanner. Choose Yes when Windows asks for permission.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Security-Scanner.ps1"
if not "%errorlevel%"=="0" pause

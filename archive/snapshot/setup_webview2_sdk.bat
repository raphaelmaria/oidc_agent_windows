@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup_webview2_sdk.ps1"
if %ERRORLEVEL% NEQ 0 (
    echo Failed to setup WebView2 SDK.
    exit /b %ERRORLEVEL%
)

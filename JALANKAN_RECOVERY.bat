@echo off
title Browser Recovery & Safe Cleanup Tool
:: Auto-elevate to Administrator cleanly if not already Admin
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Meminta izin Administrator... klik YES pada jendela UAC.
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

cd /d "%~dp0"
set "PYEXE="

:: 1. Check PATH python (skip WindowsApps Store stub)
where python >nul 2>&1 && (
    for /f "delims=" %%P in ('where python 2^>nul') do (
        echo "%%P" | findstr /I "WindowsApps" >nul || (set "PYEXE=%%P" & goto :found_py)
    )
)

:: 2. Check current user & system Python / Miniforge / Conda locations dynamically
for %%D in (
    "%USERPROFILE%\miniforge3\python.exe"
    "%USERPROFILE%\miniconda3\python.exe"
    "%USERPROFILE%\anaconda3\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python314\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python313\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
    "C:\Python314\python.exe"
    "C:\Python313\python.exe"
    "C:\Python312\python.exe"
) do (
    if exist %%D (
        set "PYEXE=%%~D"
        goto :found_py
    )
)

:: 3. Fallback: scan other local user folders if elevated from a separate admin account
for /d %%U in (C:\Users\*) do (
    for %%S in (
        "miniforge3\python.exe"
        "miniconda3\python.exe"
        "AppData\Local\Programs\Python\Python314\python.exe"
        "AppData\Local\Programs\Python\Python313\python.exe"
        "AppData\Local\Programs\Python\Python312\python.exe"
        "AppData\Local\Programs\Python\Python311\python.exe"
    ) do (
        if exist "%%U\%%~S" (
            set "PYEXE=%%U\%%~S"
            goto :found_py
        )
    )
)

echo [ERROR] Python tidak ditemukan di laptop ini!
echo Install cepat lewat PowerShell: winget install -e --id Python.Python.3.12
pause
exit /b 1

:found_py
echo Menggunakan Python: "%PYEXE%"
"%PYEXE%" -u "%~dp0recovery_tool.py"
echo.
pause

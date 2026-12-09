# One-line launcher for Windows Browser DPAPI Recovery & Safe Cleanup Tool
# Usage (PowerShell):
#   irm https://raw.githubusercontent.com/rofiperlungoding/win-browser-dpapi-recovery/main/run.ps1 | iex

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$RepoRaw = 'https://raw.githubusercontent.com/rofiperlungoding/win-browser-dpapi-recovery/main'
$WorkDir = Join-Path $env:TEMP 'win_browser_dpapi_recovery'
New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null

$ToolPath = Join-Path $WorkDir 'recovery_tool.py'
$SelfPath = Join-Path $WorkDir 'run.ps1'

# Auto-elevate to Administrator cleanly if not already Admin
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    Write-Host '[INFO] Meminta izin Administrator... klik YES pada jendela UAC.' -ForegroundColor Yellow
    Invoke-WebRequest -UseBasicParsing -Uri "$RepoRaw/run.ps1" -OutFile $SelfPath
    Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$SelfPath`""
    return
}

Write-Host '[1/2] Mengunduh recovery_tool.py versi terbaru dari GitHub...' -ForegroundColor Cyan
Invoke-WebRequest -UseBasicParsing -Uri "$RepoRaw/recovery_tool.py" -OutFile $ToolPath

function Find-PythonExe {
    # 1. PATH python (skip WindowsApps stub)
    foreach ($cmd in @('python.exe', 'python3.exe')) {
        $found = Get-Command $cmd -ErrorAction SilentlyContinue
        if ($found -and $found.Source -and ($found.Source -notmatch 'WindowsApps') -and (Test-Path $found.Source)) {
            return $found.Source
        }
    }
    # 2. Check current user & all C:\Users\* common Python / miniforge / conda paths
    $roots = @($env:USERPROFILE)
    Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        if ($_.Name -notin @('Public','Default','Default User','All Users','defaultuser0') -and ($roots -notcontains $_.FullName)) {
            $roots += $_.FullName
        }
    }
    foreach ($r in $roots) {
        foreach ($sub in @('miniforge3\python.exe','miniconda3\python.exe','anaconda3\python.exe','mambaforge\python.exe')) {
            $p = Join-Path $r $sub
            if (Test-Path $p) { return $p }
        }
        $pyBase = Join-Path $r 'AppData\Local\Programs\Python'
        if (Test-Path $pyBase) {
            $cand = Get-ChildItem $pyBase -Directory -Filter 'Python3*' -ErrorAction SilentlyContinue |
                Sort-Object Name -Descending | ForEach-Object { Join-Path $_.FullName 'python.exe' } |
                Where-Object { Test-Path $_ } | Select-Object -First 1
            if ($cand) { return $cand }
        }
    }
    # 3. System-wide C:\Python3* or Program Files
    foreach ($glob in @('C:\Python3*\python.exe', 'C:\Program Files\Python3*\python.exe', 'C:\ProgramData\miniforge3\python.exe', 'C:\ProgramData\miniconda3\python.exe')) {
        $cand = Get-Item $glob -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1
        if ($cand) { return $cand.FullName }
    }
    return $null
}

$py = Find-PythonExe
if (-not $py) {
    Write-Host '[ERROR] Python 3 tidak ditemukan di laptop ini.' -ForegroundColor Red
    Write-Host 'Install cepat via terminal: winget install -e --id Python.Python.3.12' -ForegroundColor Yellow
    Write-Host 'Atau download dari https://www.python.org/downloads/ lalu jalankan ulang perintah ini.' -ForegroundColor Yellow
    Read-Host 'Tekan Enter untuk keluar'
    return
}

Write-Host "[2/2] Menjalankan tool dengan Python: $py" -ForegroundColor Green
& $py -u $ToolPath
Write-Host ''
Read-Host 'Selesai. Tekan Enter untuk menutup jendela ini'

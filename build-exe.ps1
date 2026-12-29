# Build sideyue-pair.exe (Windows, Python 3.11+)
# Usage: powershell -ExecutionPolicy Bypass -File build-exe.ps1
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
if (-not (Test-Path .venv)) { py -3 -m venv .venv }
& .\.venv\Scripts\python.exe -m pip install -q --upgrade pip
& .\.venv\Scripts\python.exe -m pip install -q -r requirements.txt pyinstaller
& .\.venv\Scripts\python.exe -m PyInstaller --onefile --console `
    --name sideyue-pair `
    --collect-all winrt `
    sideyue_pair_main.py
Write-Host "Built: dist\sideyue-pair.exe"
Get-FileHash dist\sideyue-pair.exe -Algorithm SHA256

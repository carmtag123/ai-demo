# One-shot setup + launch for Windows 10/11. Safe to re-run.
# Usage (PowerShell):  cd $HOME\Desktop\ai-demo ; powershell -ExecutionPolicy Bypass -File .\run_demo_windows.ps1
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
function Say($m) { Write-Host "`n==> $m" -ForegroundColor Cyan }
function Refresh-Path { $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User") }
function Have($c) { [bool](Get-Command $c -ErrorAction SilentlyContinue) }

if (-not (Have winget)) { throw "winget not found. Install 'App Installer' from the Microsoft Store, then re-run." }

# 1. Python 3.12 (python.org build includes Tk) and uv
if (-not (Have py) -or -not ((py -3.12 --version) 2>$null)) {
    Say "Installing Python 3.12"
    winget install -e --id Python.Python.3.12 --accept-package-agreements --accept-source-agreements
    Refresh-Path
}
if (-not (Have uv)) { Say "Installing uv"; winget install -e --id astral-sh.uv --accept-package-agreements --accept-source-agreements; Refresh-Path }

# 2. Virtualenv + packages
if (-not (Test-Path .venv\Scripts\python.exe)) { Say "Creating virtualenv"; uv venv --python 3.12 .venv }
Say "Installing Python packages (a few minutes the first time)"
uv pip install --python .venv\Scripts\python.exe -r requirements.txt
if ($LASTEXITCODE -ne 0) {
    Write-Host "Package install failed. If the error mentions a C++ compiler, install 'Build Tools for Visual Studio' (C++ workload) and re-run." -ForegroundColor Yellow
    exit 1
}
& .venv\Scripts\python.exe -c "import tkinter, ttkbootstrap"
if ($LASTEXITCODE -ne 0) { throw "Tk missing from this Python install." }

# 3. Ollama + model
if (-not (Have ollama)) { Say "Installing Ollama"; winget install -e --id Ollama.Ollama --accept-package-agreements --accept-source-agreements; Refresh-Path }
function Ollama-Up { try { Invoke-RestMethod http://localhost:11434/api/tags -TimeoutSec 2 | Out-Null; $true } catch { $false } }
if (-not (Ollama-Up)) {
    Say "Starting Ollama"
    Start-Process ollama -ArgumentList "serve" -WindowStyle Hidden
    1..30 | ForEach-Object { if (-not (Ollama-Up)) { Start-Sleep 1 } }
}
if (-not ((Invoke-RestMethod http://localhost:11434/api/tags).models.name -match "llama3.1:8b")) {
    Say "Pulling llama3.1:8b (about 5 GB, first time only)"
    ollama pull llama3.1:8b
}

# 4. Prompt Guard (optional)
& .venv\Scripts\python.exe -c "import huggingface_hub,sys; sys.exit(0 if huggingface_hub.get_token() else 1)" 2>$null
if ($LASTEXITCODE -ne 0) {
    Say "Prompt Guard 2 is OFF (no Hugging Face login on this PC)"
    Write-Host "To enable: accept the licence at https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M"
    Write-Host "then run:  .venv\Scripts\hf auth login   (the demo works without it)"
}

# 5. Launch
Say "Launching the demo. Press 'Start services' in the window."
Write-Host "Note: real NVIDIA OpenShell is not installed by this script, so the GUI uses the 'OpenShell-style (emulated)' backend."
& .venv\Scripts\python.exe gui_demo.py

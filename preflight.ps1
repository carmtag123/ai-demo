# Pre-flight check for the Arizona Ops cybersecurity demo.
# Double-click preflight.bat, or run:  powershell -ExecutionPolicy Bypass -File preflight.ps1
# By default it fixes safe things (starts Docker Desktop, restarts the gateway, removes a stale
# Error-phase sandbox). Use -NoFix to only report. Use -Launch to start the GUI when everything passes.
param([switch]$NoFix, [switch]$Launch)

$Distro = "Ubuntu-24.04"
$DockerExe = "C:\Program Files\Docker\Docker\Docker Desktop.exe"
$fails = 0; $warns = 0

function Show($status, $name, $detail) {
    $color = @{ PASS = "Green"; FAIL = "Red"; WARN = "Yellow" }[$status]
    Write-Host ("[{0}] " -f $status) -ForegroundColor $color -NoNewline
    Write-Host ("{0,-22} {1}" -f $name, $detail)
    if ($status -eq "FAIL") { $script:fails++ }
    if ($status -eq "WARN") { $script:warns++ }
}
function DockerUp {
    docker info --format '{{.ServerVersion}}' 2>$null | Out-Null
    return ($LASTEXITCODE -eq 0)
}

Write-Host ""
Write-Host "Arizona Ops demo pre-flight" -ForegroundColor Cyan
Write-Host "---------------------------"

# 1. Docker Desktop
if (-not (DockerUp)) {
    if (-not $NoFix -and (Test-Path $DockerExe)) {
        Write-Host "Docker Desktop is not running. Starting it (up to 3 minutes)..." -ForegroundColor Yellow
        Start-Process -FilePath $DockerExe
        for ($i = 0; $i -lt 36 -and -not (DockerUp); $i++) { Start-Sleep -Seconds 5 }
    }
}
if (DockerUp) { Show PASS "Docker Desktop" ("engine " + (docker info --format '{{.ServerVersion}}')) }
else { Show FAIL "Docker Desktop" "not running. Open Docker Desktop and wait for the whale icon to settle." }

# 2. Docker host networking (OpenShell needs it)
$settings = Join-Path $env:APPDATA "Docker\settings-store.json"
if (Test-Path $settings) {
    if (Select-String -Path $settings -Pattern '"HostNetworkingEnabled":\s*true' -Quiet) {
        Show PASS "Host networking" "enabled"
    } else {
        Show FAIL "Host networking" "off. Docker Desktop > Settings > Resources > Network > Enable host networking"
    }
} else { Show WARN "Host networking" "could not read Docker settings" }

# 3. WSL distro
$wslList = (wsl -l -q) -join "`n" -replace "`0", ""
if ($wslList -match [regex]::Escape($Distro)) { Show PASS "WSL distro" $Distro }
else { Show FAIL "WSL distro" "$Distro not found" }

# 4. Checks inside WSL
if ($fails -eq 0 -or (DockerUp)) {
    $drive = $PSScriptRoot.Substring(0, 1).ToLower()
    $rest = $PSScriptRoot.Substring(2) -replace "\\", "/"
    $script = "/mnt/$drive$rest/preflight_wsl.sh"
    $fix = if ($NoFix) { "0" } else { "1" }
    Write-Host "Running checks inside WSL (about 30 seconds)..." -ForegroundColor DarkGray
    $out = wsl -d $Distro -- env FIX=$fix bash -l $script 2>&1
    foreach ($line in $out) {
        $parts = "$line".Split("|", 3)
        if ($parts.Count -eq 3 -and @("PASS", "FAIL", "WARN") -contains $parts[0]) { Show $parts[0] $parts[1] $parts[2] }
    }
}

# 5. Result
Write-Host ""
if ($fails -eq 0) {
    Write-Host "READY FOR DEMO" -ForegroundColor Green -NoNewline
    if ($warns -gt 0) { Write-Host " ($warns warning(s) above)" -ForegroundColor Yellow } else { Write-Host "" }
    Write-Host "Launch: wsl -d $Distro -- bash -lc `"cd ~/ai-demo && .venv/bin/python gui_demo.py`""
    Write-Host "Then press Start services and check all four lights are green."
    if ($Launch) { Start-Process wsl -ArgumentList "-d", $Distro, "--", "bash", "-lc", "cd ~/ai-demo && .venv/bin/python gui_demo.py" }
} else {
    Write-Host "NOT READY: $fails problem(s) above." -ForegroundColor Red
    Write-Host "If OpenShell keeps failing after Docker is up, run:  wsl --terminate $Distro   then re-run this check."
}
Write-Host ""
exit $fails

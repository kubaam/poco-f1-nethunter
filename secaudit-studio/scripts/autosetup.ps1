<#
.SYNOPSIS
SecAudit Studio - Windows Best-Effort Capability Check, Setup & Self-Test
#>
param(
    [switch]$Start,
    [string]$BindHost = "127.0.0.1",
    [int]$Port = 8788
)

$ErrorActionPreference = "Stop"
$RootDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Write-Host "[autosetup.ps1] Root: $RootDir"

Write-Host "`n=== Platform Capability Notice ==="
Write-Host "Windows NDIS/WDI restricts raw nl80211 monitor mode, channel injection, and raw BlueZ GATT scanning."
Write-Host "Passive Wi-Fi (netsh), LAN ARP/TCP/nmap, Web/TLS hygiene, SQLite WAL, and UI features run natively."

$tools = @("python", "node", "npm", "nmap", "tshark", "netsh", "arp")
foreach ($t in $tools) {
    $cmd = Get-Command $t -ErrorAction SilentlyContinue
    if ($cmd) {
        Write-Host "  [OK] $t -> $($cmd.Source)"
    } else {
        Write-Host "  [MISSING] $t"
    }
}

Write-Host "`n=== Wireless & Bluetooth Hardware Probe ==="
try { netsh wlan show interfaces | Select-String -Pattern "Name|Description|State|SSID|Signal" } catch { Write-Host "  netsh wlan unavailable" }
try { Get-PnpDevice -Class Bluetooth -Status OK -ErrorAction SilentlyContinue | Select-Object -First 4 FriendlyName, InstanceId | Format-Table -AutoSize } catch {}

$VenvDir = Join-Path $RootDir ".venv"
$VenvPy = Join-Path $VenvDir "Scripts\python.exe"
if (-not (Test-Path $VenvPy)) {
    Write-Host "`n[autosetup.ps1] Creating virtual environment at $VenvDir..."
    python -m venv $VenvDir
}

& $VenvPy -m pip install --upgrade pip | Out-Null
& $VenvPy -m pip install -r (Join-Path $RootDir "backend\requirements.txt")

if (Get-Command npm -ErrorAction SilentlyContinue) {
    Push-Location (Join-Path $RootDir "frontend")
    try {
        npm install
        if ($LASTEXITCODE -ne 0) { throw "npm install failed" }
        npm run build
        if ($LASTEXITCODE -ne 0) { throw "npm run build failed" }
    } finally {
        Pop-Location
    }
}

Push-Location $RootDir
try {
    & $VenvPy -m backend.selftest
    if ($LASTEXITCODE -ne 0) { throw "backend.selftest failed" }
    if ($Start) {
        Write-Host "`n[autosetup.ps1] Launching SecAudit Studio on http://${BindHost}:${Port} ..."
        & $VenvPy -m uvicorn backend.main:app --host $BindHost --port $Port
    }
} finally {
    Pop-Location
}

param(
    [string]$Serial = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$Adb = Join-Path $RepoRoot "platform-tools\adb.exe"

$devicesOut = & $Adb devices
$deviceLine = $devicesOut | Where-Object { $_ -match "^\S+\s+device$" } | Select-Object -First 1
if (-not $deviceLine) { throw "No ADB device attached" }
$targetSerial = if ($Serial) { $Serial } else { ($deviceLine -split "\s+")[0] }

Write-Host "[deploy-device] Deploying companion to $targetSerial"

function Invoke-AdbShell {
    param([string]$Cmd)
    & $Adb -s $targetSerial shell "su -c `"$Cmd`""
}

# 1. Push postinstall and nh-panel files to /data/local/tmp
& $Adb -s $targetSerial push (Join-Path $RepoRoot "postinstall\kali-chroot.sh") /data/local/tmp/
& $Adb -s $targetSerial push (Join-Path $RepoRoot "postinstall\start-services.sh") /data/local/tmp/
& $Adb -s $targetSerial push (Join-Path $RepoRoot "postinstall\verify.sh") /data/local/tmp/
& $Adb -s $targetSerial push (Join-Path $RepoRoot "postinstall\setup-all.sh") /data/local/tmp/
& $Adb -s $targetSerial push (Join-Path $RepoRoot "postinstall\boot-service.sh") /data/local/tmp/
& $Adb -s $targetSerial push (Join-Path $RepoRoot "adapters\manifest.json") /data/local/tmp/adapters_manifest.json

& $Adb -s $targetSerial shell "rm -rf /data/local/tmp/nh-panel && mkdir -p /data/local/tmp/nh-panel"
Get-ChildItem -Path (Join-Path $RepoRoot "nh-panel") -Filter "*.py" | ForEach-Object {
    & $Adb -s $targetSerial push $_.FullName /data/local/tmp/nh-panel/
}

# Copy from /data/local/tmp to root locations as root
Invoke-AdbShell "mkdir -p /data/local/nhsystem/kali-arm64/opt/nh-panel /data/local/nhsystem/kali-arm64/root"
Invoke-AdbShell "cp /data/local/tmp/nh-panel/* /data/local/nhsystem/kali-arm64/opt/nh-panel/"
Invoke-AdbShell "cp /data/local/tmp/adapters_manifest.json /data/local/nhsystem/kali-arm64/opt/adapters_manifest.json"

# 2. Clean old offensive scripts from device
Invoke-AdbShell "rm -f /data/local/tmp/eviltwin /data/local/tmp/nh-auto /data/local/tmp/ap-test.sh /data/local/tmp/hid-test.sh /data/local/tmp/wpa3-tools.sh"
Invoke-AdbShell "rm -f /data/local/nhsystem/kali-arm64/usr/local/bin/eviltwin /data/local/nhsystem/kali-arm64/usr/local/bin/nh-auto"
Invoke-AdbShell "chmod 755 /data/local/tmp/*.sh /data/local/nhsystem/kali-arm64/opt/nh-panel/*.py"

# 3. Update boot service and restart chroot services with hardened loopback nh-panel
Invoke-AdbShell "cp /data/local/tmp/boot-service.sh /data/adb/service.d/nethunter-boot.sh && chmod 755 /data/adb/service.d/nethunter-boot.sh"
Invoke-AdbShell "cp /data/local/tmp/start-services.sh /data/local/nhsystem/kali-arm64/root/start-services.sh && chmod 755 /data/local/nhsystem/kali-arm64/root/start-services.sh"
Invoke-AdbShell "cp /data/local/tmp/verify.sh /data/local/nhsystem/kali-arm64/root/verify.sh && chmod 755 /data/local/nhsystem/kali-arm64/root/verify.sh"

Write-Host "[deploy-device] Restarting chroot companion services..."
Invoke-AdbShell "pkill -f nh-panel 2>/dev/null || true"
Invoke-AdbShell "sh /data/local/tmp/kali-chroot.sh bash /root/start-services.sh"

Start-Sleep -Seconds 2
$healthCheck = Invoke-AdbShell "curl -s http://127.0.0.1:8777/api/health"
Write-Host "[deploy-device] Health Check: $healthCheck"

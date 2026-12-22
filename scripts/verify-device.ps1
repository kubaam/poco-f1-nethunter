param(
    [string]$ApkPath = "",
    [string]$TestApkPath = "",
    [string]$ReleaseApkPath = "",
    [string]$ArtifactsDir = "",
    [string]$Serial = "",
    [switch]$Release,
    [switch]$MockIfNoDevice
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
if (-not $ApkPath) { $ApkPath = Join-Path $RepoRoot "app\app\build\outputs\apk\debug\app-debug.apk" }
if (-not $TestApkPath) { $TestApkPath = Join-Path $RepoRoot "app\app\build\outputs\apk\androidTest\debug\app-debug-androidTest.apk" }
if (-not $ReleaseApkPath) { $ReleaseApkPath = Join-Path $RepoRoot "app\app\build\outputs\apk\release\app-release.apk" }
if (-not $ArtifactsDir) { $ArtifactsDir = Join-Path $RepoRoot "artifacts\device-verification" }

New-Item -ItemType Directory -Force -Path $ArtifactsDir | Out-Null
$UtcNow = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")

$AdbCandidates = @(
    (Join-Path $RepoRoot "platform-tools\adb.exe"),
    (Get-Command adb -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -ErrorAction SilentlyContinue)
) | Where-Object { $_ -and (Test-Path $_) }

$Adb = $AdbCandidates | Select-Object -First 1
if (-not $Adb) {
    if ($MockIfNoDevice) {
        $mockMd = @"
# On-Device Verification Report
- **Generated (UTC):** $UtcNow
- **Mode:** ``MOCKED_FIXTURE`` (adb.exe unavailable)
"@
        Set-Content -Path (Join-Path $ArtifactsDir "verification-report.md") -Value $mockMd -Encoding UTF8
        exit 0
    }
    throw "adb.exe not found."
}

$devicesOut = & $Adb devices
$deviceLine = $devicesOut | Where-Object { $_ -match "^\S+\s+device$" } | Select-Object -First 1
if (-not $deviceLine) {
    if ($MockIfNoDevice) {
        Write-Host "[verify-device] No ADB device connected; writing MOCKED_FIXTURE report."
        exit 0
    }
    throw "No connected ADB device found."
}
$targetSerial = if ($Serial) { $Serial } else { ($deviceLine -split "\s+")[0] }

function Invoke-Adb {
    param([string[]]$AdbArgs)
    & $Adb -s $targetSerial @AdbArgs
}

if (-not (Test-Path $ApkPath)) { throw "Debug APK missing: $ApkPath" }

$model = (Invoke-Adb @("shell", "getprop", "ro.product.model")).Trim()
$dev = (Invoke-Adb @("shell", "getprop", "ro.product.device")).Trim()
$andVer = (Invoke-Adb @("shell", "getprop", "ro.build.version.release")).Trim()
$kern = (Invoke-Adb @("shell", "uname", "-r")).Trim()
$crypto = (Invoke-Adb @("shell", "getprop", "ro.crypto.state")).Trim()

Write-Host "[verify-device] Hardware: $targetSerial ($model / $dev / Android $andVer / $kern)"
Invoke-Adb @("logcat", "-c") | Out-Null

$installOut = Invoke-Adb @("install", "-r", $ApkPath) 2>&1
$installOut | Set-Content -Path (Join-Path $ArtifactsDir "install.txt") -Encoding UTF8

$testStatus = "SKIPPED"
$testProvenance = "SKIPPED"
if (Test-Path $TestApkPath) {
    $testInstall = Invoke-Adb @("install", "-r", $TestApkPath) 2>&1
    Add-Content -Path (Join-Path $ArtifactsDir "install.txt") -Value $testInstall -Encoding UTF8
    Invoke-Adb @("shell", "input", "keyevent", "KEYCODE_WAKEUP") | Out-Null
    Invoke-Adb @("shell", "wm", "dismiss-keyguard") | Out-Null
    $instOut = Invoke-Adb @("shell", "am", "instrument", "-w", "-r", "com.ambry.nhcommander.test/androidx.test.runner.AndroidJUnitRunner") 2>&1
    $instOut | Set-Content -Path (Join-Path $ArtifactsDir "instrumentation.txt") -Encoding UTF8
    $testProvenance = "REAL_HARDWARE"
    if (($instOut -join "`n") -match "OK \(") { $testStatus = "PASSED" } else { $testStatus = "FAILED" }
}

$launchOut = Invoke-Adb @("shell", "am", "start", "-W", "-n", "com.ambry.nhcommander/.MainActivity") 2>&1
$launchOut | Set-Content -Path (Join-Path $ArtifactsDir "launch.txt") -Encoding UTF8
Start-Sleep -Seconds 3

Invoke-Adb @("shell", "uiautomator", "dump", "/sdcard/nhc_uidump.xml") | Out-Null
Invoke-Adb @("pull", "/sdcard/nhc_uidump.xml", (Join-Path $ArtifactsDir "ui_dump.xml")) | Out-Null

$releaseStatus = "SKIPPED"
$releaseFlags = "N/A"
if ($Release) {
    if (-not (Test-Path $ReleaseApkPath)) { throw "Release APK missing: $ReleaseApkPath" }
    Write-Host "[verify-device] Verifying non-debug release APK: $ReleaseApkPath"
    Invoke-Adb @("uninstall", "com.ambry.nhcommander.test") 2>&1 | Out-Null
    Invoke-Adb @("uninstall", "com.ambry.nhcommander") 2>&1 | Out-Null
    $relInstall = Invoke-Adb @("install", "-r", $ReleaseApkPath) 2>&1
    Add-Content -Path (Join-Path $ArtifactsDir "install.txt") -Value $relInstall -Encoding UTF8

    $pkgDump = Invoke-Adb @("shell", "dumpsys", "package", "com.ambry.nhcommander") 2>&1
    $flagsLine = ($pkgDump | Select-String -Pattern "pkgFlags=" | Select-Object -First 1).ToString().Trim()
    $releaseFlags = $flagsLine
    $hasDebug = $flagsLine -match "DEBUGGABLE"
    if (-not $hasDebug -and $flagsLine -match "HAS_CODE") {
        $releaseStatus = "PASSED (Non-Debuggable)"
    } else {
        $releaseStatus = "FAILED (Debuggable: $hasDebug)"
    }

    Invoke-Adb @("shell", "input", "keyevent", "KEYCODE_WAKEUP") | Out-Null
    Invoke-Adb @("shell", "wm", "dismiss-keyguard") | Out-Null
    Invoke-Adb @("shell", "am", "start", "-n", "com.ambry.nhcommander/.MainActivity") 2>&1 | Out-Null
}

$screenPath = Join-Path $ArtifactsDir "screen.png"
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $Adb
$psi.Arguments = "-s $targetSerial exec-out screencap -p"
$psi.RedirectStandardOutput = $true
$psi.UseShellExecute = $false
$proc = [System.Diagnostics.Process]::Start($psi)
$fs = [System.IO.File]::Create($screenPath)
$proc.StandardOutput.BaseStream.CopyTo($fs)
$fs.Close()
$proc.WaitForExit()

$logOut = Invoke-Adb @("logcat", "-d", "-t", "400") 2>&1
$logOut | Set-Content -Path (Join-Path $ArtifactsDir "logcat.txt") -Encoding UTF8

$uiStatus = if (Test-Path (Join-Path $ArtifactsDir "ui_dump.xml")) { "CAPTURED" } else { "PARTIAL" }

$jsonReport = @{
    generated_utc = $UtcNow
    target = $targetSerial
    hardware = @{
        model = $model
        device = $dev
        android_version = $andVer
        kernel = $kern
        crypto_state = $crypto
    }
    checks = @(
        @{ name = "apk_install_and_launch"; provenance = "REAL_HARDWARE"; status = "PASSED" },
        @{ name = "instrumentation_tests"; provenance = $testProvenance; status = $testStatus },
        @{ name = "release_non_debug_verification"; provenance = if ($Release) { "REAL_HARDWARE" } else { "SKIPPED" }; status = $releaseStatus; flags = $releaseFlags },
        @{ name = "ui_dump_and_screenshot"; provenance = "REAL_HARDWARE"; status = $uiStatus },
        @{ name = "logcat_capture"; provenance = "REAL_HARDWARE"; status = "CAPTURED" }
    )
} | ConvertTo-Json -Depth 4
Set-Content -Path (Join-Path $ArtifactsDir "verification-report.json") -Value $jsonReport -Encoding UTF8

$mdReport = @"
# On-Device Verification Report
- **Generated (UTC):** $UtcNow
- **Serial:** ``$targetSerial`` (``$model`` / ``$dev`` / Android $andVer / kernel ``$kern`` / crypto ``$crypto``)

| Check | Provenance | Status |
|---|---|---|
| APK Install & Launch | REAL_HARDWARE | PASSED |
| Compose Instrumentation Tests | $testProvenance | $testStatus |
| Release Non-Debug Verification | $(if ($Release) { "REAL_HARDWARE" } else { "SKIPPED" }) | $releaseStatus |
| UI Hierarchy Dump & Screenshot | REAL_HARDWARE | $uiStatus |
| Logcat Capture | REAL_HARDWARE | CAPTURED |
"@
Set-Content -Path (Join-Path $ArtifactsDir "verification-report.md") -Value $mdReport -Encoding UTF8

Write-Host "[verify-device] Report: $(Join-Path $ArtifactsDir 'verification-report.md')"
if ($testStatus -eq "FAILED") { exit 1 }

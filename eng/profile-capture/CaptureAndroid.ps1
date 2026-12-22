#Requires -Version 7.4
<#
.SYNOPSIS
    Captures a browser or OkHttp on an Android emulator with the Chameleon.Net Inspector and exports it as a built-in profile.

.DESCRIPTION
    Boots a phone on the Android Emulator, connects its localhost to the inspector's, trusts the inspector's throwaway certificate
    authority there, and makes the client send every kind of request an export needs:
    - chrome: the Google Chrome that comes with the system image, the newest one Google publishes. It is the real one, but it is only as
      recent as the image: newer ones come from the Play Store alone.
    - chromium: Google's Chromium build of the current stable version, exported as Chromium: its sec-ch-ua doesn't say Google Chrome.
    - firefox: the latest Firefox for Android, from Mozilla.
    - okhttp4, okhttp5: the latest of each, in a small app (clients/okhttp) built here. OkHttp uses the system's TLS library, so the
      profile is named after the Android version too.

    The export is the same as Capture.ps1's, and says that it comes from an emulator. The inspector refuses to export what is known to
    differ from a phone (see VirtualDeviceChecks.cs).

    Needs the Android SDK (ANDROID_HOME), Java, and hardware virtualization. Installs the system image into the SDK unless -SkipInstall.

.EXAMPLE
    ./eng/profile-capture/CaptureAndroid.ps1 -Client okhttp5
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('chrome', 'chromium', 'firefox', 'okhttp4', 'okhttp5')]
    [string] $Client,

    [string] $OutputDirectory = (Join-Path $PSScriptRoot '..' '..' 'artifacts' 'profile-capture'),

    # The Android version, as an API level such as 36 or 37.2. Default: the newest released one for browsers, which bring their own TLS;
    # 36 (Android 16) for OkHttp, whose fingerprint is the system's.
    [string] $ApiLevel,

    [int] $Port = 8443,

    # Counted from opening the capture page. Generous: the emulator has no GPU, and translates Chromium's ARM code.
    [int] $TimeoutSeconds = 420,

    # Use what the SDK already has.
    [switch] $SkipInstall
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$repository = (Resolve-Path (Join-Path $PSScriptRoot '..' '..')).Path
$sdk = $env:ANDROID_HOME
if (-not $sdk) {
    throw 'ANDROID_HOME isn''t set: the Android SDK is needed.'
}

$work = Join-Path ([IO.Path]::GetTempPath()) "chameleon-capture-android-$Client"
Remove-Item $work -Recurse -Force -ErrorAction Ignore
New-Item -ItemType Directory -Force $work, $OutputDirectory | Out-Null
$OutputDirectory = (Resolve-Path $OutputDirectory).Path
if (Get-ChildItem $OutputDirectory -File | Where-Object Extension -eq '.json') {
    throw "$OutputDirectory already holds an export: use another directory."
}

# Not 5554, the first emulator's default, which may be someone's own.
$emulatorPort = 5580
$serial = "emulator-$emulatorPort"

. (Join-Path $PSScriptRoot 'Common.ps1')
. (Join-Path $PSScriptRoot 'Android.ps1')

$clients = @{
    chrome   = @{ Product = 'Chrome'; Name = 'Google Chrome'; Package = 'com.android.chrome' }
    chromium = @{ Product = 'Chromium'; Name = 'Chromium'; Package = 'org.chromium.chrome' }
    firefox  = @{ Product = 'Firefox'; Name = 'Mozilla Firefox'; Package = 'org.mozilla.firefox' }
    okhttp4  = @{ Product = 'OkHttp'; Name = 'OkHttp'; Package = 'net.chameleon.capture'; Artifact = 'okhttp'; Major = 4 }
    okhttp5  = @{ Product = 'OkHttp'; Name = 'OkHttp'; Package = 'net.chameleon.capture'; Artifact = 'okhttp-android'; Major = 5 }
}
$spec = $clients[$Client]
$isOkHttp = $spec.Product -eq 'OkHttp'
if ($isOkHttp -and -not $ApiLevel) {
    $ApiLevel = '36'
}

function Install-SystemImage {
    if (-not $SkipInstall) {
        # The runners' command-line tools can be too old for the newest images.
        Invoke-SdkManager @('cmdline-tools;latest')
        Invoke-SdkManager @('platform-tools', 'emulator')
    }

    $image = "system-images;android-$ApiLevel;google_apis;x86_64"
    if (-not $ApiLevel) {
        $image = & (Get-SdkTool 'cmdline-tools/latest/bin/sdkmanager') ($SkipInstall ? '--list_installed' : '--list') | Select-SystemImage
        if (-not $image) {
            throw 'sdkmanager lists no google_apis system image for x86_64.'
        }
    }

    if (-not $SkipInstall) {
        Write-Host "Installing $image…"
        Invoke-SdkManager @($image)
        if ($isOkHttp) {
            Invoke-SdkManager @("platforms;android-$ApiLevel")
        }
    }

    return $image
}

# None of this changes what the browser sends: skipping first-run screens, and trusting the authority.
function Initialize-Browser($Certificates) {
    Add-UserAuthority $Certificates
    if ($Client -eq 'firefox') {
        # Read by release builds of the app chosen for debugging.
        $config = Join-Path $work 'geckoview-config.yaml'
        Set-Content $config "prefs:`n  security.enterprise_roots.enabled: true"
        Invoke-Adb @('push', $config, "/data/local/tmp/$($spec.Package)-geckoview-config.yaml") | Out-Null
        Invoke-Adb @('shell', 'am', 'set-debug-app', '--persistent', $spec.Package) | Out-Null
        return
    }

    # Read on debuggable system images, which google_apis ones are. The first word stands for the program's name. Chromium builds turn on
    # experiments that Chrome's don't, unless told not to.
    $flags = Join-Path $work 'chrome-command-line'
    Set-Content $flags ('_ --disable-fre --no-first-run --no-default-browser-check' + ($Client -eq 'chromium' ? ' --disable-field-trial-config' : ''))
    Invoke-Adb @('push', $flags, '/data/local/tmp/chrome-command-line') | Out-Null
    Invoke-Adb @('shell', 'chmod', '644', '/data/local/tmp/chrome-command-line') | Out-Null
    Invoke-Adb @('shell', "pm grant $($spec.Package) android.permission.POST_NOTIFICATIONS || true") | Out-Null
}

function Open-CapturePage {
    Invoke-Adb @('shell', 'am', 'start', '-W', '-a', 'android.intent.action.VIEW', '-c', 'android.intent.category.BROWSABLE',
        '-d', "https://localhost:$Port/capture", '-p', $spec.Package) | Out-Host
}

function Invoke-OkHttpApp([string] $Run) {
    Invoke-Adb @('shell', 'am', 'force-stop', $spec.Package) | Out-Null
    Invoke-Adb @('shell', 'am', 'start', '-n', "$($spec.Package)/.MainActivity", '--es', 'run', $Run,
        '--es', 'https', "https://localhost:$Port", '--es', 'http', "http://localhost:$Port") | Out-Host
    $deadline = [DateTime]::UtcNow.AddSeconds(120)
    while ([DateTime]::UtcNow -lt $deadline) {
        Start-Sleep -Seconds 1
        $log = Invoke-Adb @('logcat', '-d', '-s', 'ChameleonCapture:*', 'AndroidRuntime:E')
        if ($log -match "done $Run\b") {
            return
        }

        if ($log -match "failed $Run\b|FATAL EXCEPTION") {
            throw "The OkHttp app failed:`n$log"
        }
    }

    throw 'The OkHttp app didn''t finish within 120 seconds; see logcat.txt.'
}

$variables = @{}
foreach ($name in 'ANDROID_AVD_HOME', 'JAVA_HOME') {
    $variables[$name] = [Environment]::GetEnvironmentVariable($name)
}

$inspector = $null
$emulator = $null
try {
    # The SDK's tools want a recent Java; GitHub's runners default to an older one.
    if ($env:JAVA_HOME_21_X64) {
        $env:JAVA_HOME = $env:JAVA_HOME_21_X64
    }

    $image = Install-SystemImage
    $certificates = New-CaptureCertificates
    # Before the emulator starts: what fails here fails quickly.
    $version = $null
    $apk = switch -Wildcard ($Client) {
        'chromium' { Get-ChromiumApk }
        'firefox' { Get-FirefoxApk }
        'okhttp*' {
            $version = Get-OkHttpVersion $spec.Artifact $spec.Major
            Build-OkHttpApp $spec.Artifact $version $ApiLevel $certificates
        }
    }

    $emulator = Start-Emulator $image
    Wait-Boot $emulator
    Initialize-Device
    if ($apk) {
        Install-Apk $apk
    }

    $version ??= Get-PackageVersion $spec.Package
    $android = (Invoke-Adb @('shell', 'getprop', 'ro.build.version.release')).Trim()
    $build = (Invoke-Adb @('shell', 'getprop', 'ro.build.id')).Trim()
    $target = $isOkHttp ? ", app targeting API $ApiLevel" : ''
    $label = "$($spec.Name) $version on the Android $android emulator ($image, build $build$target), $(Get-Runner)"
    Write-Host "Capturing $label"

    $export = @('--export-client', $spec.Product, '--export-platform', 'Android', '--export-label', $label, '--export-virtual-device', 'emulator')
    if ($isOkHttp) {
        $export += @('--export-version', ($version -replace '^(\d+\.\d+).*$', '$1'), '--export-platform-version', $android)
    }

    $inspector = Start-Inspector $certificates $export
    if ($isOkHttp) {
        # Twice, as CaptureTool.ps1 does.
        Invoke-OkHttpApp 'first'
        Invoke-OkHttpApp 'second'
        Invoke-WebRequest "http://127.0.0.1:$Port/profile/all" -NoProxy -SkipHttpErrorCheck | Out-Null
        $metadata = Wait-Export 10
    } else {
        Initialize-Browser $certificates
        $metadata = Wait-Export $TimeoutSeconds { Open-CapturePage }
    }

    Write-Export $metadata
} catch {
    Get-Content (Join-Path $OutputDirectory 'inspector.log') -Tail 60 -ErrorAction Ignore | Write-Host
    throw
} finally {
    if ($emulator -and -not $emulator.HasExited) {
        Save-DeviceState
        try { Invoke-Adb @('emu', 'kill') | Out-Null } catch { Write-Warning "$_" }
        if (-not $emulator.WaitForExit(20000)) {
            $emulator.Kill($true)
        }
    }

    if ($inspector -and -not $inspector.HasExited) {
        # Time to see the client's connections close and write connections.jsonl.
        Start-Sleep -Seconds 2
        $inspector.Kill($true)
    }

    foreach ($name in $variables.Keys) {
        [Environment]::SetEnvironmentVariable($name, $variables[$name])
    }

    Remove-Item $work -Recurse -Force -ErrorAction Ignore
}

# GitHub Actions ends a pwsh step with the last exit code; every one that matters was checked.
$global:LASTEXITCODE = 0

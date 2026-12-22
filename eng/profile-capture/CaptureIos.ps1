#Requires -Version 7.4
<#
.SYNOPSIS
    Captures Mobile Safari on the iOS Simulator with the Chameleon.Net Inspector and exports it as a built-in profile.

.DESCRIPTION
    Creates and boots an iPhone with the newest iOS runtime Xcode has, trusts the inspector's throwaway certificate authority on it, and
    opens https://localhost:<port>/capture there: the simulator shares the Mac's network. The export is the same as Capture.ps1's, and says
    that it comes from the simulator. The simulated iPhone is deleted at the end; nothing else on the machine changes.

    Needs macOS with Xcode and an iOS Simulator runtime.

.EXAMPLE
    ./eng/profile-capture/CaptureIos.ps1
#>
[CmdletBinding()]
param(
    [string] $OutputDirectory = (Join-Path $PSScriptRoot '..' '..' 'artifacts' 'profile-capture'),

    [int] $Port = 8443,

    # Counted from opening the capture page.
    [int] $TimeoutSeconds = 300
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$repository = (Resolve-Path (Join-Path $PSScriptRoot '..' '..')).Path
$work = Join-Path ([IO.Path]::GetTempPath()) 'chameleon-capture-ios'
Remove-Item $work -Recurse -Force -ErrorAction Ignore
New-Item -ItemType Directory -Force $work, $OutputDirectory | Out-Null
$OutputDirectory = (Resolve-Path $OutputDirectory).Path
if (Get-ChildItem $OutputDirectory -File | Where-Object Extension -eq '.json') {
    throw "$OutputDirectory already holds an export: use another directory."
}

. (Join-Path $PSScriptRoot 'Common.ps1')

# Runs simctl and returns its output, unlike Invoke-Native, which prints it.
function Invoke-Simctl([string[]] $Arguments) {
    $output = & xcrun simctl @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "simctl $($Arguments -join ' ') exited with $LASTEXITCODE."
    }

    return $output -join "`n"
}

# The newest iOS runtime, and the plainest iPhone it runs ("iPhone 17" rather than a Pro or an Air).
function Select-Simulator([string] $RuntimesJson) {
    $runtime = ($RuntimesJson | ConvertFrom-Json).runtimes | Where-Object { $_.isAvailable -and $_.identifier -match 'SimRuntime\.iOS-' } |
        Sort-Object { [version] $_.version } | Select-Object -Last 1
    if (-not $runtime) {
        throw 'Xcode has no iOS Simulator runtime.'
    }

    $phones = @($runtime.supportedDeviceTypes | Where-Object name -Match '^iPhone')
    $phone = $phones | Where-Object name -Match '^iPhone \d+$' | Sort-Object { [int] ($_.name -replace '\D') } | Select-Object -Last 1
    return @{ Runtime = $runtime; Phone = $phone ?? $phones[0] }
}

$inspector = $null
$device = $null
try {
    $simulator = Select-Simulator (Invoke-Simctl @('list', 'runtimes', '--json'))
    $label = "Safari on the iOS $($simulator.Runtime.version) Simulator ($($simulator.Phone.name), build $($simulator.Runtime.buildversion)), $(Get-Runner)"
    Write-Host "Capturing $label"

    $certificates = New-CaptureCertificates
    $device = (Invoke-Simctl @('create', 'chameleon-capture', $simulator.Phone.identifier, $simulator.Runtime.identifier)).Trim()
    # Boots it and waits until it's ready.
    Invoke-Simctl @('bootstatus', $device, '-b') | Out-Host
    Invoke-Simctl @('keychain', $device, 'add-root-cert', $certificates.AuthorityPem) | Out-Host

    $inspector = Start-Inspector $certificates @('--export-client', 'Safari', '--export-platform', 'IOS', '--export-label', $label, '--export-virtual-device', 'simulator')
    Write-Export (Wait-Export $TimeoutSeconds { Invoke-Simctl @('openurl', $device, "https://localhost:$Port/capture") })
} catch {
    Get-Content (Join-Path $OutputDirectory 'inspector.log') -Tail 60 -ErrorAction Ignore | Write-Host
    throw
} finally {
    if ($device) {
        # Each step on its own: the device has to go whatever fails.
        foreach ($arguments in @('io', $device, 'screenshot', (Join-Path $OutputDirectory 'screen.png')), @('shutdown', $device), @('delete', $device)) {
            try { Invoke-Simctl $arguments | Out-Null } catch { Write-Warning "$_" }
        }
    }

    if ($inspector -and -not $inspector.HasExited) {
        # Time to see Safari's connections close and write connections.jsonl.
        Start-Sleep -Seconds 2
        $inspector.Kill($true)
    }

    Remove-Item $work -Recurse -Force -ErrorAction Ignore
}

# GitHub Actions ends a pwsh step with the last exit code; every one that matters was checked.
$global:LASTEXITCODE = 0

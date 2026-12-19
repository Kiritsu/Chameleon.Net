#Requires -Version 7.4
<#
.SYNOPSIS
    Captures one HTTP tool or library (curl, wget, .NET, Node.js, Python, Go) with the Chameleon.Net Inspector and exports it as a
    built-in profile.

.DESCRIPTION
    Uses the tool installed on this machine. Starts the inspector, makes the tool send every kind of request an export needs (GET,
    caller headers, POST with two cookies, a 32 MB download, plain HTTP, and a WebSocket where the tool has one), twice, then saves
    everything the inspector saw as one profile to -OutputDirectory: <Profile>.cs, Latest/<Alias>.cs and <Profile>.json, plus the
    inspector's log and reports. Libraries are driven by the programs in clients/.

    Changes nothing on the machine: tools get the inspector's throwaway certificate authority through an option or environment
    variable.

.EXAMPLE
    ./eng/profile-capture/CaptureTool.ps1 -Tool curl
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('curl', 'wget', 'dotnet', 'node-fetch', 'node-https', 'python-requests', 'python-httpx', 'python-aiohttp', 'go')]
    [string] $Tool,

    [string] $OutputDirectory = (Join-Path $PSScriptRoot '..' '..' 'artifacts' 'profile-capture'),

    [int] $Port = 8443
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$repository = (Resolve-Path (Join-Path $PSScriptRoot '..' '..')).Path
$platform = if ($IsWindows) { 'Windows' } elseif ($IsMacOS) { 'MacOS' } else { 'Linux' }
$work = Join-Path ([IO.Path]::GetTempPath()) "chameleon-capture-$Tool"
Remove-Item $work -Recurse -Force -ErrorAction Ignore
New-Item -ItemType Directory -Force $work, $OutputDirectory | Out-Null
$OutputDirectory = (Resolve-Path $OutputDirectory).Path
if (Get-ChildItem $OutputDirectory -File | Where-Object Extension -eq '.json') {
    throw "$OutputDirectory already holds an export: use another directory."
}

. (Join-Path $PSScriptRoot 'Common.ps1')

$clients = Join-Path $PSScriptRoot 'clients'
$https = "https://localhost:$Port"
$http = "http://localhost:$Port"
$callerHeaders = @('X-Capture-B: b', 'X-Capture-A: a')
$json = '{"capture":true}'
$discard = $IsWindows ? 'NUL' : '/dev/null'

# The system's own curl: Git for Windows, Homebrew and others put different builds on the PATH.
function Get-Curl {
    return $IsWindows ? "$env:SystemRoot\System32\curl.exe" : '/usr/bin/curl'
}

function Get-CurlVersion {
    $lines = @(& (Get-Curl) --version)
    $first = [regex]::Match($lines[0], '^curl (?<version>(?<minor>\d+\.\d+)\S*) \(.*?\) (?<libraries>.*)$')
    $libraries = $first.Groups['libraries'].Value -split ' ' | Where-Object { $_ -match '^\(?(libcurl|OpenSSL|LibreSSL|SecureTransport|Schannel|GnuTLS|BoringSSL|nghttp2)' }
    return "$($first.Groups['minor'].Value)|curl $($first.Groups['version'].Value) ($($libraries -join ' '))"
}

function Invoke-Curl($Certificates) {
    $curl = Get-Curl
    $trust = @('--cacert', $Certificates.AuthorityPem)
    if ($IsWindows) {
        # Schannel checks revocation, so ignoring the certificate (-k) also drops status_request from the ClientHello. This run fails
        # on the certificate, but shows the real one; as the first connection, it is the one exported.
        & $curl -q -s -o $discard "$https/capture/hello"
        $trust = @('-k')
    }

    # One command, so that requests share connections: the HPACK state carries over from one to the next.
    $headers = $callerHeaders | ForEach-Object { '-H', $_ }
    $common = @('-o', $discard, '--fail') + $trust
    $arguments = @('-q', '-sS')
    foreach ($address in $https, $http) {
        $arguments += $common + "$address/capture/get" + '--next'
        $arguments += $common + $headers + "$address/capture/headers" + '--next'
        $arguments += $common + $headers + @('-H', 'Content-Type: application/json', '-b', 'a=1; b=2', '-d', $json, "$address/capture/post", '--next')
    }

    Invoke-Native $curl ($arguments + $common + "$https/capture/bytes/$(32MB)")

    if ((& $curl --version) -match '^Protocols:.*\bwss\b') {
        # It keeps listening after the inspector's message, until the time is up: 28.
        & $curl -q -s -o $discard @trust @headers --max-time 3 "$($https.Replace('https:', 'wss:'))/capture/ws"
        if ($LASTEXITCODE -notin 0, 28) {
            throw "curl's WebSocket exited with $LASTEXITCODE."
        }

        # GitHub Actions ends a pwsh step with the last exit code, so the expected 28 would fail it.
        $global:LASTEXITCODE = 0
    }
}

function Get-WgetVersion {
    $lines = @(& wget --version)
    $version = [regex]::Match($lines[0], 'GNU Wget (?<version>(?<minor>\d+\.\d+)\S*)')
    $tls = [regex]::Match($lines -join ' ', '\+ssl/(\w+)').Groups[1].Value
    return "$($version.Groups['minor'].Value)|GNU Wget $($version.Groups['version'].Value) ($tls)"
}

function Invoke-Wget($Certificates) {
    $common = @('--no-config', '--no-hsts', '-q', '-O', $discard, "--ca-certificate=$($Certificates.AuthorityPem)")
    $headers = $callerHeaders | ForEach-Object { "--header=$_" }
    foreach ($address in $https, $http) {
        Invoke-Native wget ($common + "$address/capture/get")
        Invoke-Native wget ($common + $headers + "$address/capture/headers")
        Invoke-Native wget ($common + $headers + @('--header=Content-Type: application/json', '--header=Cookie: a=1; b=2', "--post-data=$json", "$address/capture/post"))
    }
}

# Builds a client outside the repository, whose build settings would otherwise apply to it, and returns the program.
function Build-Client([string] $Source) {
    Copy-Item (Join-Path $clients $Source) $work
    $output = Join-Path $work 'build'
    Push-Location $work
    try {
        if ($Source -like '*.go') {
            $program = Join-Path $output ($IsWindows ? 'client.exe' : 'client')
            Invoke-Native go @('build', '-o', $program, $Source)
            return $program
        }

        Invoke-Native dotnet @('build', $Source, '-o', $output, '-v', 'q', '-nologo')
        return Join-Path $output ((Split-Path $Source -LeafBase) + ($IsWindows ? '.exe' : ''))
    } finally {
        Pop-Location
    }
}

# Product: the profile's client family. Command: the program and its first arguments; alone it prints "<version>|<label>", and with
# the inspector's addresses it makes the requests.
$python = $IsWindows ? 'python' : 'python3'
$spec = switch ($Tool) {
    'curl' { @{ Product = 'Curl' } }
    'wget' { @{ Product = 'Wget' } }
    'dotnet' { @{ Product = 'DotNet'; Command = @(Build-Client 'dotnet.cs') } }
    'node-fetch' { @{ Product = 'NodeFetch'; Command = @('node', (Join-Path $clients 'node-fetch.mjs')) } }
    'node-https' { @{ Product = 'NodeHttps'; Command = @('node', (Join-Path $clients 'node-https.mjs')) } }
    'python-requests' { @{ Product = 'PythonRequests'; Command = @($python, (Join-Path $clients 'python_clients.py'), 'requests') } }
    'python-httpx' { @{ Product = 'PythonHttpx'; Command = @($python, (Join-Path $clients 'python_clients.py'), 'httpx') } }
    'python-aiohttp' { @{ Product = 'PythonAiohttp'; Command = @($python, (Join-Path $clients 'python_clients.py'), 'aiohttp') } }
    'go' { @{ Product = 'Go'; Command = @(Build-Client 'client.go') } }
}

function Invoke-Tool($Certificates) {
    switch ($Tool) {
        'curl' { Invoke-Curl $Certificates }
        'wget' { Invoke-Wget $Certificates }
        default { Invoke-Native $spec.Command[0] (@($spec.Command | Select-Object -Skip 1) + $https + $http) }
    }
}

$described = switch ($Tool) {
    'curl' { Get-CurlVersion }
    'wget' { Get-WgetVersion }
    default { & $spec.Command[0] @($spec.Command | Select-Object -Skip 1) }
}
if ("$described" -notmatch '^(?<version>[\d.]+)\|(?<name>.+)$') {
    throw "Couldn't tell the version of $Tool`: '$described'."
}

$version = $Matches['version']
$label = "$($Matches['name']) on $(Get-Runner)"
Write-Host "Capturing $label"

$environment = @{}
$inspector = $null
try {
    $certificates = New-CaptureCertificates
    $inspector = Start-Inspector $certificates @(
        '--export-client', $spec.Product, '--export-platform', $platform, '--export-version', $version, '--export-label', $label)

    # OpenSSL (Python, Go on Linux), requests and Node.js read the authority from these; none may go through a proxy to localhost.
    foreach ($entry in @{
            SSL_CERT_FILE = $certificates.AuthorityPem; REQUESTS_CA_BUNDLE = $certificates.AuthorityPem
            NODE_EXTRA_CA_CERTS = $certificates.AuthorityPem; NO_PROXY = 'localhost' }.GetEnumerator()) {
        $environment[$entry.Key] = [Environment]::GetEnvironmentVariable($entry.Key)
        [Environment]::SetEnvironmentVariable($entry.Key, $entry.Value)
    }

    # Twice: a second set of fresh connections shows whether the ClientHello or the header order changes.
    Invoke-Tool $certificates
    Invoke-Tool $certificates

    Invoke-WebRequest "http://127.0.0.1:$Port/profile/all" -NoProxy | Out-Null
    Write-Export (Get-Export)
} catch {
    Get-Content (Join-Path $OutputDirectory 'inspector.log') -Tail 60 -ErrorAction Ignore | Write-Host
    throw
} finally {
    foreach ($name in $environment.Keys) {
        [Environment]::SetEnvironmentVariable($name, $environment[$name])
    }

    if ($inspector -and -not $inspector.HasExited) {
        # Time to see the tool's connections close and write connections.jsonl.
        Start-Sleep -Seconds 2
        $inspector.Kill($true)
    }

    Remove-Item $work -Recurse -Force -ErrorAction Ignore
}

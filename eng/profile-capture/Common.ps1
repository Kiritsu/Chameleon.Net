# Shared by Capture.ps1 and CaptureTool.ps1, which dot-source it. Reads their variables: $repository, $work (a temporary
# directory), $OutputDirectory and $Port.

# Start-Process joins arguments with spaces without quoting them.
function Format-Arguments([object[]] $Arguments) {
    return $Arguments | ForEach-Object { if ("$_" -match '\s') { "`"$_`"" } else { "$_" } }
}

# Output goes to the console, not to the caller: inside a function it would otherwise become part of the return value.
function Invoke-Native {
    param([Parameter(Mandatory)] [string] $Command, [string[]] $Arguments = @())
    & $Command @Arguments | Out-Host
    if ($LASTEXITCODE -ne 0) {
        throw "$Command $($Arguments -join ' ') exited with $LASTEXITCODE."
    }
}

# A throwaway certificate authority and a localhost certificate it signs for the inspector. An authority rather than a
# trusted self-signed leaf: every certificate store (Windows, macOS keychain, NSS) and CA file option accepts it the same way.
function New-CaptureCertificates {
    $ecdsa = [Security.Cryptography.ECCurve+NamedCurves]::nistP256
    $sha256 = [Security.Cryptography.HashAlgorithmName]::SHA256
    $notBefore = [DateTimeOffset]::UtcNow.AddDays(-1)
    $notAfter = [DateTimeOffset]::UtcNow.AddDays(7)

    $authorityKey = [Security.Cryptography.ECDsa]::Create($ecdsa)
    $authorityRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Chameleon.Net profile capture (temporary)', $authorityKey, $sha256)
    $authorityRequest.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
    $authorityRequest.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new('KeyCertSign, CrlSign', $true))
    $authorityRequest.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension]::new($authorityRequest.PublicKey, $false))
    $authority = $authorityRequest.CreateSelfSigned($notBefore, $notAfter)

    $key = [Security.Cryptography.ECDsa]::Create($ecdsa)
    $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=localhost', $key, $sha256)
    $names = [Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
    $names.AddDnsName('localhost')
    $names.AddIpAddress([Net.IPAddress]::Loopback)
    $names.AddIpAddress([Net.IPAddress]::IPv6Loopback)
    $request.CertificateExtensions.Add($names.Build())
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $true))
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new('DigitalSignature', $true))
    $serverAuth = [Security.Cryptography.OidCollection]::new()
    $serverAuth.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.1')) | Out-Null
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($serverAuth, $false))
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509AuthorityKeyIdentifierExtension]::CreateFromCertificate($authority, $true, $false))
    $serial = [byte[]]::new(16)
    [Security.Cryptography.RandomNumberGenerator]::Fill($serial)
    $serial[0] = $serial[0] -band 0x7F
    $leaf = [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::CopyWithPrivateKey($request.Create($authority, $notBefore, $notAfter, $serial), $key)

    $password = [Guid]::NewGuid().ToString('N')
    $files = @{
        Pfx = Join-Path $work 'localhost.pfx'
        Password = $password
        AuthorityCer = Join-Path $work 'authority.cer'
        AuthorityPem = Join-Path $work 'authority.pem'
        Thumbprint = $authority.Thumbprint
    }
    [IO.File]::WriteAllBytes($files.Pfx, $leaf.Export('Pfx', $password))
    [IO.File]::WriteAllBytes($files.AuthorityCer, $authority.Export('Cert'))
    [IO.File]::WriteAllText($files.AuthorityPem, $authority.ExportCertificatePem())
    return $files
}

# -ExportArguments: how the inspector names the profile it exports.
function Start-Inspector($Certificates, [string[]] $ExportArguments) {
    Invoke-Native dotnet @('build', (Join-Path $repository 'tools' 'Chameleon.Net.Inspector'), '-c', 'Release', '-v', 'q', '-nologo')
    $inspector = Join-Path $repository 'tools' 'Chameleon.Net.Inspector' 'bin' 'Release' 'net10.0' 'Chameleon.Net.Inspector.dll'
    $arguments = @(
        $inspector, '--port', $Port, '--cert', $Certificates.Pfx, '--cert-password', $Certificates.Password,
        '--export-dir', $OutputDirectory, '--export-format', 'builtin', '--log', (Join-Path $OutputDirectory 'reports.jsonl'),
        '--connection-log', (Join-Path $OutputDirectory 'connections.jsonl')) + $ExportArguments
    $process = Start-Process dotnet -ArgumentList (Format-Arguments $arguments) -PassThru `
        -RedirectStandardOutput (Join-Path $OutputDirectory 'inspector.log') -RedirectStandardError (Join-Path $OutputDirectory 'inspector.err.log')

    $deadline = [DateTime]::UtcNow.AddSeconds(60)
    while ([DateTime]::UtcNow -lt $deadline) {
        if ($process.HasExited) {
            throw "The inspector exited with $($process.ExitCode); see inspector.err.log."
        }

        $client = [Net.Sockets.TcpClient]::new()
        try {
            $client.Connect('127.0.0.1', $Port)
            return $process
        } catch {
            Start-Sleep -Milliseconds 500
        } finally {
            $client.Dispose()
        }
    }

    throw "The inspector didn't start listening on port $Port."
}

# The machine the capture ran on, for the profile's label.
function Get-Runner {
    return $env:GITHUB_ACTIONS -eq 'true' ? "GitHub Actions $env:ImageOS (image $env:ImageVersion)" : [Runtime.InteropServices.RuntimeInformation]::OSDescription.Trim()
}

function Get-Export {
    return Get-ChildItem $OutputDirectory -File | Where-Object Extension -eq '.json' | Select-Object -First 1
}

function Write-Export($Metadata) {
    $export = Get-Content $Metadata.FullName -Raw | ConvertFrom-Json
    Write-Host "Exported $($export.property): JA4 $($export.ja4), Akamai $($export.akamai ?? 'none'), verdict $($export.verdict)."
    $export.notes | ForEach-Object { Write-Host "  - $_" }
}

# Waits for the export of a device's client, whose own errors stay on the device. -Open: opens the capture page there; again after a while if
# the inspector hasn't seen it, since a device that has just booted may drop the first request.
function Wait-Export([int] $Seconds, [scriptblock] $Open) {
    $reports = Join-Path $OutputDirectory 'reports.jsonl'
    $refused = Join-Path $OutputDirectory 'export-refused.txt'
    $deadline = [DateTime]::UtcNow.AddSeconds($Seconds)
    $reopen = [DateTime]::MinValue
    while ([DateTime]::UtcNow -lt $deadline) {
        $opened = (Test-Path $reports) -and (Select-String -Path $reports -Pattern '"path":"/capture"' -SimpleMatch -Quiet)
        if ($Open -and -not $opened -and [DateTime]::UtcNow -ge $reopen) {
            try { & $Open | Out-Host } catch { Write-Warning "$_" }
            $reopen = [DateTime]::UtcNow.AddSeconds(60)
        }

        Start-Sleep -Seconds 2
        if (Test-Path $refused) {
            throw "The inspector refused to export this profile: $(Get-Content $refused -Raw)"
        }

        if ($metadata = Get-Export) {
            return $metadata
        }
    }

    throw "No export within $Seconds seconds; the inspector's log is in the artifacts."
}

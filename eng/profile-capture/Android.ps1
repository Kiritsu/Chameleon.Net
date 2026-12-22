# The Android side of CaptureAndroid.ps1, which dot-sources it after Common.ps1: the SDK's tools, the emulator, and the OkHttp test app.
# Reads its variables: $sdk (the Android SDK's directory), $work and $OutputDirectory.

# A program of the SDK: no extension on Linux and macOS, .exe or .bat on Windows.
function Get-SdkTool([string] $RelativePath) {
    $path = @('', '.exe', '.bat') | ForEach-Object { Join-Path $sdk "$RelativePath$_" } | Where-Object { Test-Path $_ -PathType Leaf } | Select-Object -First 1
    if (-not $path) {
        throw "The Android SDK in $sdk has no $RelativePath."
    }

    return $path
}

# The newest installed version of a tool that comes in several: build-tools/<version>/<name>.
function Get-BuildTool([string] $Name) {
    $newest = Get-ChildItem (Join-Path $sdk 'build-tools') -Directory | Where-Object Name -Match '^\d+(\.\d+)+$' |
        Sort-Object { [version] $_.Name } | Select-Object -Last 1
    return Get-SdkTool "build-tools/$($newest.Name)/$Name"
}

# Runs adb and returns its output, unlike Invoke-Native, which prints it.
function Invoke-Adb([string[]] $Arguments) {
    $output = & (Get-SdkTool 'platform-tools/adb') -s $serial @Arguments 2>&1 | ForEach-Object { "$_" }
    if ($LASTEXITCODE -ne 0) {
        throw "adb $($Arguments -join ' ') exited with $LASTEXITCODE`: $($output -join ' ')"
    }

    return $output -join "`n"
}

# sdkmanager and avdmanager ask questions; "y" accepts the SDK licences, as GitHub's images did when they installed the SDK.
function Invoke-SdkManager([string[]] $Arguments) {
    1..50 | ForEach-Object { 'y' } | & (Get-SdkTool 'cmdline-tools/latest/bin/sdkmanager') @Arguments | Out-Host
    if ($LASTEXITCODE -ne 0) {
        throw "sdkmanager $($Arguments -join ' ') exited with $LASTEXITCODE."
    }
}

# The newest released system image, from sdkmanager's list on the pipeline: no beta, SDK extension or 16 KB page variant. google_apis
# rather than google_apis_playstore: those can't be rooted, which trusting a certificate authority needs.
function Select-SystemImage([Parameter(ValueFromPipeline)] [string] $Line) {
    begin { $images = [Collections.Generic.List[string]]::new() }
    process {
        if ($Line -match '(?:^|\s)(system-images;android-\d+(?:\.\d+)?;google_apis;x86_64)(?:\s|$)') {
            $images.Add($Matches[1])
        }
    }
    end {
        $images | Sort-Object -Unique { $level = $_.Split(';')[1].Substring('android-'.Length); [version] ($level.Contains('.') ? $level : "$level.0") } | Select-Object -Last 1
    }
}

# Creates and boots a phone, and returns the emulator's process.
function Start-Emulator([string] $Image) {
    if ($IsLinux -and $env:GITHUB_ACTIONS -eq 'true') {
        # The runner's user isn't in the kvm group.
        Invoke-Native sudo @('chmod', '666', '/dev/kvm')
    }

    # The emulator's files are deleted with $work; a phone's screen makes browsers send mobile User-Agents.
    $env:ANDROID_AVD_HOME = Join-Path $work 'avd'
    New-Item -ItemType Directory -Force $env:ANDROID_AVD_HOME | Out-Null
    'no' | & (Get-SdkTool 'cmdline-tools/latest/bin/avdmanager') create avd --force --name chameleon-capture --package $Image --device pixel_6 | Out-Host
    if ($LASTEXITCODE -ne 0) {
        throw "avdmanager exited with $LASTEXITCODE."
    }

    # -xts: a CPU with AES instructions, as phones have. The default one hasn't, and BoringSSL (Chrome, Conscrypt) then prefers ChaCha20.
    $arguments = @('-avd', 'chameleon-capture', '-port', $emulatorPort, '-xts', '-memory', '4096', '-no-window', '-no-audio', '-no-boot-anim', '-no-snapshot', '-no-metrics',
        '-gpu', 'swiftshader_indirect')
    $process = Start-Process (Get-SdkTool 'emulator/emulator') -ArgumentList (Format-Arguments $arguments) -PassThru `
        -RedirectStandardOutput (Join-Path $OutputDirectory 'emulator.log') -RedirectStandardError (Join-Path $OutputDirectory 'emulator.err.log')
    return $process
}

function Wait-Boot($Process) {
    $deadline = [DateTime]::UtcNow.AddMinutes(8)
    while ([DateTime]::UtcNow -lt $deadline) {
        if ($Process.HasExited) {
            throw "The emulator exited with $($Process.ExitCode); see emulator.log."
        }

        $booted = try { Invoke-Adb @('shell', 'getprop', 'sys.boot_completed') } catch { '' }
        if ($booted.Trim() -eq '1') {
            return
        }

        Start-Sleep -Seconds 3
    }

    throw 'The emulator didn''t boot within 8 minutes; see emulator.log.'
}

function Initialize-Device {
    if ((Invoke-Adb @('shell', 'cat', '/proc/cpuinfo')) -notmatch '\baes\b') {
        throw 'The emulator''s CPU has no AES instructions: TLS clients would order their cipher suites unlike on a phone.'
    }

    Invoke-Adb @('root') | Out-Host
    # adbd restarts as root.
    Start-Sleep -Seconds 3
    Invoke-Adb @('wait-for-device') | Out-Null
    if ((Invoke-Adb @('shell', 'id', '-u')).Trim() -ne '0') {
        throw 'The system image can''t be rooted: use a google_apis one, not google_apis_playstore.'
    }

    # The device's localhost is the inspector: the same address, certificate and server name as on a desktop. The emulator's alias for its
    # host, 10.0.2.2, is an IP address, for which clients send no server_name extension.
    Invoke-Adb @('reverse', "tcp:$Port", "tcp:$Port") | Out-Null
    foreach ($setting in @('svc power stayon true', 'wm dismiss-keyguard', 'settings put global hide_error_dialogs 1')) {
        Invoke-Adb @('shell', $setting) | Out-Null
    }
}

# As if the user had installed the authority in the settings. Chrome trusts those, and Firefox when told to.
function Add-UserAuthority($Certificates) {
    # Android looks certificates up by OpenSSL's old hash of their subject: the first 4 bytes of its MD5, little-endian.
    $authority = [Security.Cryptography.X509Certificates.X509CertificateLoader]::LoadCertificateFromFile($Certificates.AuthorityCer)
    $hash = '{0:x8}' -f [BitConverter]::ToUInt32([Security.Cryptography.MD5]::HashData($authority.SubjectName.RawData), 0)
    $directory = '/data/misc/user/0/cacerts-added'
    Invoke-Adb @('push', $Certificates.AuthorityCer, "/data/local/tmp/$hash.0") | Out-Null
    Invoke-Adb @('shell', "mkdir -p $directory && cp /data/local/tmp/$hash.0 $directory/ && chown -R system:system $directory && chmod 755 $directory && chmod 644 $directory/$hash.0 && restorecon -R $directory") | Out-Null
}

function Install-Apk([string] $Path) {
    Invoke-Adb @('install', '-r', '-g', $Path) | Out-Host
}

function Get-PackageVersion([string] $Package) {
    $version = [regex]::Match((Invoke-Adb @('shell', 'dumpsys', 'package', $Package)), 'versionName=(\S+)')
    if (-not $version.Success) {
        throw "$Package isn't installed on the emulator."
    }

    return $version.Groups[1].Value
}

# For the artifacts: what was on screen, and what the system logged.
function Save-DeviceState {
    foreach ($save in @(
            { Invoke-Adb @('shell', 'screencap', '-p', '/data/local/tmp/screen.png') }
            { Invoke-Adb @('pull', '/data/local/tmp/screen.png', (Join-Path $OutputDirectory 'screen.png')) }
            { Invoke-Adb @('logcat', '-d') | Set-Content (Join-Path $OutputDirectory 'logcat.txt') })) {
        try { & $save | Out-Null } catch { Write-Warning "$_" }
    }
}

# Google's Chromium build for ARM phones, from the last commit at or before the one the current stable Chrome for Android was branched
# from. There is none for x86 phones (AndroidDesktop_x64 is Android's desktop mode): the emulator translates it.
function Get-ChromiumApk {
    $stable = @(Invoke-RestMethod 'https://chromiumdash.appspot.com/fetch_releases?channel=Stable&platform=Android&num=1')[0]
    $position = [long] $stable.chromium_main_branch_position
    $bucket = 'https://commondatastorage.googleapis.com/chromium-browser-snapshots'
    # The bucket lists names in order from a prefix: widen it, a digit at a time, until it holds an earlier build.
    $revision = $null
    for ($digits = 2; -not $revision -and $digits -le 4; $digits++) {
        $prefix = "$position".Substring(0, "$position".Length - $digits)
        $listing = [xml] (Invoke-WebRequest "$bucket/?delimiter=/&prefix=Android_Arm64/$prefix").Content
        $revision = $listing.GetElementsByTagName('Prefix') | ForEach-Object { if ($_.InnerText -match '^Android_Arm64/(\d+)/$') { [long] $Matches[1] } } |
            Where-Object { $_ -le $position } | Sort-Object | Select-Object -Last 1
    }

    if (-not $revision) {
        throw "No Chromium build for Android near revision $position."
    }

    Write-Host "Chromium r$revision, for Chrome $($stable.version) branched from r$position."
    $zip = Join-Path $work 'chrome-android.zip'
    Invoke-WebRequest "$bucket/Android_Arm64/$revision/chrome-android.zip" -OutFile $zip
    $apk = Join-Path $work 'ChromePublic.apk'
    $archive = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
        [IO.Compression.ZipFileExtensions]::ExtractToFile($archive.GetEntry('chrome-android/apks/ChromePublic.apk'), $apk)
    } finally {
        $archive.Dispose()
    }

    Remove-Item $zip
    return $apk
}

function Get-FirefoxApk {
    $version = (Invoke-RestMethod 'https://product-details.mozilla.org/1.0/mobile_versions.json').version
    $apk = Join-Path $work 'fenix.apk'
    Invoke-WebRequest "https://ftp.mozilla.org/pub/fenix/releases/$version/android/fenix-$version-android-x86_64/fenix-$version.multi.android-x86_64.apk" -OutFile $apk
    return $apk
}

# The newest release of a major version of OkHttp on Maven Central.
function Get-OkHttpVersion([string] $Artifact, [int] $Major) {
    $metadata = [xml] (Invoke-WebRequest "https://repo1.maven.org/maven2/com/squareup/okhttp3/$Artifact/maven-metadata.xml").Content
    return $metadata.metadata.versioning.versions.version | Where-Object { $_ -match "^$Major\.\d+\.\d+$" } | Sort-Object { [version] $_ } | Select-Object -Last 1
}

# An artifact's jar and those of its compile-time dependencies, from Maven Central: the newest version asked for of each.
function Get-MavenJars([string] $Group, [string] $Artifact, [string] $Version) {
    $queue = [Collections.Generic.Queue[object]]::new()
    $queue.Enqueue(@($Group, $Artifact, $Version))
    $versions = @{}
    while ($queue.Count -gt 0) {
        $group, $artifact, $version = $queue.Dequeue()
        $key = "$group`:$artifact"
        if ($versions.ContainsKey($key) -and [version] $versions[$key] -ge [version] $version) {
            continue
        }

        $versions[$key] = $version
        $pom = [xml] (Invoke-WebRequest "https://repo1.maven.org/maven2/$($group.Replace('.', '/'))/$artifact/$version/$artifact-$version.pom").Content
        foreach ($dependency in $pom.SelectNodes('/*[local-name()="project"]/*[local-name()="dependencies"]/*[local-name()="dependency"]')) {
            # JetBrains' annotations aren't needed at run time.
            if ($dependency['scope']?.InnerText -in $null, 'compile' -and $dependency['groupId'].InnerText -ne 'org.jetbrains') {
                $queue.Enqueue(@($dependency['groupId'].InnerText, $dependency['artifactId'].InnerText, $dependency['version'].InnerText))
            }
        }
    }

    foreach ($entry in $versions.GetEnumerator()) {
        $group, $artifact = $entry.Key -split ':'
        $name = "$artifact-$($entry.Value)"
        $extension = $artifact -eq 'okhttp-android' ? 'aar' : 'jar'
        $file = Join-Path $work "$name.$extension"
        Invoke-WebRequest "https://repo1.maven.org/maven2/$($group.Replace('.', '/'))/$artifact/$($entry.Value)/$name.$extension" -OutFile $file
        if ($extension -eq 'aar') {
            $jar = Join-Path $work "$name.jar"
            $archive = [IO.Compression.ZipFile]::OpenRead($file)
            try {
                [IO.Compression.ZipFileExtensions]::ExtractToFile($archive.GetEntry('classes.jar'), $jar)
            } finally {
                $archive.Dispose()
            }

            $file = $jar
        }

        $file
    }
}

# Builds clients/okhttp with the SDK's own tools: Gradle and its Android plugin would be two more versions to keep in step.
# -ApiLevel is the one the app targets, which decides platform behaviour such as ECH (on by default from 37).
function Build-OkHttpApp([string] $Artifact, [string] $Version, [string] $ApiLevel, $Certificates) {
    $source = Join-Path $PSScriptRoot 'clients' 'okhttp'
    $app = Join-Path $work 'app'
    $classes = Join-Path $app 'classes'
    $resources = Join-Path $app 'res'
    New-Item -ItemType Directory -Force $classes, (Join-Path $app 'dex') | Out-Null
    Copy-Item (Join-Path $source 'res') $resources -Recurse
    New-Item -ItemType Directory -Force (Join-Path $resources 'raw') | Out-Null
    Copy-Item $Certificates.AuthorityPem (Join-Path $resources 'raw' 'authority.pem')

    $android = Join-Path $sdk 'platforms' "android-$ApiLevel" 'android.jar'
    if (-not (Test-Path $android)) {
        throw "The Android SDK in $sdk has no platforms;android-$ApiLevel."
    }

    $jars = @(Get-MavenJars 'com.squareup.okhttp3' $Artifact $Version)
    $java = $env:JAVA_HOME ? (Join-Path $env:JAVA_HOME 'bin' 'javac') : 'javac'
    $keytool = $env:JAVA_HOME ? (Join-Path $env:JAVA_HOME 'bin' 'keytool') : 'keytool'
    Invoke-Native $java (@('--release', '11', '-nowarn', '-d', $classes, '-classpath', ((@($android) + $jars) -join [IO.Path]::PathSeparator)) +
        @(Get-ChildItem $source -Filter *.java | ForEach-Object FullName))

    $compiled = Join-Path $app 'resources.zip'
    $unsigned = Join-Path $app 'unsigned.apk'
    Invoke-Native (Get-BuildTool 'aapt2') @('compile', '--dir', $resources, '-o', $compiled)
    Invoke-Native (Get-BuildTool 'aapt2') @('link', '-o', $unsigned, '-I', $android, '--manifest', (Join-Path $source 'AndroidManifest.xml'),
        '--min-sdk-version', '26', '--target-sdk-version', $ApiLevel, $compiled)
    Invoke-Native (Get-BuildTool 'd8') (@('--release', '--min-api', '26', '--lib', $android, '--output', (Join-Path $app 'dex')) + $jars +
        @(Get-ChildItem $classes -Filter *.class -Recurse | ForEach-Object FullName))

    $archive = [IO.Compression.ZipFile]::Open($unsigned, 'Update')
    try {
        foreach ($dex in Get-ChildItem (Join-Path $app 'dex') -Filter *.dex) {
            [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $dex.FullName, $dex.Name) | Out-Null
        }
    } finally {
        $archive.Dispose()
    }

    $aligned = Join-Path $app 'aligned.apk'
    $apk = Join-Path $app 'capture.apk'
    $keystore = Join-Path $app 'debug.keystore'
    Invoke-Native (Get-BuildTool 'zipalign') @('-f', '4', $unsigned, $aligned)
    Invoke-Native $keytool @('-genkeypair', '-keystore', $keystore, '-storepass', 'android', '-alias', 'capture', '-keyalg', 'EC', '-validity', '30', '-dname', 'CN=Chameleon.Net capture')
    Invoke-Native (Get-BuildTool 'apksigner') @('sign', '--ks', $keystore, '--ks-pass', 'pass:android', '--out', $apk, $aligned)
    return $apk
}

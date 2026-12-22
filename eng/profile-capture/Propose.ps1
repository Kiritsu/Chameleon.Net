#Requires -Version 7.4
<#
.SYNOPSIS
    Adds every new client version that Capture.ps1 (browsers), CaptureTool.ps1 (tools), CaptureAndroid.ps1 and CaptureIos.ps1
    exported, and every built-in profile whose capture changed, to one rolling pull request.

.DESCRIPTION
    All proposals go to a single branch, -Branch (profiles/pending), and a single pull request. While that pull request is
    open, each run adds its new versions on top of it, after merging the base branch in; once it is merged or closed, the next
    run starts the branch again from the base branch. Only that one pull request ever moves the "latest" aliases, so profile
    pull requests never conflict with each other.

    For each <Profile>.json under -ArtifactsDirectory (written next to <Profile>.cs and Latest/<Alias>.cs by the inspector):
    - when src/Chameleon.Net/Profiles/BuiltIn/<Profile>.cs already exists, on the base branch or in the pull request, updates it
      if the capture differs by more than what varies from one capture to the next (see Merge-Capture), and skips it otherwise;
    - when it doesn't, adds the profile and points its "latest" alias at it, unless that already names a newer version;
    - updates docs/profiles.md, builds and runs the offline tests (which put every built-in profile through the inspector) and
      commits it. A profile that fails the build or tests is left out, and the run fails once the others are proposed; its
      capture stays in the workflow artifacts.
    Then it pushes the branch and opens the pull request, or adds a section per profile to its description: the fingerprints,
    the inspector's findings, the capture notes and the changes from the previous version, or from the profile it updates.

    Needs git, and gh authenticated through GH_TOKEN with contents and pull request write access.

.EXAMPLE
    ./eng/profile-capture/Propose.ps1 -ArtifactsDirectory artifacts/profiles -DryRun
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $ArtifactsDirectory,

    [string] $BaseBranch = 'master',

    # The branch of the rolling pull request. The script owns it: it is reset and force-pushed when no pull request is open.
    [string] $Branch = 'profiles/pending',

    # Build, test and print the pull request description in the current working tree, then put back the files it replaced: no
    # branch, commit, push or pull request.
    [switch] $DryRun
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$repository = (Resolve-Path (Join-Path $PSScriptRoot '..' '..')).Path
$ArtifactsDirectory = (Resolve-Path $ArtifactsDirectory).Path
Set-Location $repository
$builtIn = 'src/Chameleon.Net/Profiles/BuiltIn'
$list = 'docs/profiles.md'
$bot = @('-c', 'user.name=github-actions[bot]', '-c', 'user.email=41898282+github-actions[bot]@users.noreply.github.com')
$title = 'Add or update built-in profiles'
# GitHub refuses descriptions over 65536 characters; past this, new sections leave their diff to the Files changed tab.
$maxBody = 60000

function Invoke-Native {
    param([Parameter(Mandatory)] [string] $Command, [string[]] $Arguments = @())
    & $Command @Arguments | Out-Host
    if ($LASTEXITCODE -ne 0) {
        throw "$Command $($Arguments -join ' ') exited with $LASTEXITCODE."
    }
}

function Get-AliasTarget([string] $Path) {
    if (-not (Test-Path $Path)) {
        return $null
    }

    $match = [regex]::Match((Get-Content $Path -Raw), '=>\s*(\w+)\s*;')
    return $match.Success ? $match.Groups[1].Value : $null
}

# A built-in profile's client version, then its system's when the name has one: OkHttp4_12Android16 is 4.12, 16.
function Get-ProfileVersion([string] $Property, [string] $Path) {
    $client = [regex]::Match((Get-Content $Path -Raw), 'new ProfileIdentity\("[^"]*", ClientPlatform\.\w+, "[^"]*", "(\d+(?:\.\d+)*)"\)').Groups[1].Value
    $system = [regex]::Match($Property, '(?:Android|IOS)(\d+)$').Groups[1].Value
    return @($client, $system) | ForEach-Object { [version] ($_ -match '\.' ? $_ : "$($_ ? $_ : 0).0") }
}

# Whether the alias should move to the new profile: a client can have several versions captured at once (OkHttp 4 and 5).
function Test-Newer([string] $Previous, [string] $Property, [string] $NewFile) {
    $previousFile = "$builtIn/$Previous.cs"
    if (-not $Previous -or -not (Test-Path $previousFile)) {
        return $true
    }

    $old = Get-ProfileVersion $Previous $previousFile
    $new = Get-ProfileVersion $Property $NewFile
    return $new[0] -gt $old[0] -or ($new[0] -eq $old[0] -and $new[1] -ge $old[1])
}

# A profile's code without its comments: they hold the capture's date, build and notes, which change every time.
function Get-ProfileCode([string] $Source) {
    return (($Source -split '\r?\n') -notmatch '^\s*///') -join "`n"
}

# A capture of a version that is already built in, with what varies from one capture to the next taken from the existing profile.
# What still differs is a real change: in the client, or in what the inspector can tell.
function Merge-Capture([string] $Existing, [string] $Captured, $Metadata) {
    $newLine = $Existing.Contains("`r`n") ? "`r`n" : "`n"
    $Existing = $Existing.Replace("`r`n", "`n")
    $Captured = $Captured.Replace("`r`n", "`n")

    # GREASE ECH: the client picks an AEAD and a length per connection, so a capture sees some of them. Keep every one seen so far.
    # Without lists, the capture only saw values that BoringSSL's defaults cover too.
    $ech = [regex] 'EncryptedClientHelloGreaseExtension\((?:AeadIds: \[([^\]]*)\], PayloadLengths: \[([^\]]*)\])?\)'
    $known = $ech.Match($Existing)
    $seen = $ech.Match($Captured)
    if ($known.Groups[1].Success -and $seen.Success) {
        $aeads, $lengths = foreach ($group in 1, 2) {
            (($known.Groups[$group].Value, $seen.Groups[$group].Value) -split ', ' -ne '' | Sort-Object { [int] $_ } -Unique) -join ', '
        }

        $merged = "EncryptedClientHelloGreaseExtension(AeadIds: [$aeads], PayloadLengths: [$lengths])"
        $Captured = $Captured.Remove($seen.Index, $seen.Length).Insert($seen.Index, $merged)
    }

    # Extensions shuffled per connection: the existing order, unless there is a new one, whose place only the capture tells.
    $shuffled = [regex] '(?s)(?<=\bExtensions:\n +\[\n).*?(?=\n +\],\n +Shuffle: ExtensionShufflePolicy\.Chrome\b)'
    $known = $shuffled.Match($Existing)
    $seen = $shuffled.Match($Captured)
    if ($known.Success -and $seen.Success) {
        $type = [regex] '\w+\(\d*' # A RawExtension's type is its first argument.
        $left = [Collections.Generic.List[string]] ($seen.Value -split "`n")
        $ordered = foreach ($line in $known.Value -split "`n") {
            $same = $left | Where-Object { $type.Match($_).Value -ceq $type.Match($line).Value } | Select-Object -First 1
            if ($same) {
                $same
                $left.Remove($same) | Out-Null
            }
        }

        if ($left.Count -eq 0) {
            $Captured = $Captured.Remove($seen.Index, $seen.Length).Insert($seen.Index, $ordered -join "`n")
        }
    }

    # Brave picks the weight in its Accept-Language at random, several times in one capture.
    if ($Metadata.property -like 'Brave*') {
        $weight = [regex] '(?<=\["Accept-Language"\] = "[^"]*;q=)[\d.]+'
        $known = $weight.Matches($Existing)
        $seen = $weight.Matches($Captured)
        for ($i = $seen.Count - 1; $i -ge 0 -and $known.Count -gt 0; $i--) {
            $value = $known[$known.Count -eq $seen.Count ? $i : 0].Value
            $Captured = $Captured.Remove($seen[$i].Index, $seen[$i].Length).Insert($seen[$i].Index, $value)
        }
    }

    # Go sends its caller's headers in a random order over HTTP/2. The inspector notes such clients (ProfileExporter.ExportHeaders).
    if ($Metadata.notes -like "The client doesn't keep the order of the headers its caller adds*") {
        $order = [regex] '(?<=\bHeaderOrder:\s*\[)[^\]]*(?=\])'
        $known = $order.Matches($Existing)
        $seen = $order.Matches($Captured)
        for ($i = $seen.Count - 1; $i -ge 0 -and $known.Count -eq $seen.Count; $i--) {
            $names = $known[$i].Value, $seen[$i].Value | ForEach-Object { ([regex]::Matches($_, '"[^"]*"').Value | Sort-Object) -join ' ' }
            if ($names[0] -ceq $names[1]) {
                $Captured = $Captured.Remove($seen[$i].Index, $seen[$i].Length).Insert($seen[$i].Index, $known[$i].Value)
            }
        }
    }

    return $Captured.Replace("`n", $newLine)
}

# A profile's source before, under the name of the profile it was, and after.
function Get-ProfileDiff([string] $Name, [string] $Before, [string] $NewFile) {
    if (-not $Before) {
        return $null
    }

    $previousFile = Join-Path ([IO.Path]::GetTempPath()) "$Name.cs"
    Set-Content $previousFile $Before -NoNewline
    $diff = (& git diff --no-index --no-color --ignore-cr-at-eol --unified=2 -- $previousFile $NewFile) -join "`n"
    Remove-Item $previousFile
    return $diff.Length -gt 20000 ? $diff.Substring(0, 20000) + "`n… (truncated)" : $diff
}

function New-PullRequestHeader {
    $lines = [Collections.Generic.List[string]]::new()
    $lines.Add('Automated captures of browsers and tools with the Chameleon.Net Inspector: new versions, and built-in profiles whose capture')
    $lines.Add('changed. Each run of the Profiles workflow adds its own to this pull request, one section and one commit per profile, so')
    $lines.Add('there is a single pull request to review and merge however many runs it stays open. Every profile here passed the build')
    $lines.Add('and offline tests when it was added.')
    $lines.Add('')
    $lines.Add('### Review')
    $lines.Add('- [ ] The User-Agents and client hints are the real clients'', with no automation or headless tells.')
    $lines.Add('- [ ] TLS and HTTP/2 changes from the previous versions are expected (check against tls.peet.ws from a real install if in doubt).')
    $lines.Add('- [ ] Nothing important is missing from the capture notes.')
    $lines.Add('- [ ] An updated profile loses nothing that was right: a capture may see less than the one before.')
    $lines.Add('- [ ] Optional: golden tests with the expected JA4 and Akamai, and the README''s profile list.')
    return $lines -join "`n"
}

function New-ProfileSection($Metadata, [string] $Previous, [string] $Diff, [bool] $Updated, [bool] $MovesAlias) {
    $run = $env:GITHUB_RUN_ID ? "[workflow run]($env:GITHUB_SERVER_URL/$env:GITHUB_REPOSITORY/actions/runs/$env:GITHUB_RUN_ID)" : 'a local run'
    $ja3 = $Metadata.extensionShuffle ? 'changes per connection (extension shuffle)' : "``$($Metadata.ja3Hash)``"
    # Some tools send no User-Agent, or only speak HTTP/1.1.
    $userAgent = $Metadata.userAgent ? "``$($Metadata.userAgent)``" : 'none'
    $akamai = $Metadata.akamai ? "``$($Metadata.akamai)``" : 'none (no HTTP/2)'
    $lines = [Collections.Generic.List[string]]::new()
    # Starts with a blank line: "---" right under the previous text would make it a heading.
    $lines.Add('')
    $lines.Add('')
    $lines.Add('---')
    $lines.Add("## $($Metadata.property)$($Updated ? ' (updated)' : '')")
    $lines.Add('')
    $lines.Add("**$($Metadata.label)**, from $run.")
    $lines.Add('')
    if ($Metadata.virtualDevice) {
        $lines.Add("> **Captured on $($Metadata.virtualDevice -eq 'simulator' ? 'the iOS Simulator' : 'an Android emulator').** Compare the JA4, the cipher order and the headers with a real device's before merging.")
        $lines.Add('')
    }

    $lines.Add('| | |')
    $lines.Add('|---|---|')
    $lines.Add("| Profile | ``BuiltInProfiles.$($Metadata.property)`` (``$($Metadata.name)``) |")
    if (-not $Updated) {
        $alias = $MovesAlias ? "``$($Metadata.property)``$($Previous ? " (was ``$Previous``)" : ' (new)')" : "``$Previous`` (unchanged: it is newer)"
        $lines.Add("| Alias | ``BuiltInProfiles.$($Metadata.alias)`` → $alias |")
    }

    $lines.Add("| User-Agent | $userAgent |")
    $lines.Add("| JA4 | ``$($Metadata.ja4)`` |")
    $lines.Add("| JA3 | $ja3 |")
    $lines.Add("| Akamai | $akamai |")
    $lines.Add("| Inspector verdict | $($Metadata.verdict) |")

    if ($Metadata.findings.Count -gt 0) {
        $lines.Add('')
        $lines.Add('**Inspector findings**')
        $Metadata.findings | ForEach-Object { $lines.Add("- **$($_.severity)** ``$($_.id)``: $($_.message)") }
    }

    $lines.Add('')
    $lines.Add('**Capture notes**')
    $Metadata.notes | ForEach-Object { $lines.Add("- $_") }

    $short = $lines -join "`n"
    $from = $Updated ? 'the existing profile' : ('`' + $Previous + '`')
    if (-not $Diff) {
        return @{ Full = $short; Short = $short }
    }

    $lines.Add('')
    $lines.Add("<details><summary>Changes from $($Updated ? 'the existing profile' : "<code>$Previous</code>")</summary>")
    $lines.Add('')
    $lines.Add('```diff')
    $lines.Add($Diff)
    $lines.Add('```')
    $lines.Add('</details>')
    return @{ Full = $lines -join "`n"; Short = $short + "`n`nChanges from ${from}: too long for this description, see Files changed." }
}

$exports = @(Get-ChildItem $ArtifactsDirectory -Recurse -File | Where-Object Extension -eq '.json' | Sort-Object Name)
if ($exports.Count -eq 0) {
    Write-Host 'Nothing was exported.'
    return
}

Invoke-Native git @('fetch', '-q', 'origin', $BaseBranch)
$pullRequest = $null
if (-not $DryRun) {
    Invoke-Native gh @('label', 'create', 'profile', '--description', 'Automated profile capture', '--color', '0E8A16', '--force')

    $open = @(& gh pr list --head $Branch --base $BaseBranch --state open --limit 1 --json 'number,body' | ConvertFrom-Json)
    if ($LASTEXITCODE -ne 0) {
        throw "gh pr list exited with $LASTEXITCODE."
    }

    if ($open.Count -gt 0) {
        # Carry on the open pull request, brought up to date so the new profiles build and test against the base branch.
        $pullRequest = $open[0]
        Write-Host "Adding to pull request #$($pullRequest.number) ($Branch)."
        Invoke-Native git @('fetch', '-q', 'origin', $Branch)
        Invoke-Native git @('checkout', '-q', '-B', $Branch, "origin/$Branch")
        & git merge-base --is-ancestor "origin/$BaseBranch" HEAD
        if ($LASTEXITCODE -ne 0) {
            Invoke-Native git ($bot + @('merge', '-q', '--no-edit', "origin/$BaseBranch"))
        }
    } else {
        Invoke-Native git @('checkout', '-q', '-B', $Branch, "origin/$BaseBranch")
    }
}

$sections = [Collections.Generic.List[hashtable]]::new()
$failed = [Collections.Generic.List[string]]::new()
$replaced = [Collections.Generic.List[hashtable]]::new()
foreach ($file in $exports) {
    $metadata = Get-Content $file.FullName -Raw | ConvertFrom-Json
    $property = $metadata.property
    $target = "$builtIn/$property.cs"
    $aliasTarget = "$builtIn/Latest/$($metadata.alias).cs"

    $source = Get-Content (Join-Path $file.DirectoryName "$property.cs") -Raw
    $updated = Test-Path $target
    if ($updated) {
        $before = Get-Content $target -Raw
        $source = Merge-Capture $before $source $metadata
        if ((Get-ProfileCode $source) -ceq (Get-ProfileCode $before)) {
            Write-Host "$property is already built in or proposed."
            continue
        }
    }

    Write-Host "Proposing $($updated ? 'an update of ' : '')$property ($($metadata.label))"
    # An update leaves the alias alone: a newer version may have it by now.
    $paths = $updated ? @($target, $list) : @($target, $aliasTarget, $list)
    $saved = $paths | ForEach-Object { @{ Path = $_; Content = (Test-Path $_) ? (Get-Content $_ -Raw) : $null } }
    $previous = Get-AliasTarget $aliasTarget
    if (-not $updated) {
        # The previous version's, with the property renamed so that only real changes show.
        $previousFile = "$builtIn/$previous.cs"
        $before = ($previous -and (Test-Path $previousFile)) ? (Get-Content $previousFile -Raw).Replace($previous, $property) : $null
    }

    Set-Content $target $source -NoNewline
    $movesAlias = -not $updated -and (Test-Newer $previous $property $target)
    if ($movesAlias) {
        New-Item -ItemType Directory -Force (Split-Path $aliasTarget) | Out-Null
        Copy-Item (Join-Path $file.DirectoryName 'Latest' "$($metadata.alias).cs") $aliasTarget
    }

    $diff = Get-ProfileDiff ($updated ? $property : $previous) $before $target

    try {
        Invoke-Native dotnet @('build', 'Chameleon.Net.slnx', '-c', 'Release', '-v', 'q', '-nologo')
        Invoke-Native dotnet @('run', '--project', 'tools/Chameleon.Net.Inspector', '-c', 'Release', '--no-build', '--', '--profile-list', $list)
        Invoke-Native dotnet @('test', '--solution', 'Chameleon.Net.slnx', '-c', 'Release', '--no-build')
    } catch {
        Write-Warning "$property doesn't pass the build and offline tests, so it is left out: $_"
        $failed.Add($property)
        foreach ($entry in $saved) {
            if ($null -eq $entry.Content) { Remove-Item $entry.Path } else { Set-Content $entry.Path $entry.Content -NoNewline }
        }

        continue
    }

    $sections.Add((New-ProfileSection $metadata $previous $diff $updated $movesAlias))
    if ($DryRun) {
        $replaced.AddRange([hashtable[]] $saved)
        continue
    }

    Invoke-Native git (@('add', '--') + $paths)
    Invoke-Native git ($bot + @('commit', '-q', '-m', "$($updated ? 'Update' : 'Add') the $property built-in profile", '-m', "Captured from $($metadata.label) by eng/profile-capture."))
}

if ($sections.Count -gt 0) {
    $start = $pullRequest ? $pullRequest.body : (New-PullRequestHeader)
    $body = $start + (($sections | ForEach-Object Full) -join "`n")
    if ($body.Length -gt $maxBody) {
        $body = $start + (($sections | ForEach-Object Short) -join "`n")
    }

    if ($DryRun) {
        Write-Host $body
        # Last saved first, so a file replaced twice ends up as it was before the first.
        for ($i = $replaced.Count - 1; $i -ge 0; $i--) {
            $entry = $replaced[$i]
            if ($null -eq $entry.Content) { Remove-Item $entry.Path } else { Set-Content $entry.Path $entry.Content -NoNewline }
        }
    } else {
        Invoke-Native git @('push', '-q', '--force', 'origin', $Branch)

        $bodyFile = New-TemporaryFile
        if ($body.Length -gt 65000) {
            Write-Warning 'The pull request description is full: the new profiles are in its commits but not described there.'
            $body = $start
        }

        Set-Content $bodyFile $body
        if ($pullRequest) {
            Invoke-Native gh @('pr', 'edit', "$($pullRequest.number)", '--body-file', $bodyFile)
        } else {
            Invoke-Native gh @('pr', 'create', '--base', $BaseBranch, '--head', $Branch, '--title', $title, '--body-file', $bodyFile, '--label', 'profile')
        }

        Remove-Item $bodyFile
    }
} else {
    Write-Host 'No new or changed profile to propose.'
}

if (-not $DryRun) {
    Invoke-Native git @('checkout', '-q', '--detach', "origin/$BaseBranch")
}

if ($failed.Count -gt 0) {
    throw "$($failed.Count) profile(s) failed the build or tests and were left out of the pull request: $($failed -join ', '). Their captures are in the workflow artifacts."
}

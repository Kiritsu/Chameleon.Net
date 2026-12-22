#Requires -Version 7.4
<#
.SYNOPSIS
    Adds every new client version that Capture.ps1 (browsers), CaptureTool.ps1 (tools), CaptureAndroid.ps1 and CaptureIos.ps1 exported
    to one rolling pull request.

.DESCRIPTION
    All proposals go to a single branch, -Branch (profiles/pending), and a single pull request. While that pull request is
    open, each run adds its new versions on top of it, after merging the base branch in; once it is merged or closed, the next
    run starts the branch again from the base branch. Only that one pull request ever moves the "latest" aliases, so profile
    pull requests never conflict with each other.

    For each <Profile>.json under -ArtifactsDirectory (written next to <Profile>.cs and Latest/<Alias>.cs by the inspector):
    - skips it when src/Chameleon.Net/Profiles/BuiltIn/<Profile>.cs already exists, on the base branch or in the pull request;
    - otherwise adds the profile, points its "latest" alias at it (unless that already names a newer version), updates docs/profiles.md, builds and runs the offline tests
      (which put every built-in profile through the inspector) and commits it. A profile that fails the build or tests is left out, and the run fails
      once the others are proposed; its capture stays in the workflow artifacts.
    Then it pushes the branch and opens the pull request, or adds a section per new profile to its description: the
    fingerprints, the inspector's findings, the capture notes and the changes from the previous version.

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
$title = 'Add new built-in profiles'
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

# The previous version's file against the new one, with the property renamed so that only real changes show.
function Get-ProfileDiff([string] $Previous, [string] $Property, [string] $NewFile) {
    $previousFile = Join-Path $builtIn "$Previous.cs"
    if (-not $Previous -or -not (Test-Path $previousFile)) {
        return $null
    }

    $renamed = Join-Path ([IO.Path]::GetTempPath()) "$Previous.cs"
    (Get-Content $previousFile -Raw).Replace($Previous, $Property) | Set-Content $renamed -NoNewline
    $diff = (& git diff --no-index --no-color --unified=2 -- $renamed $NewFile) -join "`n"
    Remove-Item $renamed
    return $diff.Length -gt 20000 ? $diff.Substring(0, 20000) + "`n… (truncated)" : $diff
}

function New-PullRequestHeader {
    $lines = [Collections.Generic.List[string]]::new()
    $lines.Add('Automated captures of new browser and tool versions with the Chameleon.Net Inspector. Each run of the Profiles workflow adds')
    $lines.Add('its new versions to this pull request, one section and one commit per profile, so there is a single pull request to')
    $lines.Add('review and merge however many runs it stays open. Every profile here passed the build and offline tests when it was')
    $lines.Add('added.')
    $lines.Add('')
    $lines.Add('### Review')
    $lines.Add('- [ ] The User-Agents and client hints are the real clients'', with no automation or headless tells.')
    $lines.Add('- [ ] TLS and HTTP/2 changes from the previous versions are expected (check against tls.peet.ws from a real install if in doubt).')
    $lines.Add('- [ ] Nothing important is missing from the capture notes.')
    $lines.Add('- [ ] Optional: golden tests with the expected JA4 and Akamai, and the README''s profile list.')
    return $lines -join "`n"
}

function New-ProfileSection($Metadata, [string] $Previous, [string] $Diff, [bool] $MovesAlias) {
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
    $lines.Add("## $($Metadata.property)")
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
    $alias = $MovesAlias ? "``$($Metadata.property)``$($Previous ? " (was ``$Previous``)" : ' (new)')" : "``$Previous`` (unchanged: it is newer)"
    $lines.Add("| Alias | ``BuiltInProfiles.$($Metadata.alias)`` → $alias |")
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
    if (-not $Diff) {
        return @{ Full = $short; Short = $short }
    }

    $lines.Add('')
    $lines.Add("<details><summary>Changes from <code>$Previous</code></summary>")
    $lines.Add('')
    $lines.Add('```diff')
    $lines.Add($Diff)
    $lines.Add('```')
    $lines.Add('</details>')
    return @{ Full = $lines -join "`n"; Short = $short + "`n`nChanges from ``$Previous``: too long for this description, see Files changed." }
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

    if (Test-Path $target) {
        Write-Host "$property is already built in or proposed."
        continue
    }

    Write-Host "Proposing $property ($($metadata.label))"
    $saved = @($target, $aliasTarget, $list) | ForEach-Object { @{ Path = $_; Content = (Test-Path $_) ? (Get-Content $_ -Raw) : $null } }
    $previous = Get-AliasTarget $aliasTarget
    New-Item -ItemType Directory -Force (Split-Path $aliasTarget) | Out-Null
    Copy-Item (Join-Path $file.DirectoryName "$property.cs") $target
    $movesAlias = Test-Newer $previous $property $target
    if ($movesAlias) {
        Copy-Item (Join-Path $file.DirectoryName 'Latest' "$($metadata.alias).cs") $aliasTarget
    }

    $diff = Get-ProfileDiff $previous $property $target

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

    $sections.Add((New-ProfileSection $metadata $previous $diff $movesAlias))
    if ($DryRun) {
        $replaced.AddRange([hashtable[]] $saved)
        continue
    }

    Invoke-Native git @('add', '--', $target, $aliasTarget, $list)
    Invoke-Native git ($bot + @('commit', '-q', '-m', "Add the $property built-in profile", '-m', "Captured from $($metadata.label) by eng/profile-capture."))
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
    Write-Host 'No new profile to propose.'
}

if (-not $DryRun) {
    Invoke-Native git @('checkout', '-q', '--detach', "origin/$BaseBranch")
}

if ($failed.Count -gt 0) {
    throw "$($failed.Count) profile(s) failed the build or tests and were left out of the pull request: $($failed -join ', '). Their captures are in the workflow artifacts."
}

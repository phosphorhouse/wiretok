<#
.SYNOPSIS
  Builds the Wiretok Windows x64 binaries (Wiretok.exe, wiretok-scan.exe, wiretok-hook.exe) and,
  with -OutDir, the release assets.
.DESCRIPTION
  Finds the Visual Studio MSVC linker (link.exe) automatically so MSYS2 or GNU tools earlier on
  PATH never break MSVC linking. With -OutDir it writes:
    wiretok-v<version>-windows-x64.zip   (the three binaries plus the tracked Node.js files)
    wiretok-v<version>-source.zip        (tracked repository files)
    SHA256SUMS.txt
  Wiretok.exe is never published on its own: it starts the Node.js server from the files beside
  it, so a bare EXE cannot start on a fresh machine.

  Privacy: Tauri builds in production mode (custom-protocol), rustc remaps the user profile,
  cargo, rustup and checkout folders (--remap-path-prefix, /PDBALTPATH:%_PDB%), and every binary
  and archive entry is scanned as ASCII/UTF-8 and UTF-16LE. The build stops with exit code 1 if
  any local path or user name remains, printing only categories and counts. Archive contents come
  from `git ls-files`, never from the working folder, so local data and build output cannot leak.
  Contains no user-specific paths.
#>
[CmdletBinding()]
param(
    [string]$OutDir = "",
    [switch]$SkipChecks
)

$ErrorActionPreference = "Stop"
$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptRoot
$hookMaxBytes = 300000
$appMaxBytes = 15MB
$binaryNames = @("wiretok-hook.exe", "wiretok-scan.exe", "wiretok.exe")

function Write-Step([string]$message) {
    Write-Host "[wiretok-build] $message"
}

function Invoke-Checked([string]$label, [scriptblock]$command) {
    Write-Step $label
    & $command
    if ($LASTEXITCODE -ne 0) { throw "$label failed with exit code $LASTEXITCODE" }
}

function Find-VsInstallPath {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vswhere) {
        $found = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
        if ($found -and (Test-Path $found)) {
            return $found.Trim()
        }
    }
    $fallback = Get-ChildItem (Join-Path $env:ProgramFiles "Microsoft Visual Studio\*\*") -Directory -ErrorAction SilentlyContinue |
        Where-Object { Test-Path (Join-Path $_.FullName "VC\Tools\MSVC") } |
        Sort-Object FullName -Descending |
        Select-Object -First 1
    if ($fallback) { return $fallback.FullName }
    return $null
}

function Resolve-Git {
    # Use the first git.exe that actually runs. Packaged app shims (for example under WindowsApps)
    # can appear first on PATH yet refuse to start from a script.
    foreach ($candidate in @(Get-Command git.exe -All -CommandType Application -ErrorAction SilentlyContinue)) {
        try {
            $null = & $candidate.Source --version 2>$null
            if ($LASTEXITCODE -eq 0) { return $candidate.Source }
        } catch {
            continue
        }
    }
    throw "git was not found or cannot run. Install Git for Windows and try again."
}

function Get-UserProfilePath {
    if ($env:USERPROFILE) { return $env:USERPROFILE }
    return [Environment]::GetFolderPath("UserProfile")
}

function Get-PathVariants([string]$path) {
    # Spellings a compiler may record for one folder: as given, lowercase drive letter, and
    # forward slashes. Trailing separators are dropped so prefixes match whole components.
    $trimmed = $path.TrimEnd('\', '/')
    $forms = New-Object System.Collections.Generic.List[string]
    foreach ($candidate in @($trimmed, ($trimmed.Substring(0, 1).ToLowerInvariant() + $trimmed.Substring(1)))) {
        foreach ($form in @($candidate, $candidate.Replace('\', '/'))) {
            if (-not $forms.Contains($form)) { $forms.Add($form) }
        }
    }
    return $forms
}

function Set-ReproducibleRustFlags([string]$repoPath) {
    # rustc applies the LAST matching --remap-path-prefix, so broad prefixes come first and the
    # repository comes last: a checkout inside the user profile still maps to /src.
    $userProfile = Get-UserProfilePath
    $cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $userProfile ".cargo" }
    $rustupHome = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { Join-Path $userProfile ".rustup" }
    $remaps = @(
        @{ From = $userProfile; To = "/user" },
        @{ From = $cargoHome; To = "/cargo" },
        @{ From = $rustupHome; To = "/rustup" },
        @{ From = $repoPath; To = "/src" }
    )
    $flags = New-Object System.Collections.Generic.List[string]
    foreach ($remap in $remaps) {
        foreach ($from in (Get-PathVariants $remap.From)) {
            $flags.Add("--remap-path-prefix=$from=$($remap.To)")
        }
    }
    # MSVC: record only the PDB file name in the debug directory, not its absolute build path.
    $flags.Add("-Clink-arg=/PDBALTPATH:%_PDB%")
    # CARGO_ENCODED_RUSTFLAGS takes precedence over RUSTFLAGS and keeps paths with spaces intact.
    $env:CARGO_ENCODED_RUSTFLAGS = $flags -join [char]0x1f
    Remove-Item Env:RUSTFLAGS -ErrorAction SilentlyContinue
    Write-Step "Path remapping enabled ($($flags.Count - 1) prefixes to /user, /cargo, /rustup, /src)"
}

function Get-PrivacyNeedles([string]$repoPath) {
    $userProfile = Get-UserProfilePath
    $needles = [ordered]@{}
    $names = @((Split-Path -Leaf $userProfile.TrimEnd('\', '/')), $env:USERNAME) |
        Where-Object { $_ -and $_.Length -ge 2 } |
        ForEach-Object { $_.ToLowerInvariant() } |
        Sort-Object -Unique
    $segments = New-Object System.Collections.Generic.List[string]
    foreach ($name in $names) {
        foreach ($segment in @("users\$name\", "users/$name/", "home/$name/")) { $segments.Add($segment) }
    }
    if ($segments.Count -gt 0) { $needles["user-name-segment"] = @($segments) }
    $needles["user-profile-path"] = @(Get-PathVariants $userProfile.ToLowerInvariant())
    $needles["repository-path"] = @(Get-PathVariants $repoPath.ToLowerInvariant())
    # Joined at runtime so this script never matches its own scan inside the source archive.
    $cargo = '.' + 'cargo'
    $rustup = '.' + 'rustup'
    $needles["cargo-registry-path"] = @("\$cargo\registry\", "/$cargo/registry/", "\$cargo\git\", "/$cargo/git/")
    $needles["rustup-toolchain-path"] = @("\$rustup\toolchains\", "/$rustup/toolchains/")
    return $needles
}

function Get-OccurrenceCount([string]$haystack, [string]$needle) {
    $count = 0
    $index = $haystack.IndexOf($needle, [System.StringComparison]::Ordinal)
    while ($index -ge 0) {
        $count++
        $index = $haystack.IndexOf($needle, $index + $needle.Length, [System.StringComparison]::Ordinal)
    }
    return $count
}

function Get-PrivacyHits([byte[]]$bytes, $needles) {
    # Latin-1 maps every byte to one char, so it covers ASCII and UTF-8 paths. UTF-16LE is read at
    # both byte alignments.
    $pdbPattern = [regex]::new('[a-z]:\\[^\x00\r\n]{0,240}?\.pdb', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    $views = @([System.Text.Encoding]::GetEncoding(28591).GetString($bytes).ToLowerInvariant())
    if ($bytes.Length -ge 2) {
        $views += [System.Text.Encoding]::Unicode.GetString($bytes).ToLowerInvariant()
        $views += [System.Text.Encoding]::Unicode.GetString($bytes, 1, $bytes.Length - 1).ToLowerInvariant()
    }
    $hits = [ordered]@{}
    foreach ($view in $views) {
        foreach ($category in $needles.Keys) {
            foreach ($needle in $needles[$category]) {
                $found = Get-OccurrenceCount $view $needle
                if ($found -gt 0) { $hits[$category] = [int]$hits[$category] + $found }
            }
        }
        $pdbFound = $pdbPattern.Matches($view).Count
        if ($pdbFound -gt 0) { $hits["absolute-pdb-path"] = [int]$hits["absolute-pdb-path"] + $pdbFound }
    }
    return $hits
}

function Assert-NoPrivacyHits([string]$label, $hits) {
    if ($hits.Count -eq 0) { return }
    $summary = ($hits.Keys | ForEach-Object { "$_=$($hits[$_])" }) -join ", "
    $total = ($hits.Values | Measure-Object -Sum).Sum
    Write-Host "[wiretok-build] Privacy scan FAILED for ${label}: $total hits ($summary)"
    exit 1
}

function Assert-BinaryPrivacy([string]$binaryPath, $needles) {
    $leafName = Split-Path -Leaf $binaryPath
    Assert-NoPrivacyHits $leafName (Get-PrivacyHits ([System.IO.File]::ReadAllBytes($binaryPath)) $needles)
    Write-Step "Privacy scan passed for $leafName (ASCII/UTF-8 and UTF-16LE, 0 hits)"
}

function Assert-ArchivePrivacy([string]$zipPath, $needles) {
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    # Tracked sources are already public and may name the checkout folder in examples or tests;
    # they are still checked for user names and toolchain paths. Binaries get every check.
    $sourceNeedles = [ordered]@{}
    foreach ($category in $needles.Keys) {
        if ($category -ne "repository-path") { $sourceNeedles[$category] = $needles[$category] }
    }
    $zip = [System.IO.Compression.ZipFile]::OpenRead($zipPath)
    try {
        foreach ($entry in $zip.Entries) {
            if ($entry.FullName.EndsWith("/")) { continue }
            $stream = $entry.Open()
            $buffer = New-Object System.IO.MemoryStream
            try { $stream.CopyTo($buffer) } finally { $stream.Dispose() }
            $entryNeedles = if ($entry.FullName -match '\.exe$') { $needles } else { $sourceNeedles }
            Assert-NoPrivacyHits "$(Split-Path -Leaf $zipPath)!$($entry.FullName)" (Get-PrivacyHits $buffer.ToArray() $entryNeedles)
        }
    } finally {
        $zip.Dispose()
    }
    Write-Step "Privacy scan passed for every entry in $(Split-Path -Leaf $zipPath)"
}

function Get-TrackedFiles {
    # Release archives contain tracked files only. Local databases, logs, captures and build output
    # can never enter an archive, even when .gitignore misses them.
    $previousEncoding = [Console]::OutputEncoding
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    try {
        $raw = (& $gitExe -C $repoRoot ls-files -z) -join ""
        if ($LASTEXITCODE -ne 0) { throw "git ls-files failed with exit code $LASTEXITCODE" }
    } finally {
        [Console]::OutputEncoding = $previousEncoding
    }
    $blockedName = '(\.(db|db-wal|db-shm|sqlite|sqlite-wal|sqlite-shm|log|tmp|bak|exe|pdb|pem|key|pfx|p12|sarif)$)|(^|/)\.env($|\.(?!example$))'
    $raw.Split([char]0) | Sort-Object -Unique | Where-Object {
        $path = $_
        if (-not $path) { return $false }
        if ($path -match $blockedName) { return $false }
        if ($path.StartsWith("src-rust/target/") -or $path.StartsWith("node_modules/") -or $path.StartsWith("graphify-out/")) { return $false }
        Test-Path -LiteralPath (Join-Path $repoRoot $path) -PathType Leaf
    }
}

function Get-EntryBytes([string]$relativePath) {
    $bytes = [System.IO.File]::ReadAllBytes((Join-Path $repoRoot ($relativePath -replace '/', '\')))
    if ($relativePath -notmatch '\.(cmd|bat)$') { return ,$bytes }
    # cmd.exe misparses LF-only batch files, so archives always carry CRLF launchers.
    $text = [System.Text.Encoding]::GetEncoding(28591).GetString($bytes)
    $text = $text.Replace("`r`n", "`n").Replace("`n", "`r`n")
    return ,[System.Text.Encoding]::GetEncoding(28591).GetBytes($text)
}

function Write-ZipBytes($zip, [string]$name, [byte[]]$bytes) {
    $entry = $zip.CreateEntry($name, [System.IO.Compression.CompressionLevel]::Optimal)
    # A fixed timestamp keeps archives free of local build times.
    $entry.LastWriteTime = [DateTimeOffset]::new(1980, 1, 1, 0, 0, 0, [TimeSpan]::Zero)
    $stream = $entry.Open()
    try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
}

function New-ReleaseZip([string]$zipPath, [string]$entryPrefix, [string[]]$relativePaths, [hashtable]$extraFiles) {
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
    $zip = [System.IO.Compression.ZipFile]::Open($zipPath, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($relative in $relativePaths) {
            Write-ZipBytes $zip "$entryPrefix$relative" (Get-EntryBytes $relative)
        }
        foreach ($entryName in ($extraFiles.Keys | Sort-Object)) {
            Write-ZipBytes $zip "$entryPrefix$entryName" ([System.IO.File]::ReadAllBytes($extraFiles[$entryName]))
        }
    } finally {
        $zip.Dispose()
    }
}

$packageVersion = (Get-Content -Raw -LiteralPath (Join-Path $repoRoot "package.json") | ConvertFrom-Json).version
$tauriVersion = (Get-Content -Raw -LiteralPath (Join-Path $scriptRoot "src-tauri\tauri.conf.json") | ConvertFrom-Json).version
$cargoMatch = Select-String -LiteralPath (Join-Path $scriptRoot "Cargo.toml") -Pattern '^version = "([^"]+)"$' | Select-Object -First 1
$cargoVersion = if ($cargoMatch) { $cargoMatch.Matches[0].Groups[1].Value } else { "" }
$contractsMatch = Select-String -LiteralPath (Join-Path $repoRoot "src\contracts.mjs") -Pattern "^export const VERSION = '([^']+)';" | Select-Object -First 1
$contractsVersion = if ($contractsMatch) { $contractsMatch.Matches[0].Groups[1].Value } else { "" }
if (@($tauriVersion, $cargoVersion, $contractsVersion) | Where-Object { $_ -ne $packageVersion }) {
    throw "Version mismatch: package.json=$packageVersion, tauri.conf.json=$tauriVersion, Cargo.toml=$cargoVersion, contracts.mjs=$contractsVersion"
}
$version = $packageVersion
Write-Step "Version $version"

$vsInstall = Find-VsInstallPath
if (-not $vsInstall) {
    throw "Visual Studio C++ Build Tools (MSVC x64) not found. Install the 'Desktop development with C++' workload."
}
$devShell = Join-Path $vsInstall "Common7\Tools\Launch-VsDevShell.ps1"
if (Test-Path $devShell) {
    Write-Step "Importing VS Developer Shell (amd64)"
    & $devShell -Arch amd64 -HostArch amd64 -SkipAutomaticLocation | Out-Null
}
$msvcLink = Get-ChildItem (Join-Path $vsInstall "VC\Tools\MSVC\*\bin\Hostx64\x64\link.exe") -ErrorAction SilentlyContinue |
    Sort-Object FullName -Descending |
    Select-Object -First 1
if (-not $msvcLink) {
    throw "MSVC x64 link.exe not found under $vsInstall"
}
$env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER = $msvcLink.FullName
Write-Step "MSVC linker: $($msvcLink.FullName)"
Set-ReproducibleRustFlags $repoRoot
$gitExe = Resolve-Git
$needles = Get-PrivacyNeedles $repoRoot

if ($OutDir -ne "") {
    # Archives are built from the working tree, so it must match the commit being released.
    $dirty = (& $gitExe -C $repoRoot status --porcelain --untracked-files=no) -join "`n"
    if ($LASTEXITCODE -ne 0) { throw "git status failed with exit code $LASTEXITCODE" }
    if ($dirty) { throw "Commit or stash tracked changes before building release assets." }
}

Push-Location $scriptRoot
try {
    if (-not $SkipChecks) {
        Invoke-Checked "cargo clippy --workspace --all-targets -- -D warnings" { cargo clippy --workspace --all-targets -- -D warnings }
        Invoke-Checked "cargo test --workspace" { cargo test --workspace }
    }
    Invoke-Checked "cargo build --release --workspace" { cargo build --release --workspace }
    # Rebuild the hook alone so JSON features unified in from the desktop package stay out of it.
    Invoke-Checked "cargo build --release -p wiretok-hook" { cargo build --release -p wiretok-hook }

    $targetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $scriptRoot "target" }
    $releaseDir = Join-Path $targetDir "release"
    foreach ($name in $binaryNames) {
        $bin = Join-Path $releaseDir $name
        if (-not (Test-Path -LiteralPath $bin -PathType Leaf)) {
            throw "Expected binary missing after build: $bin"
        }
        $item = Get-Item -LiteralPath $bin
        Write-Step ("Built {0} ({1:N2} MB / {2} bytes)" -f $item.Name, ($item.Length / 1MB), $item.Length)
        if ($name -eq "wiretok-hook.exe" -and $item.Length -ge $hookMaxBytes) {
            throw "wiretok-hook.exe must be under $hookMaxBytes bytes. Built $($item.Length) bytes."
        }
        if ($item.Length -ge $appMaxBytes) {
            throw "$name must be under 15 MB. Built $($item.Length) bytes."
        }
        Assert-BinaryPrivacy $bin $needles
    }

    if (-not $SkipChecks) {
        Invoke-Checked "wiretok-hook --self-test" { & (Join-Path $releaseDir "wiretok-hook.exe") --self-test }
        Invoke-Checked "wiretok-scan --version" { & (Join-Path $releaseDir "wiretok-scan.exe") --version }
    }

    if ($OutDir -ne "") {
        New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
        $outFull = (Resolve-Path -LiteralPath $OutDir).Path
        $portableAsset = "wiretok-v$version-windows-x64.zip"
        $sourceAsset = "wiretok-v$version-source.zip"
        foreach ($stale in (Get-ChildItem -LiteralPath $outFull -File)) {
            throw "OutDir must be empty so no stale asset is uploaded. Found: $($stale.Name)"
        }

        $files = @(Get-TrackedFiles)
        if ($files.Count -eq 0) { throw "No tracked repository files found for the release archives." }
        $binaries = @{
            "Wiretok.exe"          = Join-Path $releaseDir "wiretok.exe"
            "bin/Wiretok.exe"      = Join-Path $releaseDir "wiretok.exe"
            "bin/wiretok-scan.exe" = Join-Path $releaseDir "wiretok-scan.exe"
            "bin/wiretok-hook.exe" = Join-Path $releaseDir "wiretok-hook.exe"
        }
        Write-Step "Writing $portableAsset ($($files.Count) tracked files + $($binaries.Count) binaries)"
        New-ReleaseZip (Join-Path $outFull $portableAsset) "" $files $binaries
        Write-Step "Writing $sourceAsset ($($files.Count) tracked files)"
        New-ReleaseZip (Join-Path $outFull $sourceAsset) "wiretok-v$version/" $files @{}
        foreach ($asset in @($portableAsset, $sourceAsset)) {
            Assert-ArchivePrivacy (Join-Path $outFull $asset) $needles
        }

        $sumLines = foreach ($asset in @($portableAsset, $sourceAsset)) {
            $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $outFull $asset)).Hash.ToLowerInvariant()
            "$hash  $asset"
        }
        $sumsPath = Join-Path $outFull "SHA256SUMS.txt"
        [System.IO.File]::WriteAllText($sumsPath, (($sumLines -join "`n") + "`n"), [System.Text.UTF8Encoding]::new($false))
        foreach ($line in [System.IO.File]::ReadAllLines($sumsPath)) {
            $expected, $name = $line -split '  ', 2
            $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $outFull $name)).Hash.ToLowerInvariant()
            if ($actual -ne $expected) { throw "SHA256SUMS.txt mismatch for $name" }
            $size = (Get-Item -LiteralPath (Join-Path $outFull $name)).Length
            Write-Step ("{0}  {1} ({2} bytes)" -f $actual, $name, $size)
        }
        Write-Step "Staged release assets in $outFull"
    }
} finally {
    Pop-Location
}

<#
.SYNOPSIS
  Portable Windows x64 release builder for `wiretok-hook.exe`, `wiretok-scan.exe`, and `wiretok.exe`.
.DESCRIPTION
  Discovers Visual Studio MSVC linker (`link.exe`) and Windows SDK libraries automatically so MSYS2
  or GNU tools earlier on PATH never break MSVC linking. Contains zero hardcoded user paths.
#>
[CmdletBinding()]
param(
    [string]$OutDir = "",
    [switch]$SkipChecks
)

$ErrorActionPreference = "Stop"
$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path

function Find-VsInstallPath {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vswhere) {
        $found = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
        if ($found -and (Test-Path $found)) {
            return $found.Trim()
        }
    }
    $fallback = Get-ChildItem "C:\Program Files\Microsoft Visual Studio\*\*" -Directory -ErrorAction SilentlyContinue |
        Where-Object { Test-Path (Join-Path $_.FullName "VC\Tools\MSVC") } |
        Sort-Object FullName -Descending |
        Select-Object -First 1
    if ($fallback) { return $fallback.FullName }
    return $null
}

$vsInstall = Find-VsInstallPath
if (-not $vsInstall) {
    throw "Visual Studio C++ Build Tools (MSVC x64) not found. Install Desktop development with C++."
}

$devShell = Join-Path $vsInstall "Common7\Tools\Launch-VsDevShell.ps1"
if (Test-Path $devShell) {
    Write-Host "[wiretok-build] Importing VS Developer Shell (amd64)..."
    & $devShell -Arch amd64 -HostArch amd64 -SkipAutomaticLocation | Out-Null
}

$msvcLink = Get-ChildItem (Join-Path $vsInstall "VC\Tools\MSVC\*\bin\Hostx64\x64\link.exe") -ErrorAction SilentlyContinue |
    Sort-Object FullName -Descending |
    Select-Object -First 1
if (-not $msvcLink) {
    throw "MSVC x64 link.exe not found under $vsInstall"
}

$env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER = $msvcLink.FullName
Write-Host "[wiretok-build] MSVC Linker: $($msvcLink.FullName)"

Push-Location $scriptRoot
try {
    if (-not $SkipChecks) {
        Write-Host "[wiretok-build] Running cargo clippy --workspace --all-targets..."
        cargo clippy --workspace --all-targets -- -D warnings
        if ($LASTEXITCODE -ne 0) { throw "cargo clippy failed with exit code $LASTEXITCODE" }

        Write-Host "[wiretok-build] Running cargo test --workspace..."
        cargo test --workspace
        if ($LASTEXITCODE -ne 0) { throw "cargo test failed with exit code $LASTEXITCODE" }
    }

    Write-Host "[wiretok-build] Building release binaries (wiretok-hook + wiretok-scan + wiretok)..."
    cargo build --release --workspace
    if ($LASTEXITCODE -ne 0) { throw "cargo build --release failed with exit code $LASTEXITCODE" }

    # Build the shipped hook without JSON features unified in from the desktop package.
    Write-Host "[wiretok-build] Building the standalone release hook..."
    cargo build --release -p wiretok-hook
    if ($LASTEXITCODE -ne 0) { throw "wiretok-hook release build failed with exit code $LASTEXITCODE" }

    $targetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $scriptRoot "target" }
    $releaseDir = Join-Path $targetDir "release"
    $binaryNames = @("wiretok-hook.exe", "wiretok-scan.exe", "wiretok.exe")

    foreach ($name in $binaryNames) {
        $bin = Join-Path $releaseDir $name
        if (-not (Test-Path -LiteralPath $bin -PathType Leaf)) {
            throw "Expected binary missing after build: $bin"
        }
        $item = Get-Item -LiteralPath $bin
        $mb = [Math]::Round($item.Length / 1MB, 2)
        Write-Host ("[wiretok-build] Built {0} ({1} MB / {2} bytes)" -f $item.Name, $mb, $item.Length)
        if ($name -eq "wiretok-hook.exe" -and $item.Length -ge 300000) {
            throw "The standalone hook must be under 300,000 bytes. Built $($item.Length) bytes."
        }
    }

    if (-not $SkipChecks) {
        Write-Host "[wiretok-build] Running wiretok-hook --self-test..."
        & (Join-Path $releaseDir "wiretok-hook.exe") --self-test
        if ($LASTEXITCODE -ne 0) { throw "wiretok-hook --self-test failed with exit code $LASTEXITCODE" }
    }

    if ($OutDir -ne "") {
        New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
        foreach ($name in $binaryNames) {
            Copy-Item -Force -LiteralPath (Join-Path $releaseDir $name) -Destination (Join-Path $OutDir $name)
        }
        Write-Host "[wiretok-build] Staged release binaries to $OutDir"
    }
} finally {
    Pop-Location
}

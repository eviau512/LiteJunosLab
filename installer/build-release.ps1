$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Push-Location $Root

function Invoke-NativeCommand {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,
        [string[]]$ArgumentList = @(),
        [string]$FailureMessage = "Command failed"
    )
    # PowerShell 5.1 treats native stderr output as a terminating NativeCommandError when
    # $ErrorActionPreference is "Stop" and output is captured/redirected.
    $PrevPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $FilePath @ArgumentList 2>&1 | ForEach-Object {
            if ($_ -is [System.Management.Automation.ErrorRecord]) {
                Write-Host $_.ToString()
            } else {
                Write-Host $_
            }
        }
        $ExitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $PrevPref
    }
    if ($ExitCode -ne 0) {
        throw "$FailureMessage (exit code $ExitCode)"
    }
}

try {
    $CargoToml = Get-Content -Raw "$Root\Cargo.toml"
    if ($CargoToml -match '(?ms)\[workspace\.package\].*?^\s*version\s*=\s*"([^"]+)"') {
        $AppVersion = $Matches[1]
    } else {
        throw "Could not determine workspace version from Cargo.toml"
    }

    Write-Host "[1/4] Running workspace tests (v$AppVersion)..." -ForegroundColor Cyan
    Invoke-NativeCommand -FilePath "cargo" -ArgumentList @("test", "--workspace") -FailureMessage "cargo test failed"

    Write-Host "[2/4] Building release binary (single-file portable)..." -ForegroundColor Cyan
    Invoke-NativeCommand -FilePath "cargo" -ArgumentList @("build", "--release", "-p", "junos-gui") -FailureMessage "cargo build --release failed"

    New-Item -ItemType Directory -Force -Path "$Root\dist" | Out-Null
    $ExeSrc = "$Root\target\release\LiteJunosLab.exe"
    $PortableDst = "$Root\dist\LiteJunosLab-portable.exe"
    Copy-Item -Force $ExeSrc $PortableDst

    $SizeMB = [Math]::Round((Get-Item $PortableDst).Length / 1MB, 2)
    Write-Host "[3/4] Portable single-file ready: $PortableDst ($SizeMB MB)" -ForegroundColor Green

    Write-Host "[4/4] Checking Inno Setup 7/6 (ISCC.exe) for All-Users installer..." -ForegroundColor Cyan
    $IsccPaths = @(
        "$env:ProgramFiles\Inno Setup 7\ISCC.exe",
        "${env:ProgramFiles(x86)}\Inno Setup 7\ISCC.exe",
        "$env:LOCALAPPDATA\Programs\Inno Setup 7\ISCC.exe",
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
        "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
    )
    $Iscc = $IsccPaths | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $Iscc) {
        $IsccCmd = Get-Command iscc -ErrorAction SilentlyContinue
        if ($IsccCmd) { $Iscc = $IsccCmd.Source }
    }

    $SetupDst = "$Root\dist\LiteJunosLab-Setup.exe"
    if ($Iscc) {
        if (Test-Path $SetupDst) {
            Remove-Item -Force $SetupDst
        }
        Invoke-NativeCommand `
            -FilePath $Iscc `
            -ArgumentList @("/DMyAppVersion=$AppVersion", "$Root\installer\LiteJunosLab.iss") `
            -FailureMessage "ISCC failed"
        Write-Host "All-Users Installer ready: $SetupDst (v$AppVersion)" -ForegroundColor Green
    } else {
        if (Test-Path $SetupDst) {
            Remove-Item -Force $SetupDst
            Write-Host "Removed stale installer artifact: $SetupDst" -ForegroundColor Yellow
        }
        Write-Host "Inno Setup 7/6 not found. To build LiteJunosLab-Setup.exe, install it with:" -ForegroundColor Yellow
        Write-Host "  winget install JRSoftware.InnoSetup" -ForegroundColor Yellow
        Write-Host "Then re-run: powershell -ExecutionPolicy Bypass -File installer\build-release.ps1" -ForegroundColor Yellow
        exit 1
    }
} finally {
    Pop-Location
}

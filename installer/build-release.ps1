$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Push-Location $Root

try {
    Write-Host "[1/4] Running workspace tests..." -ForegroundColor Cyan
    cargo test --workspace
    if ($LASTEXITCODE -ne 0) { throw "cargo test failed" }

    Write-Host "[2/4] Building release binary (single-file portable)..." -ForegroundColor Cyan
    cargo build --release -p junos-gui
    if ($LASTEXITCODE -ne 0) { throw "cargo build --release failed" }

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

    if ($Iscc) {
        # Inno Setup 7 outputs compiler warnings to stderr; do not let PowerShell 5.1 treat native stderr as terminating.
        $PrevPref = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            & $Iscc "$Root\installer\LiteJunosLab.iss" 2>&1 | ForEach-Object { Write-Host $_ }
            $IsccExit = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $PrevPref
        }
        if ($IsccExit -ne 0) { throw "ISCC failed with exit code $IsccExit" }
        Write-Host "All-Users Installer ready: $Root\dist\LiteJunosLab-Setup.exe" -ForegroundColor Green
    } else {
        Write-Host "Inno Setup 7/6 not found. To build LiteJunosLab-Setup.exe, install it with:" -ForegroundColor Yellow
        Write-Host "  winget install JRSoftware.InnoSetup" -ForegroundColor Yellow
        Write-Host "Then re-run: powershell -ExecutionPolicy Bypass -File installer\build-release.ps1" -ForegroundColor Yellow
    }
} finally {
    Pop-Location
}

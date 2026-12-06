param(
    [string]$Version = "1.0.0"
)

$ErrorActionPreference = "Stop"
$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"

$ProjectRoot = Split-Path -Parent $PSScriptRoot
Push-Location $ProjectRoot
try {
    Write-Host "==> Running unit tests..."
    python -m unittest test_cleaner.py -v
    if ($LASTEXITCODE -ne 0) {
        throw "Unit tests failed."
    }

    Write-Host "==> Building standalone app with PyInstaller (--onedir)..."
    python -m PyInstaller `
        --noconfirm `
        --clean `
        --windowed `
        --onedir `
        --name "YanisCleaner" `
        --icon "app_icon.ico" `
        --add-data "app_icon.ico;." `
        --add-data "cleaner_rules.json;." `
        --add-data "app_profiles.json;." `
        gui_cleaner.py
    if ($LASTEXITCODE -ne 0) {
        throw "PyInstaller build failed."
    }

    # 在打包根目录额外复制一份可读写的规则 JSON，方便高级用户按需自定义
    Copy-Item -Force (Join-Path $ProjectRoot "cleaner_rules.json") (Join-Path $ProjectRoot "dist\YanisCleaner\cleaner_rules.json")
    Copy-Item -Force (Join-Path $ProjectRoot "app_profiles.json") (Join-Path $ProjectRoot "dist\YanisCleaner\app_profiles.json")

    $PortableZip = Join-Path $ProjectRoot "dist\YanisCleaner_Portable_v$Version.zip"
    if (Test-Path $PortableZip) {
        Remove-Item -Force $PortableZip
    }
    Write-Host "==> Creating portable zip: $PortableZip"
    Compress-Archive -Path (Join-Path $ProjectRoot "dist\YanisCleaner\*") -DestinationPath $PortableZip

    $IsccCandidates = @(
        (Get-Command "iscc" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -ErrorAction SilentlyContinue),
        "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
        "C:\Program Files\Inno Setup 6\ISCC.exe"
    ) | Where-Object { $_ -and (Test-Path $_) }

    $Iscc = $IsccCandidates | Select-Object -First 1
    if (-not $Iscc) {
        Write-Warning "Inno Setup (ISCC.exe) not found. Portable zip was created, skipping Setup.exe."
        exit 0
    }

    Write-Host "==> Building Windows installer with Inno Setup ($Iscc)..."
    & $Iscc "/DMyAppVersion=$Version" (Join-Path $ProjectRoot "installer\setup.iss")
    if ($LASTEXITCODE -ne 0) {
        throw "Inno Setup build failed."
    }

    Write-Host "==> Build completed! Artifacts in dist\ and dist\installer\"
}
finally {
    Pop-Location
}

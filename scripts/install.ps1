<#
.SYNOPSIS
    One-line installer & updater for WinShift on Windows 10/11 (x64).
    Downloads the latest verified GitHub Release, checks SHA-256 integrity,
    installs to %LOCALAPPDATA%\WinShift (no Administrator privileges required),
    adds WinShift CLI to user PATH, and creates Start Menu + Desktop shortcuts.

.EXAMPLE
    irm https://raw.githubusercontent.com/Proiettile77/windows-backup-/main/scripts/install.ps1 | iex
#>
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "WinShift"),
    [string]$Repo = "Proiettile77/windows-backup-",
    [switch]$NoShortcut,
    [switch]$NoPathUpdate
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

Write-Host ""
Write-Host "=== WinShift Installer & Updater ===" -ForegroundColor Cyan
Write-Host "Repository: https://github.com/$Repo" -ForegroundColor DarkGray
Write-Host "Install directory: $InstallDir" -ForegroundColor DarkGray

$apiUrl = "https://api.github.com/repos/$Repo/releases/latest"
$headers = @{ "User-Agent" = "WinShift-Installer/1.0"; "Accept" = "application/vnd.github+json" }

Write-Host "Checking latest release on GitHub..." -ForegroundColor Yellow
try {
    $release = Invoke-RestMethod -Uri $apiUrl -Headers $headers -TimeoutSec 20
}
catch {
    Write-Error "Unable to fetch latest WinShift release from GitHub ($apiUrl): $($_.Exception.Message)"
    exit 1
}

$tag = $release.tag_name
$zipAsset = $release.assets | Where-Object { $_.name -match '^WinShift-.*-win-x64\.zip$' } | Select-Object -First 1
$sumAsset = $release.assets | Where-Object { $_.name -eq 'SHA256SUMS.txt' } | Select-Object -First 1

if (-not $zipAsset) {
    Write-Error "Release $tag does not contain a WinShift-*-win-x64.zip asset."
    exit 1
}
if (-not $sumAsset) {
    Write-Error "Release $tag does not contain SHA256SUMS.txt. Refusing unverified download."
    exit 1
}

$tempDir = Join-Path $env:TEMP ("winshift-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tempDir | Out-Null

try {
    $zipPath = Join-Path $tempDir $zipAsset.name
    $sumPath = Join-Path $tempDir "SHA256SUMS.txt"

    Write-Host "Downloading $($zipAsset.name) ($tag)..." -ForegroundColor Yellow
    Invoke-WebRequest -Uri $zipAsset.browser_download_url -OutFile $zipPath -Headers $headers -UseBasicParsing
    Invoke-WebRequest -Uri $sumAsset.browser_download_url -OutFile $sumPath -Headers $headers -UseBasicParsing

    Write-Host "Verifying SHA-256 checksum..." -ForegroundColor Yellow
    $expectedLine = Get-Content $sumPath | Where-Object { $_ -match ([regex]::Escape($zipAsset.name) + '$') } | Select-Object -First 1
    if (-not $expectedLine) {
        Write-Error "SHA256SUMS.txt does not contain an entry for $($zipAsset.name). Aborting."
        exit 1
    }

    $expectedHash = ($expectedLine.Trim() -split '\s+')[0].ToLowerInvariant()
    $actualHash = (Get-FileHash -Algorithm SHA256 -Path $zipPath).Hash.ToLowerInvariant()
    if ($actualHash -ne $expectedHash) {
        Write-Error "SHA-256 mismatch! Expected: $expectedHash, Actual: $actualHash. Aborting installation."
        exit 1
    }
    Write-Host "SHA-256 verified: $actualHash" -ForegroundColor Green

    # Stop running WinShift.Gui if updating in-place
    Get-Process -Name "WinShift.Gui" -ErrorAction SilentlyContinue | ForEach-Object {
        Write-Host "Closing running WinShift.Gui (PID $($_.Id))..." -ForegroundColor DarkYellow
        Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 400
    }

    $stageDir = Join-Path $tempDir "extracted"
    Expand-Archive -Path $zipPath -DestinationPath $stageDir -Force

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    Copy-Item -Path (Join-Path $stageDir "*") -Destination $InstallDir -Recurse -Force

    if (-not $NoPathUpdate) {
        $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
        if (-not $userPath) { $userPath = "" }
        $segments = $userPath -split ';' | Where-Object { $_ -ne "" }
        if ($segments -notcontains $InstallDir) {
            $newPath = ($segments + $InstallDir) -join ';'
            [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
            Write-Host "Added $InstallDir to User PATH (restart terminals to use 'winshift')." -ForegroundColor Green
        }
    }

    if (-not $NoShortcut) {
        $guiExe = Join-Path $InstallDir "WinShift.Gui.exe"
        if (Test-Path $guiExe) {
            $wsh = New-Object -ComObject WScript.Shell

            $desktopLink = Join-Path ([Environment]::GetFolderPath("Desktop")) "WinShift.lnk"
            $scDesktop = $wsh.CreateShortcut($desktopLink)
            $scDesktop.TargetPath = $guiExe
            $scDesktop.WorkingDirectory = $InstallDir
            $scDesktop.Description = "WinShift — Windows Lifecycle, Backup/Revert, Clone & Resale"
            $scDesktop.Save()

            $startMenuDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
            if (Test-Path $startMenuDir) {
                $startLink = Join-Path $startMenuDir "WinShift.lnk"
                $scStart = $wsh.CreateShortcut($startLink)
                $scStart.TargetPath = $guiExe
                $scStart.WorkingDirectory = $InstallDir
                $scStart.Description = "WinShift — Windows Lifecycle, Backup/Revert, Clone & Resale"
                $scStart.Save()
            }
            Write-Host "Created Desktop and Start Menu shortcuts for WinShift." -ForegroundColor Green
        }
    }

    Write-Host ""
    Write-Host "WinShift $tag installed successfully in: $InstallDir" -ForegroundColor Green
    Write-Host "Launch GUI: $InstallDir\WinShift.Gui.exe" -ForegroundColor Cyan
    Write-Host "Launch CLI: winshift --help" -ForegroundColor Cyan
    Write-Host ""
}
finally {
    if (Test-Path $tempDir) {
        Remove-Item -Path $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

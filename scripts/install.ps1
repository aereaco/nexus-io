# Nexus-IO One-Command Installer (Windows x86_64)
# Verifies SHA-256 checksums against release SHA256SUMS.txt before installation.
param(
    [string]$Version = $(if ($env:NEXUS_VERSION) { $env:NEXUS_VERSION } else { "latest" }),
    [string]$InstallDir = $(if ($env:NEXUS_INSTALL_DIR) { $env:NEXUS_INSTALL_DIR } else { "C:\nexus" }),
    [string]$Repo = $(if ($env:NEXUS_REPO) { $env:NEXUS_REPO } else { "aereaco/aerea-nexus" })
)

$ErrorActionPreference = "Stop"

if ($Version -eq "latest") {
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "nexus-installer" }
    $Tag = $release.tag_name
    if (-not $Tag) {
        throw "Could not resolve latest release tag for $Repo. Pass -Version v0.1.0-beta.1 explicitly."
    }
} else {
    $Tag = $Version
}

$Archive = "nexus-io-$Tag-windows-x86_64.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Tag"
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("nexus-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
    $ArchivePath = Join-Path $TmpDir $Archive
    $SumsPath = Join-Path $TmpDir "SHA256SUMS.txt"

    Write-Host "Downloading $Archive ($Tag)..."
    Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ArchivePath -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath -UseBasicParsing

    Write-Host "Verifying SHA-256 checksum..."
    $ExpectedLine = Get-Content $SumsPath | Where-Object { $_ -match ([regex]::Escape($Archive) + '$') } | Select-Object -First 1
    if (-not $ExpectedLine) {
        throw "Checksum entry for $Archive missing from SHA256SUMS.txt (fail-closed)!"
    }
    $Expected = ($ExpectedLine -split '\s+')[0].ToLowerInvariant()
    $Actual = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Actual -ne $Expected) {
        throw "SHA-256 mismatch! expected=$Expected actual=$Actual"
    }

    Expand-Archive -Path $ArchivePath -DestinationPath $TmpDir -Force
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $ExtractedBin = Join-Path (Join-Path $TmpDir "nexus-io-$Tag-windows-x86_64") "nexus.exe"
    $DestBin = Join-Path $InstallDir "nexus.exe"
    Copy-Item -Path $ExtractedBin -Destination $DestBin -Force

    Write-Host "Installed Nexus-IO ($Tag) to $DestBin"
    & $DestBin --version
} finally {
    Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}

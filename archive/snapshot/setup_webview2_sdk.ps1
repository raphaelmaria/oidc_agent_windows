# Setup WebView2 SDK for OIDC Credential Provider
param(
    [string]$Version = "1.0.2903.40",
    [string]$TargetDir = ""
)

$scriptDir = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($TargetDir)) {
    $TargetDir = Join-Path $scriptDir "WebView2SDK"
}

$headerFile = Join-Path $TargetDir "build\native\include\WebView2.h"
if (Test-Path $headerFile) {
    Write-Host "WebView2 SDK is already present at: $TargetDir" -ForegroundColor Green
    exit 0
}

Write-Host "Downloading Microsoft.Web.WebView2 SDK v$Version..." -ForegroundColor Cyan
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13

if (-not (Test-Path $TargetDir)) {
    New-Item -ItemType Directory -Path $TargetDir -Force | Out-Null
}

$nupkgUrl = "https://www.nuget.org/api/v2/package/Microsoft.Web.WebView2/$Version"
$zipPath = Join-Path $env:TEMP "webview2_$Version.zip"

try {
    Write-Host "Fetching package from NuGet..." -ForegroundColor Gray
    Invoke-WebRequest -Uri $nupkgUrl -OutFile $zipPath -UseBasicParsing
    
    Write-Host "Extracting SDK to $TargetDir..." -ForegroundColor Gray
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::ExtractToDirectory($zipPath, $TargetDir)
    
    if (Test-Path $headerFile) {
        Write-Host "WebView2 SDK setup successfully!" -ForegroundColor Green
    } else {
        Write-Host "WARNING: WebView2.h not found after extraction." -ForegroundColor Yellow
    }
}
catch {
    Write-Host "ERROR: Failed to download or extract WebView2 SDK: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
finally {
    if (Test-Path $zipPath) {
        Remove-Item $zipPath -Force -ErrorAction SilentlyContinue
    }
}

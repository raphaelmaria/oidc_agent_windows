# OIDC Credential Provider - Build Script
param(
    [string]$Configuration = "Debug",
    [string]$Platform = "x64", 
    [switch]$Clean = $false,
    [switch]$BuildInstaller = $false,
    [switch]$AutoInstallDependencies = $false,
    [switch]$IncrementVersion = $false,
    [switch]$TagRelease = $false,
    [switch]$ShowBuildOutput = $false
)

# Compiler messages (pt-BR) come as UTF-8; without this, accents show up as "nÃ£o"
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }

Write-Host "OIDC Credential Provider - Build System" -ForegroundColor Green
Write-Host "================================================" -ForegroundColor Green

# Handle version increment if requested
if ($IncrementVersion) {
    Write-Host "Incrementing build version..." -ForegroundColor Cyan
    $versionScript = Join-Path $PSScriptRoot "version.ps1"
    if (Test-Path $versionScript) {
        & $versionScript -Action increment -Component build
        if ($LASTEXITCODE -ne 0) {
            Write-Host "ERROR Version increment failed!" -ForegroundColor Red
            exit 1
        }
    } else {
        Write-Host "WARNING version.ps1 not found, skipping version increment" -ForegroundColor Yellow
    }
    Write-Host ""
}

# Handle git tagging if requested
if ($TagRelease) {
    Write-Host "Creating git release tag..." -ForegroundColor Cyan
    $versionScript = Join-Path $PSScriptRoot "version.ps1"
    if (Test-Path $versionScript) {
        & $versionScript -Action tag
        if ($LASTEXITCODE -eq 0) {
            Write-Host "Release tagged successfully!" -ForegroundColor Green
        } else {
            Write-Host "WARNING Release tagging failed" -ForegroundColor Yellow
        }
    } else {
        Write-Host "WARNING version.ps1 not found, skipping release tagging" -ForegroundColor Yellow
    }
    Write-Host ""
}

# Check for project configuration file
$vsconfigPath = Join-Path $PSScriptRoot "OIDCCredentialProvider.vsconfig"
if (Test-Path $vsconfigPath) {
    Write-Host "✓ Project configuration file found: OIDCCredentialProvider.vsconfig" -ForegroundColor Green
    Write-Host "  This file will be used for automatic VS Build Tools installation" -ForegroundColor Gray
} else {
    Write-Host "⚠ Project configuration file missing: OIDCCredentialProvider.vsconfig" -ForegroundColor Yellow
    Write-Host "  Default components will be used for VS Build Tools installation" -ForegroundColor Gray
}
Write-Host ""

# Function to check .NET SDK
function Test-DotNetSDK {
    Write-Host "Checking .NET SDK..." -ForegroundColor Cyan
    
    try {
        # Check if dotnet command exists and is functional
        $dotnetVersion = & dotnet --version 2>$null
        if ($LASTEXITCODE -eq 0 -and ![string]::IsNullOrWhiteSpace($dotnetVersion)) {
            Write-Host "OK .NET SDK found: v$dotnetVersion" -ForegroundColor Green
            
            # Additional verification - check if we can run dotnet commands
            $sdkList = & dotnet --list-sdks 2>$null
            if ($LASTEXITCODE -eq 0) {
                return $true
            }
        }
    }
    catch {
        # dotnet command failed
    }
    
    # Try alternative paths where .NET might be installed
    $dotnetPaths = @(
        "$env:ProgramFiles\dotnet\dotnet.exe",
        "$env:ProgramFiles(x86)\dotnet\dotnet.exe",
        "$env:USERPROFILE\.dotnet\dotnet.exe"
    )
    
    foreach ($path in $dotnetPaths) {
        if (Test-Path $path) {
            try {
                $version = & $path --version 2>$null
                if ($LASTEXITCODE -eq 0 -and ![string]::IsNullOrWhiteSpace($version)) {
                    Write-Host "OK .NET SDK found at: $path (v$version)" -ForegroundColor Green
                    # Add to PATH if not already there
                    $dotnetDir = Split-Path $path -Parent
                    if ($env:PATH -notlike "*$dotnetDir*") {
                        $env:PATH = "$env:PATH;$dotnetDir"
                    }
                    return $true
                }
            }
            catch {
                # This path didn't work
            }
        }
    }
    
    Write-Host "WARNING .NET SDK not found" -ForegroundColor Yellow
    Write-Host "  Install from: https://dotnet.microsoft.com/download" -ForegroundColor Gray
    Write-Host "  Or use Chocolatey: choco install dotnet-sdk" -ForegroundColor Gray
    return $false
}

# Function to check WiX Toolset
function Test-WixToolset {
    Write-Host "Checking WiX Toolset..." -ForegroundColor Cyan
    
    # First check if .NET SDK is available (required for modern WiX)
    $dotnetAvailable = $false
    try {
        $dotnetVersion = & dotnet --version 2>$null
        if ($LASTEXITCODE -eq 0) {
            $dotnetAvailable = $true
        }
    }
    catch {
        # dotnet not available
    }
    
    # Modern WiX (v4+) uses .NET SDK and dotnet build
    if ($dotnetAvailable) {
        try {
            $wixCheck = & dotnet wix --version 2>$null
            if ($LASTEXITCODE -eq 0 -and ![string]::IsNullOrWhiteSpace($wixCheck)) {
                Write-Host "OK WiX .NET tool found: $wixCheck" -ForegroundColor Green
                return $true
            }
        }
        catch {
            # WiX .NET tool not found
        }
        
        # Check if WiX is available via dotnet tool list
        try {
            $toolList = & dotnet tool list --global 2>$null
            if ($LASTEXITCODE -eq 0 -and $toolList -like "*wix*") {
                Write-Host "OK WiX .NET tool found in global tools" -ForegroundColor Green
                return $true
            }
        }
        catch {
            # Tool list failed
        }
    }
    
    # Legacy WiX Toolset locations
    $WixPaths = @(
        "${env:WIX}bin\candle.exe",
        "${env:ProgramFiles(x86)}\WiX Toolset v3.11\bin\candle.exe",
        "${env:ProgramFiles}\WiX Toolset v3.11\bin\candle.exe",
        "${env:ProgramFiles(x86)}\WiX Toolset v3.14\bin\candle.exe",
        "${env:ProgramFiles}\WiX Toolset v3.14\bin\candle.exe",
        "${env:ProgramFiles(x86)}\WiX Toolset v4.0\bin\candle.exe",
        "${env:ProgramFiles}\WiX Toolset v4.0\bin\candle.exe"
    )
    
    foreach ($path in $WixPaths) {
        if (Test-Path $path) {
            Write-Host "OK WiX Toolset found: $path" -ForegroundColor Green
            return $true
        }
    }
    
    Write-Host "WARNING WiX Toolset not found" -ForegroundColor Yellow
    if ($dotnetAvailable) {
        Write-Host "  Install .NET WiX: dotnet tool install --global wix" -ForegroundColor Gray
    } else {
        Write-Host "  Install .NET SDK first, then: dotnet tool install --global wix" -ForegroundColor Gray
    }
    Write-Host "  Or legacy WiX from: https://wixtoolset.org/" -ForegroundColor Gray
    return $false
}

# Function to install .NET SDK automatically
function Install-DotNetSDK {
    Write-Host "Installing .NET SDK..." -ForegroundColor Yellow
    
    try {
        # Check if Chocolatey is available
        $chocoAvailable = Get-Command choco -ErrorAction SilentlyContinue
        if ($chocoAvailable) {
            Write-Host "Installing .NET SDK via Chocolatey..." -ForegroundColor Cyan
            & choco install dotnet-8.0-sdk -y
            
            if ($LASTEXITCODE -eq 0) {
                Write-Host "✓ .NET SDK installed successfully via Chocolatey!" -ForegroundColor Green
                # Refresh environment variables
                $env:PATH = [System.Environment]::GetEnvironmentVariable("PATH", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("PATH", "User")
                
                # Wait a moment and verify
                Start-Sleep -Seconds 3
                if (Test-DotNetSDK) {
                    return $true
                } else {
                    Write-Host "❌ Chocolatey installation verification failed, trying manual install..." -ForegroundColor Yellow
                }
            } else {
                Write-Host "❌ Chocolatey installation failed, trying manual install..." -ForegroundColor Yellow
            }
        }
        
        # Fall back to official .NET install script
        Write-Host "Downloading .NET SDK installer script..." -ForegroundColor Cyan
        
        # Use the official .NET install script
        $installScript = "$env:TEMP\dotnet-install.ps1"
        Invoke-WebRequest -Uri "https://dot.net/v1/dotnet-install.ps1" -OutFile $installScript -UseBasicParsing
        
        # Install .NET SDK 8.0 to the standard location
        Write-Host "Running .NET SDK installer..." -ForegroundColor Cyan
        $dotnetInstallDir = "$env:ProgramFiles\dotnet"
        
        & powershell.exe -ExecutionPolicy Bypass -File $installScript -Channel 8.0 -InstallDir $dotnetInstallDir -NoPath
        
        # Manually add to system PATH
        $currentPath = [Environment]::GetEnvironmentVariable("Path", "Machine")
        if ($currentPath -notlike "*$dotnetInstallDir*") {
            Write-Host "Adding .NET SDK to system PATH..." -ForegroundColor Cyan
            [Environment]::SetEnvironmentVariable("Path", "$currentPath;$dotnetInstallDir", "Machine")
        }
        
        # Update current session PATH
        $env:PATH = [System.Environment]::GetEnvironmentVariable("PATH", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("PATH", "User")
        
        # Clean up
        Remove-Item $installScript -ErrorAction SilentlyContinue
        
        # Wait for installation to complete and verify
        Write-Host "Verifying .NET SDK installation..." -ForegroundColor Cyan
        Start-Sleep -Seconds 5
        
        # Try multiple verification attempts
        for ($i = 1; $i -le 3; $i++) {
            if (Test-DotNetSDK) {
                Write-Host "✓ .NET SDK installed and verified successfully!" -ForegroundColor Green
                return $true
            }
            Write-Host "Verification attempt $i failed, retrying..." -ForegroundColor Yellow
            Start-Sleep -Seconds 2
        }
        
        Write-Host "❌ .NET SDK installation verification failed after multiple attempts" -ForegroundColor Red
        return $false
    }
    catch {
        Write-Host "❌ .NET SDK installation failed: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "Please install manually from: https://dotnet.microsoft.com/download" -ForegroundColor Yellow
        return $false
    }
}

# Function to install WiX Toolset automatically
function Install-WixToolset {
    Write-Host "Installing WiX Toolset..." -ForegroundColor Yellow
    
    # First ensure .NET SDK is available
    if (-not (Test-DotNetSDK)) {
        Write-Host "Installing .NET SDK first (required for WiX)..." -ForegroundColor Cyan
        if (-not (Install-DotNetSDK)) {
            Write-Host "❌ Cannot install WiX without .NET SDK" -ForegroundColor Red
            return $false
        }
        
        # Give .NET SDK a moment to be available
        Write-Host "Waiting for .NET SDK to be available..." -ForegroundColor Cyan
        Start-Sleep -Seconds 3
        
        # Verify .NET SDK is working before proceeding
        if (-not (Test-DotNetSDK)) {
            Write-Host "❌ .NET SDK still not available after installation" -ForegroundColor Red
            return $false
        }
    }
    
    try {
        Write-Host "Installing WiX as .NET global tool..." -ForegroundColor Cyan
        
        # First try to install the latest stable version
        $wixInstall = & dotnet tool install --global wix 2>&1
        
        if ($LASTEXITCODE -eq 0) {
            Write-Host "✓ WiX .NET tool installed successfully!" -ForegroundColor Green
            
            # Verify installation
            Start-Sleep -Seconds 2
            if (Test-WixToolset) {
                return $true
            } else {
                Write-Host "❌ WiX installation verification failed" -ForegroundColor Red
                return $false
            }
        } else {
            # Check if it's already installed
            if ($wixInstall -like "*already installed*" -or $wixInstall -like "*Tool 'wix' is already installed*") {
                Write-Host "✓ WiX .NET tool already installed" -ForegroundColor Green
                return $true
            }
            
            Write-Host "❌ WiX installation failed: $wixInstall" -ForegroundColor Red
            return $false
        }
    }
    catch {
        Write-Host "❌ WiX installation failed: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "Please install manually: dotnet tool install --global wix" -ForegroundColor Yellow
        return $false
    }
}

# Function to install Chocolatey if not present
function Install-Chocolatey {
    Write-Host "Installing Chocolatey package manager..." -ForegroundColor Yellow
    
    try {
        # Check if already installed
        $chocoAvailable = Get-Command choco -ErrorAction SilentlyContinue
        if ($chocoAvailable) {
            Write-Host "✓ Chocolatey already installed" -ForegroundColor Green
            return $true
        }
        
        # Install Chocolatey
        Write-Host "Downloading and installing Chocolatey..." -ForegroundColor Cyan
        Set-ExecutionPolicy Bypass -Scope Process -Force
        [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor 3072
        Invoke-Expression ((New-Object System.Net.WebClient).DownloadString('https://community.chocolatey.org/install.ps1'))
        
        # Refresh environment variables
        $env:PATH = [System.Environment]::GetEnvironmentVariable("PATH", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("PATH", "User")
        
        # Verify installation
        $chocoAvailable = Get-Command choco -ErrorAction SilentlyContinue
        if ($chocoAvailable) {
            Write-Host "✓ Chocolatey installed successfully!" -ForegroundColor Green
            return $true
        } else {
            Write-Host "❌ Chocolatey installation verification failed" -ForegroundColor Red
            return $false
        }
    }
    catch {
        Write-Host "❌ Chocolatey installation failed: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "Please install manually from: https://chocolatey.org/install" -ForegroundColor Yellow
        return $false
    }
}

# Function to install Visual Studio Build Tools automatically
function Install-VisualStudioBuildTools {
    Write-Host "Installing Visual Studio Build Tools..." -ForegroundColor Yellow
    
    try {
        # Check for vsconfig file in project directory
        $vsconfigPath = Join-Path $PSScriptRoot "OIDCCredentialProvider.vsconfig"
        $useVsconfig = Test-Path $vsconfigPath
        
        if ($useVsconfig) {
            Write-Host "✓ Found OIDCCredentialProvider.vsconfig - using project-specific configuration" -ForegroundColor Green
        } else {
            Write-Host "⚠ OIDCCredentialProvider.vsconfig not found - using default components" -ForegroundColor Yellow
        }
        
        # Check if Chocolatey is available first (but prefer direct download for better control)
        $chocoAvailable = Get-Command choco -ErrorAction SilentlyContinue
        if ($chocoAvailable -and -not $useVsconfig) {
            Write-Host "Installing Visual Studio Build Tools via Chocolatey..." -ForegroundColor Cyan
            & choco install visualstudio2022buildtools --package-parameters "--add Microsoft.VisualStudio.Workload.VCTools --includeRecommended" -y
            
            if ($LASTEXITCODE -eq 0) {
                Write-Host "✓ Visual Studio Build Tools installed successfully via Chocolatey!" -ForegroundColor Green
                return $true
            } else {
                Write-Host "❌ Chocolatey installation failed, trying direct download..." -ForegroundColor Yellow
            }
        }
        
        # Direct download from Microsoft (preferred method)
        Write-Host "Downloading Visual Studio Build Tools installer..." -ForegroundColor Cyan
        $installerUrl = "https://aka.ms/vs/17/release/vs_BuildTools.exe"
        $installerPath = "$env:TEMP\vs_BuildTools.exe"
        
        # Download installer with progress indication
        Write-Host "Downloading from: $installerUrl" -ForegroundColor Gray
        try {
            Invoke-WebRequest -Uri $installerUrl -OutFile $installerPath -UseBasicParsing
            Write-Host "✓ Download completed: $installerPath" -ForegroundColor Green
        }
        catch {
            Write-Host "❌ Download failed: $($_.Exception.Message)" -ForegroundColor Red
            throw "Failed to download VS Build Tools installer"
        }
        
        # Verify download
        if (-not (Test-Path $installerPath) -or (Get-Item $installerPath).Length -lt 1MB) {
            throw "Downloaded installer appears to be invalid or corrupted"
        }
        
        # Install with project-specific vsconfig or default workload
        Write-Host "Running Visual Studio Build Tools installer..." -ForegroundColor Cyan
        Write-Host "This may take several minutes..." -ForegroundColor Gray
        
        if ($useVsconfig) {
            Write-Host "Using configuration file: $vsconfigPath" -ForegroundColor Cyan
            $installArgs = @(
                "--quiet",
                "--wait",
                "--config", $vsconfigPath
            )
        } else {
            Write-Host "Using default C++ build tools configuration" -ForegroundColor Cyan
            $installArgs = @(
                "--quiet",
                "--wait", 
                "--add", "Microsoft.VisualStudio.Workload.VCTools",
                "--add", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                "--add", "Microsoft.VisualStudio.Component.Windows11SDK.26100",
                "--add", "Microsoft.VisualStudio.Component.Windows11SDK.22621",
                "--add", "Microsoft.VisualStudio.Component.VC.Llvm.ClangToolset",
                "--add", "Microsoft.VisualStudio.Component.VC.Llvm.Clang",
                "--add", "Microsoft.Component.MSBuild",
                "--add", "Microsoft.Net.Component.4.8.SDK"
            )
        }
        
        Write-Host "Installation command line:" -ForegroundColor Gray
        Write-Host "  $installerPath $($installArgs -join ' ')" -ForegroundColor Gray
        
        $process = Start-Process -FilePath $installerPath -ArgumentList $installArgs -Wait -PassThru
        
        # Clean up installer
        Remove-Item $installerPath -ErrorAction SilentlyContinue
        
        # Check exit codes
        if ($process.ExitCode -eq 0) {
            Write-Host "✓ Visual Studio Build Tools installed successfully!" -ForegroundColor Green
            return $true
        } elseif ($process.ExitCode -eq 3010) {
            Write-Host "✓ Visual Studio Build Tools installed successfully!" -ForegroundColor Green
            Write-Host "⚠ A system restart is required to complete the installation" -ForegroundColor Yellow
            return $true
        } else {
            Write-Host "❌ Visual Studio Build Tools installation failed with exit code: $($process.ExitCode)" -ForegroundColor Red
            
            # Provide helpful guidance for common exit codes
            switch ($process.ExitCode) {
                -1073720687 { Write-Host "  This usually indicates a reboot is required from a previous installation" -ForegroundColor Yellow }
                -2147205120 { Write-Host "  Installation was cancelled or blocked by policy" -ForegroundColor Yellow }
                5 { Write-Host "  Access denied - ensure running as Administrator" -ForegroundColor Yellow }
                default { Write-Host "  Check Windows Event Log for more details" -ForegroundColor Yellow }
            }
            return $false
        }
    }
    catch {
        Write-Host "❌ Visual Studio Build Tools installation failed: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "Please install manually from: https://visualstudio.microsoft.com/downloads/#build-tools-for-visual-studio-2022" -ForegroundColor Yellow
        if ($useVsconfig) {
            Write-Host "Use the provided vsconfig file: --config `"$vsconfigPath`"" -ForegroundColor Yellow
        }
        return $false
    }
}

# Function to find MSBuild executable
function Find-MSBuild {
    param($VsDevCmdPath)
    
    if (-not $VsDevCmdPath) {
        return $null
    }
    
    # Extract the VS installation directory from VsDevCmd path
    # VsDevCmd is typically at: ...\Visual Studio\2022\{Edition}\Common7\Tools\VsDevCmd.bat
    $vsInstallDir = Split-Path (Split-Path (Split-Path $VsDevCmdPath -Parent) -Parent) -Parent
    
    # Try to find MSBuild in the standard location
    $msbuildPath = Join-Path $vsInstallDir "MSBuild\Current\Bin\MSBuild.exe"
    
    if (Test-Path $msbuildPath) {
        Write-Host "✓ MSBuild found: $msbuildPath" -ForegroundColor Green
        return $msbuildPath
    }
    
    # Fallback: search for MSBuild in common locations
    $msbuildPaths = @(
        "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe",
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe",
        "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2022\Enterprise\MSBuild\Current\Bin\MSBuild.exe",
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\Enterprise\MSBuild\Current\Bin\MSBuild.exe",
        "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2022\Professional\MSBuild\Current\Bin\MSBuild.exe",
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\Professional\MSBuild\Current\Bin\MSBuild.exe",
        "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe",
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe"
    )
    
    foreach ($path in $msbuildPaths) {
        if (Test-Path $path) {
            Write-Host "✓ MSBuild found: $path" -ForegroundColor Green
            return $path
        }
    }
    
    Write-Host "❌ MSBuild not found!" -ForegroundColor Red
    return $null
}

# Function to verify Visual Studio installation has required components
function Test-VisualStudioComponents {
    param($VsDevCmd)
    Write-Host "Verifying Visual Studio components..." -ForegroundColor Cyan

    if (-not $VsDevCmd) {
        return $false
    }
    
    # Test for required tools
    $requiredTools = @{
        "MSBuild" = @(
            "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe",
            "${env:ProgramFiles}\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe",
            "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2022\*\MSBuild\Current\Bin\MSBuild.exe",
            "${env:ProgramFiles}\Microsoft Visual Studio\2022\*\MSBuild\Current\Bin\MSBuild.exe"
        )
        "MSVC Compiler" = @(
            "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\*\bin\Hostx64\x64\cl.exe",
            "${env:ProgramFiles}\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\*\bin\Hostx64\x64\cl.exe",
            "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2022\*\VC\Tools\MSVC\*\bin\Hostx64\x64\cl.exe",
            "${env:ProgramFiles}\Microsoft Visual Studio\2022\*\VC\Tools\MSVC\*\bin\Hostx64\x64\cl.exe"
        )
        "Windows SDK" = @(
            "${env:ProgramFiles(x86)}\Windows Kits\10\Include\*\um\windows.h",
            "${env:ProgramFiles}\Windows Kits\10\Include\*\um\windows.h"
        )
    }
    
    $allComponentsFound = $true
    
    foreach ($tool in $requiredTools.Keys) {
        $found = $false
        foreach ($path in $requiredTools[$tool]) {
            if (Get-ChildItem $path -ErrorAction SilentlyContinue) {
                Write-Host "  ✓ $tool found" -ForegroundColor Green
                $found = $true
                break
            }
        }
        if (-not $found) {
            Write-Host "  ✗ $tool not found" -ForegroundColor Red
            $allComponentsFound = $false
        }
    }
    
    if ($allComponentsFound) {
        Write-Host "OK All required Visual Studio components are available" -ForegroundColor Green
    } else {
        Write-Host "WARNING Some Visual Studio components are missing" -ForegroundColor Yellow
        Write-Host "  Consider reinstalling with the OIDCCredentialProvider.vsconfig file" -ForegroundColor Gray
    }
    
    return $allComponentsFound
}

# Function to find Visual Studio
function Find-VisualStudio {
    Write-Host "Checking for Visual Studio Build Tools..." -ForegroundColor Cyan
    
    # Common installation paths for VS 2022
    $VsPaths = @(
        "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2022\BuildTools\Common7\Tools\VsDevCmd.bat",
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\BuildTools\Common7\Tools\VsDevCmd.bat",
        "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2022\Enterprise\Common7\Tools\VsDevCmd.bat",
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\Enterprise\Common7\Tools\VsDevCmd.bat",
        "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2022\Professional\Common7\Tools\VsDevCmd.bat",
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\Professional\Common7\Tools\VsDevCmd.bat",
        "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2022\Community\Common7\Tools\VsDevCmd.bat",
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\Community\Common7\Tools\VsDevCmd.bat",
        "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2022\Preview\Common7\Tools\VsDevCmd.bat",
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\Preview\Common7\Tools\VsDevCmd.bat"
    )
    
    foreach ($path in $VsPaths) {
        if (Test-Path $path) {
            # ...\2022\{Edition}\Common7\Tools\VsDevCmd.bat
            $edition = Split-Path (Split-Path (Split-Path (Split-Path $path -Parent) -Parent) -Parent) -Leaf
            Write-Host "OK Visual Studio Build Tools found ($edition edition)" -ForegroundColor Green
            Write-Host "   Location: $path" -ForegroundColor Gray
            return $path
        }
    }
    
    # Additional check for MSBuild directly
    $msbuildPaths = @(
        "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe",
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe",
        "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2022\Enterprise\MSBuild\Current\Bin\MSBuild.exe",
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\Enterprise\MSBuild\Current\Bin\MSBuild.exe",
        "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2022\Professional\MSBuild\Current\Bin\MSBuild.exe",
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\Professional\MSBuild\Current\Bin\MSBuild.exe",
        "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe",
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe"
    )
    
    foreach ($path in $msbuildPaths) {
        if (Test-Path $path) {
            $edition = Split-Path (Split-Path (Split-Path (Split-Path $path -Parent) -Parent) -Parent) -Leaf
            Write-Host "OK MSBuild found ($edition edition)" -ForegroundColor Green
            Write-Host "   Location: $path" -ForegroundColor Gray
            # Return the corresponding VsDevCmd.bat path
            $vsDevCmd = Join-Path (Split-Path (Split-Path (Split-Path $path -Parent) -Parent) -Parent) "Common7\Tools\VsDevCmd.bat"
            if (Test-Path $vsDevCmd) {
                return $vsDevCmd
            }
        }
    }
    
    Write-Host "ERROR Visual Studio Build Tools not found!" -ForegroundColor Red
    Write-Host "  Searched locations:" -ForegroundColor Gray
    foreach ($path in $VsPaths) {
        Write-Host "    - $path" -ForegroundColor Gray
    }
    return $null
}

# Plain-language explanation for common compiler / linker / MSBuild codes
$script:BuildHints = @{
    "C1083"   = "Header file not found. Check the #include name and the project's include directories."
    "C1189"   = "A header raised #error because a required macro is not defined."
    "C2065"   = "Undeclared identifier. Missing #include or declaration, or a typo."
    "C2181"   = "'else' without matching 'if'. Check braces { } and stray ';' just above this line."
    "C2362"   = "A 'goto' jumps over a variable initialization. Declare the variable before the first 'goto' (or put it inside its own { } block)."
    "C2653"   = "Class/namespace unknown at this point. Add the #include of the header that declares it (or check the name)."
    "C2660"   = "Function called with the wrong number of arguments. Compare the call with its declaration in the header."
    "C3536"   = "'auto' variable could not get a type. Usually a side effect of the previous error on the same statement - fix that first."
    "C3861"   = "Identifier not found. Missing #include/declaration, or it must be qualified (Class::Method)."
    "C4267"   = "Implicit size_t -> DWORD/int conversion. Harmless for normal sizes; silence with an explicit cast."
    "LNK1104" = "Linker cannot open a file: a .lib is missing, or the output DLL is locked (in use by LogonUI / another process)."
    "LNK2001" = "Unresolved external symbol. Add the missing .lib to the linker inputs or implement the function."
    "LNK2019" = "Unresolved external symbol. Add the missing .lib to the linker inputs or implement the function."
    "MSB8020" = "Required Platform Toolset is not installed. Install it with OIDCCredentialProvider.vsconfig or retarget the project."
    "MSB8036" = "The Windows SDK version set in the project is not installed. Install it or change WindowsTargetPlatformVersion."
}

function Get-BuildHint {
    param($Diagnostic)
    if ($Diagnostic.Code -eq "C1189" -and $Diagnostic.Message -like "*SECURITY_WIN32*") {
        return "Add '#define SECURITY_WIN32' before '#include <sspi.h>' / '<security.h>' in the file being compiled (or add SECURITY_WIN32 to PreprocessorDefinitions in the .vcxproj)."
    }
    return $script:BuildHints[$Diagnostic.Code]
}

function Get-FriendlyPath {
    param([string]$Path)
    if ($Path -and $Path.StartsWith($PSScriptRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
        return $Path.Substring($PSScriptRoot.Length).TrimStart('\')
    }
    return $Path
}

# Parse an MSBuild file log into distinct error/warning entries
function Get-BuildDiagnostics {
    param([string]$LogPath)

    $diagPattern = '^\s*(?<file>.*?)(\((?<line>\d+)(,(?<col>\d+))?\))?\s*:\s*(?<sev>fatal error|error|warning)\s+(?<code>[A-Za-z]+\d+)\s*:\s*(?<msg>.*?)(\s+\[[^\]]*\])?\s*$'
    $sourcePattern = "\((?:compilando o arquivo fonte|compiling source file) '(?<src>[^']+)'\)"

    $diagnostics = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    $last = $null

    if (-not (Test-Path $LogPath)) { return ,$diagnostics }

    foreach ($logLine in (Get-Content -LiteralPath $LogPath -Encoding UTF8)) {
        if ($logLine -match $sourcePattern) {
            if ($last -and -not $last.Source) { $last.Source = $Matches.src.TrimStart('/', '\') }
            continue
        }
        if ($logLine -match $diagPattern) {
            $key = "$($Matches.file)|$($Matches.line)|$($Matches.code)|$($Matches.msg)"
            if ($seen.ContainsKey($key)) {
                $last = $seen[$key]
                continue
            }
            $last = [pscustomobject]@{
                File     = $Matches.file.Trim()
                Line     = $Matches.line
                Column   = $Matches.col
                Severity = $(if ($Matches.sev -eq "warning") { "warning" } else { "error" })
                Code     = $Matches.code
                Message  = $Matches.msg
                Source   = $null
            }
            $seen[$key] = $last
            $diagnostics.Add($last)
        }
    }
    return ,$diagnostics
}

function Show-BuildReport {
    param($Diagnostics, [string]$Label, [bool]$Succeeded, [string]$LogPath)

    $errors = @($Diagnostics | Where-Object { $_.Severity -eq "error" })
    $warnings = @($Diagnostics | Where-Object { $_.Severity -eq "warning" })

    Write-Host ""
    if ($Succeeded) {
        Write-Host "OK $Label compiled ($($warnings.Count) warning(s))" -ForegroundColor Green
    } else {
        Write-Host "ERROR $Label did not compile: $($errors.Count) error(s), $($warnings.Count) warning(s)" -ForegroundColor Red
    }

    if ($errors.Count -gt 0) {
        Write-Host ""
        Write-Host "What needs to be fixed (grouped by file, in line order):" -ForegroundColor Red
        $hintShown = @{}
        $n = 0
        foreach ($group in ($errors | Group-Object File)) {
            Write-Host ""
            Write-Host "  $(Get-FriendlyPath $group.Name)" -ForegroundColor White
            foreach ($d in ($group.Group | Sort-Object { [int]("0" + $_.Line) }, { [int]("0" + $_.Column) })) {
                $n++
                $where = if ($d.Line) { "line $($d.Line)" } else { "" }
                Write-Host ("    {0,2}. {1,-9} {2,-8} {3}" -f $n, $where, $d.Code, $d.Message) -ForegroundColor Red
                if ($d.Source -and -not $d.File.EndsWith($d.Source.Replace('/', '\'), [System.StringComparison]::OrdinalIgnoreCase)) {
                    Write-Host "        (while compiling $($d.Source))" -ForegroundColor Gray
                }
                $hint = Get-BuildHint $d
                if ($hint -and -not $hintShown.ContainsKey($d.Code)) {
                    Write-Host "        -> $hint" -ForegroundColor Yellow
                    $hintShown[$d.Code] = $true
                }
            }
        }
    } elseif (-not $Succeeded) {
        Write-Host "  MSBuild failed but no compiler errors were recognized - check the full log." -ForegroundColor Yellow
    }

    if ($warnings.Count -gt 0) {
        Write-Host ""
        Write-Host "Warnings (do not block the build):" -ForegroundColor Yellow
        foreach ($group in ($warnings | Group-Object Code)) {
            $hint = Get-BuildHint $group.Group[0]
            $text = if ($hint) { $hint } else { $group.Group[0].Message }
            Write-Host "  $($group.Name) x$($group.Count): $text" -ForegroundColor Yellow
            $places = ($group.Group | ForEach-Object { "$(Split-Path $_.File -Leaf):$($_.Line)" }) -join ", "
            Write-Host "     $places" -ForegroundColor Gray
        }
    }

    Write-Host ""
    Write-Host "Full log: $(Get-FriendlyPath $LogPath)" -ForegroundColor Gray
}

# Build one project with MSBuild, write the full log to build\logs and print a readable summary
function Invoke-ProjectBuild {
    param(
        [string]$Project,
        [string]$Label,
        [string]$LogName,
        [string]$TargetPlatform = $Platform
    )

    $logDir = Join-Path $PSScriptRoot "build\logs"
    New-Item -ItemType Directory -Force -Path $logDir | Out-Null
    $logPath = Join-Path $logDir "$LogName.log"

    $msbuildArgs = @(
        $Project,
        "/p:Configuration=$Configuration",
        "/p:Platform=$TargetPlatform",
        "/v:minimal",
        "/nologo",
        "/fl",
        "/flp:LogFile=$logPath;Verbosity=minimal;Encoding=UTF-8"
    )
    if (-not $ShowBuildOutput) {
        $msbuildArgs += "/noconsolelogger"
    }

    Write-Host "Compiling $Project ($Configuration|$TargetPlatform)... (use -ShowBuildOutput to see raw MSBuild output)" -ForegroundColor Gray
    & $MSBuildPath @msbuildArgs | Out-Host
    $succeeded = ($LASTEXITCODE -eq 0)

    $diagnostics = Get-BuildDiagnostics $logPath
    Show-BuildReport -Diagnostics $diagnostics -Label $Label -Succeeded $succeeded -LogPath $logPath
    return $succeeded
}

# Change to script directory
Set-Location $PSScriptRoot

# Check dependencies
Write-Host "Checking build dependencies..." -ForegroundColor Cyan

$dependenciesPassed = $true
$todo = New-Object System.Collections.Generic.List[string]

# Find Visual Studio
$VsDevCmd = Find-VisualStudio
if (-not $VsDevCmd) {
    if ($AutoInstallDependencies) {
        Write-Host "Attempting to install Visual Studio Build Tools automatically..." -ForegroundColor Yellow
        $vsInstalled = Install-VisualStudioBuildTools
        if ($vsInstalled) {
            # Re-check for Visual Studio after installation
            $VsDevCmd = Find-VisualStudio
            if ($VsDevCmd) {
                # Verify components are properly installed
                Test-VisualStudioComponents $VsDevCmd | Out-Null
            } else {
                Write-Host "ERROR Failed to detect Visual Studio after installation!" -ForegroundColor Red
                Write-Host "A system restart may be required." -ForegroundColor Yellow
                $todo.Add("Restart Windows to finish the Visual Studio Build Tools installation, then run the build again")
                $dependenciesPassed = $false
            }
        } else {
            Write-Host "ERROR Failed to install Visual Studio Build Tools automatically!" -ForegroundColor Red
            $todo.Add("Install Visual Studio Build Tools 2022 manually: https://aka.ms/vs/17/release/vs_BuildTools.exe (use --config OIDCCredentialProvider.vsconfig)")
            $dependenciesPassed = $false
        }
    } else {
        Write-Host "ERROR Visual Studio Build Tools required!" -ForegroundColor Red
        Write-Host "  Run with -AutoInstallDependencies to install automatically" -ForegroundColor Gray
        Write-Host "  Or install manually from: https://aka.ms/vs/17/release/vs_BuildTools.exe" -ForegroundColor Gray
        $vsconfigPath = Join-Path $PSScriptRoot "OIDCCredentialProvider.vsconfig"
        if (Test-Path $vsconfigPath) {
            Write-Host "  Use project configuration: --config `"$vsconfigPath`"" -ForegroundColor Gray
        }
        $todo.Add("Install Visual Studio Build Tools 2022 (C++ workload + Windows SDK)")
        $dependenciesPassed = $false
    }
} else {
    # VS found, but verify components
    Test-VisualStudioComponents $VsDevCmd | Out-Null
}

# Check .NET SDK (required for WiX)
$dotnetAvailable = Test-DotNetSDK
if ($BuildInstaller -and -not $dotnetAvailable) {
    if ($AutoInstallDependencies) {
        Write-Host "Attempting to install .NET SDK automatically..." -ForegroundColor Yellow
        $dotnetAvailable = Install-DotNetSDK
        if (-not $dotnetAvailable) {
            Write-Host "ERROR Failed to install .NET SDK automatically!" -ForegroundColor Red
            $todo.Add("Install the .NET SDK manually: https://dotnet.microsoft.com/download")
            $dependenciesPassed = $false
        }
    } else {
        Write-Host "ERROR .NET SDK is required for WiX installer builds!" -ForegroundColor Red
        Write-Host "  Run with -AutoInstallDependencies to install automatically" -ForegroundColor Gray
        Write-Host "  Or install manually from: https://dotnet.microsoft.com/download" -ForegroundColor Gray
        $todo.Add("Install the .NET SDK (needed for the installer): https://dotnet.microsoft.com/download")
        $dependenciesPassed = $false
    }
}

# Check WiX Toolset if installer build requested
$wixAvailable = Test-WixToolset
if ($BuildInstaller -and -not $wixAvailable) {
    if ($AutoInstallDependencies) {
        Write-Host "Attempting to install WiX Toolset automatically..." -ForegroundColor Yellow
        $wixAvailable = Install-WixToolset
        if (-not $wixAvailable) {
            Write-Host "ERROR Failed to install WiX Toolset automatically!" -ForegroundColor Red
            $todo.Add("Install WiX manually: dotnet tool install --global wix")
            $dependenciesPassed = $false
        }
    } else {
        Write-Host "ERROR WiX Toolset required for installer builds!" -ForegroundColor Red
        Write-Host "  Run with -AutoInstallDependencies to install automatically" -ForegroundColor Gray
        Write-Host "  Or install manually: dotnet tool install --global wix" -ForegroundColor Gray
        $todo.Add("Install WiX (needed for the installer): dotnet tool install --global wix")
        $dependenciesPassed = $false
    }
}

if (-not $dependenciesPassed) {
    Write-Host ""
    Write-Host "ERROR Some dependencies are missing! What you need to do:" -ForegroundColor Red
    $i = 0
    foreach ($item in $todo) {
        $i++
        Write-Host "  $i. $item" -ForegroundColor Yellow
    }
    if (-not $AutoInstallDependencies) {
        Write-Host "  Tip: .\build.ps1 -AutoInstallDependencies installs them automatically (run as Administrator)." -ForegroundColor Gray
    }
    exit 1
}

Write-Host "OK All dependencies verified!" -ForegroundColor Green

# Clean if requested
if ($Clean) {
    Write-Host "Cleaning previous builds..." -ForegroundColor Cyan
    if (Test-Path "build") { Remove-Item "build" -Recurse -Force }
    if (Test-Path "x64") { Remove-Item "x64" -Recurse -Force }
    Write-Host "OK Clean completed" -ForegroundColor Green
}

# Build the project
Write-Host ""
Write-Host "Building OIDC Credential Provider..." -ForegroundColor Cyan

if (-not $VsDevCmd) {
    Write-Host "ERROR Cannot build without Visual Studio" -ForegroundColor Red
    exit 1
}

# Find MSBuild executable
$MSBuildPath = Find-MSBuild $VsDevCmd
if (-not $MSBuildPath) {
    Write-Host "ERROR MSBuild not found!" -ForegroundColor Red
    exit 1
}

$mainBuildOk = Invoke-ProjectBuild -Project "OIDCCredentialProvider.vcxproj" -Label "Credential Provider" -LogName "credential-provider"
if (-not $mainBuildOk) {
    Write-Host ""
    Write-Host "Next steps:" -ForegroundColor Cyan
    Write-Host "  1. Fix the errors listed above, starting with the first one in each file" -ForegroundColor White
    Write-Host "     (later errors on the same statement are often just side effects)." -ForegroundColor Gray
    Write-Host "  2. Run .\build.ps1 again." -ForegroundColor White
    exit 1
}

# Build the OIDC Agent (Windows service that revokes the 24h admin grant and syncs with Keycloak)
Write-Host ""
Write-Host "Building OIDC Agent..." -ForegroundColor Cyan
$agentOk = Invoke-ProjectBuild -Project "OIDCAgent.vcxproj" -Label "OIDC Agent" -LogName "oidc-agent"
if (-not $agentOk) {
    Write-Host "ERROR The OIDC Agent is required: without it the admin grant is never revoked." -ForegroundColor Red
    exit 1
}

# Build Test Application
Write-Host ""
Write-Host "Building Test Application..." -ForegroundColor Cyan

# Ensure WebView2 SDK is present for Test Application
$webview2Header = Join-Path $PSScriptRoot "WebView2SDK\build\native\include\WebView2.h"
if (-not (Test-Path $webview2Header)) {
    Write-Host "Setting up WebView2 SDK..." -ForegroundColor Cyan
    $setupScript = Join-Path $PSScriptRoot "setup_webview2_sdk.ps1"
    if (Test-Path $setupScript) {
        & $setupScript
    }
}

$testAppOk = Invoke-ProjectBuild -Project "OIDCCredentialProviderTestApp.vcxproj" -Label "Test Application" -LogName "test-app"
if (-not $testAppOk) {
    Write-Host "NOTE The Test Application is optional - the Credential Provider DLL is still usable." -ForegroundColor Gray
}

# Build installer if requested
if ($BuildInstaller) {
    Write-Host ""
    Write-Host "Building WiX Installer..." -ForegroundColor Magenta
    
    # Verify dependencies
    if (-not (Test-DotNetSDK)) {
        Write-Host "ERROR .NET SDK is required for WiX installer builds!" -ForegroundColor Red
        exit 1
    }
    
    if (-not (Test-WixToolset)) {
        Write-Host "ERROR WiX Toolset required for installer builds!" -ForegroundColor Red
        exit 1
    }
    
    # Product.wxs uses the WiX UI extension; it must match the WiX major/minor/patch version
    $wixVersion = ((& wix --version 2>$null) -split '\+')[0].Trim()
    if ($LASTEXITCODE -ne 0 -or -not $wixVersion) {
        Write-Host "ERROR Could not run 'wix --version'." -ForegroundColor Red
        Write-Host "  If you see WIX7015 (OSMF EULA), either accept it or install WiX 6:" -ForegroundColor Yellow
        Write-Host "  dotnet tool update --global wix --version 6.*" -ForegroundColor Yellow
        exit 1
    }
    $uiExtension = "WixToolset.UI.wixext/$wixVersion"
    $installedExtensions = (& wix extension list --global 2>$null) -join "`n"
    if ($installedExtensions -notmatch [regex]::Escape("WixToolset.UI.wixext $wixVersion")) {
        Write-Host "Installing WiX extension $uiExtension..." -ForegroundColor Cyan
        & wix extension add --global $uiExtension | Out-Host
        if ($LASTEXITCODE -ne 0) {
            Write-Host "ERROR Failed to install $uiExtension (internet access to nuget.org is required)." -ForegroundColor Red
            exit 1
        }
    }
    Write-Host "OK WiX $wixVersion with $uiExtension" -ForegroundColor Green

    # Try MSBuild approach first, fallback to direct WiX if needed
    $installerProject = "OIDCCredentialProviderInstaller.vcxproj"
    $buildSuccess = $false
    
    if (Test-Path $installerProject) {
        Write-Host "Attempting MSBuild approach for installer..." -ForegroundColor Cyan
        $buildSuccess = Invoke-ProjectBuild -Project $installerProject -Label "WiX Installer (MSBuild)" -LogName "installer" -TargetPlatform "x64"
        if (-not $buildSuccess) {
            Write-Host "MSBuild approach failed, trying direct WiX..." -ForegroundColor Yellow
        }
    }
    
    # Fallback to direct WiX build if MSBuild failed
    if (-not $buildSuccess) {
        Write-Host "Using direct WiX build approach..." -ForegroundColor Cyan
        try {
            # Ensure output directory exists
            $installerOutputDir = "x64\$Configuration\OIDC Credential Provider - Installer"
            if (-not (Test-Path $installerOutputDir)) {
                New-Item -ItemType Directory -Path $installerOutputDir -Force | Out-Null
            }
            
            # Build with WiX directly using the root Product.wxs file
            $msiOutputPath = Join-Path $installerOutputDir "OIDCCredentialProvider.msi"
            $wixArgs = @(
                "build",
                "Product.wxs",
                "-arch", "x64",
                "-o", $msiOutputPath,
                "-d", "SourceDir=$PSScriptRoot",
                "-d", "Configuration=$Configuration",
                "-ext", "WixToolset.UI.wixext"
            )
            
            Write-Host "Building installer with command: wix $($wixArgs -join ' ')" -ForegroundColor Gray
            & wix @wixArgs
            
            if ($LASTEXITCODE -eq 0) {
                Write-Host "OK WiX Installer built successfully via direct build!" -ForegroundColor Green
                $buildSuccess = $true
            } else {
                Write-Host "ERROR Direct WiX build failed with exit code $LASTEXITCODE" -ForegroundColor Red
            }
        }
        catch {
            Write-Host "ERROR Direct WiX build failed: $($_.Exception.Message)" -ForegroundColor Red
        }
    }
    
    # Check for the generated MSI file
    if ($buildSuccess) {
        $installerOutputDir = "x64\$Configuration\OIDC Credential Provider - Installer"
        $msiOutputPath = Join-Path $installerOutputDir "OIDCCredentialProvider.msi"
        
        if (Test-Path $msiOutputPath) {
            $msi = Get-Item $msiOutputPath
            $fileSizeMB = [math]::Round($msi.Length / 1MB, 2)
            Write-Host ""
            Write-Host "INSTALLER PACKAGE:" -ForegroundColor Magenta
            Write-Host "   Location: $($msi.FullName)" -ForegroundColor White
            Write-Host "   Size: $fileSizeMB MB" -ForegroundColor White
            Write-Host "   Install: msiexec /i `"$($msi.FullName)`"" -ForegroundColor White
        }
    } else {
        Write-Host "ERROR All installer build methods failed!" -ForegroundColor Red
        $BuildSuccess = $false
    }
}

Write-Host ""
Write-Host "Build Summary" -ForegroundColor Green
Write-Host "=============" -ForegroundColor Green

$credProviderPath = "x64\$Configuration\OIDC Credential Provider\OIDCCredentialProvider.dll"
if (Test-Path $credProviderPath) {
    $dllInfo = Get-Item $credProviderPath
    Write-Host "OK Credential Provider DLL built successfully!" -ForegroundColor Green
    Write-Host "   File: $($dllInfo.FullName)" -ForegroundColor Gray
    Write-Host "   Size: $([math]::Round($dllInfo.Length / 1KB, 2)) KB" -ForegroundColor Gray
    Write-Host "   Modified: $($dllInfo.LastWriteTime)" -ForegroundColor Gray
} else {
    Write-Host "ERROR Credential Provider DLL not found in expected location!" -ForegroundColor Red
    Write-Host "   Expected: $credProviderPath" -ForegroundColor Yellow
}

$testAppPath = "x64\$Configuration\OIDC Credential Provider - Test App\OIDCCredentialProviderTestApp.exe"
if (Test-Path $testAppPath) {
    $testAppInfo = Get-Item $testAppPath
    Write-Host "OK Test Application built successfully!" -ForegroundColor Green
    Write-Host "   File: $($testAppInfo.FullName)" -ForegroundColor Gray
    Write-Host "   Size: $([math]::Round($testAppInfo.Length / 1KB, 2)) KB" -ForegroundColor Gray
    Write-Host "   Modified: $($testAppInfo.LastWriteTime)" -ForegroundColor Gray
} else {
    Write-Host "NOTE Test Application not found (build may have failed)" -ForegroundColor Yellow
}

# Show installer information if it was built
if ($BuildInstaller) {
    $installerPath = "x64\$Configuration\OIDC Credential Provider - Installer\OIDCCredentialProvider.msi"
    if (Test-Path $installerPath) {
        $installerInfo = Get-Item $installerPath
        Write-Host "OK Installer Package built successfully!" -ForegroundColor Green
        Write-Host "   File: $($installerInfo.FullName)" -ForegroundColor Gray
        Write-Host "   Size: $([math]::Round($installerInfo.Length / 1KB, 2)) KB" -ForegroundColor Gray
        Write-Host "   Modified: $($installerInfo.LastWriteTime)" -ForegroundColor Gray
    } else {
        Write-Host "NOTE Installer Package not found (build may have failed)" -ForegroundColor Yellow
    }
}

$pending = New-Object System.Collections.Generic.List[string]
if (-not $testAppOk) { $pending.Add("Test Application failed - see its error list above (optional)") }
if ($BuildInstaller -and -not $buildSuccess) { $pending.Add("Installer failed - see the WiX output above") }

Write-Host ""
if ($pending.Count -eq 0) {
    Write-Host "OK Build completed successfully!" -ForegroundColor Green
} else {
    Write-Host "Build finished with pending items:" -ForegroundColor Yellow
    foreach ($item in $pending) {
        Write-Host "  - $item" -ForegroundColor Yellow
    }
}

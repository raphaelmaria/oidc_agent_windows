# OIDC Credential Provider Registration Script
# This script must be run as Administrator
param(
    # Used by the MSI custom action: no console prompts, exit code reports the result
    [switch]$NoPause = $false,
    [string]$Authority = "https://sso.xpto.com.br/realms/xpto",
    [string]$ClientId = "windows-login",
    [string]$TenantId = "xpto",
    [string]$DisplayName = "XPTO SSO",
    # Keycloak client secret (confidential client). Stored under HKLM\SOFTWARE\OIDCCredentialProvider\Secrets,
    # readable only by SYSTEM (LogonUI) and Administrators. Never put it in this script or in settings.json.
    [string]$ClientSecret = ""
)

function Wait-ForUser {
    if (-not $NoPause) { Read-Host "Press Enter to exit" | Out-Null }
}

Write-Host "OIDC Credential Provider Registration Script" -ForegroundColor Green
Write-Host "=============================================" -ForegroundColor Green

# Check if running as administrator
$currentUser = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($currentUser)
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $isAdmin) {
    Write-Host "This script requires Administrator privileges." -ForegroundColor Yellow
    Write-Host "Attempting to restart with elevated permissions..." -ForegroundColor Cyan
    
    try {
        # Get the current script path
        $scriptPath = $MyInvocation.MyCommand.Path
        
        # Start elevated process, forwarding the parameters
        $argList = @("-ExecutionPolicy", "Bypass", "-File", "`"$scriptPath`"",
                     "-Authority", "`"$Authority`"", "-ClientId", "`"$ClientId`"",
                     "-TenantId", "`"$TenantId`"", "-DisplayName", "`"$DisplayName`"")
        if ($ClientSecret) { $argList += @("-ClientSecret", "`"$ClientSecret`"") }
        if ($NoPause)      { $argList += "-NoPause" }
        Start-Process -FilePath "powershell.exe" -ArgumentList $argList -Verb RunAs -Wait
        
        Write-Host "Registration completed in elevated window." -ForegroundColor Green
        Wait-ForUser
        exit 0
    }
    catch {
        Write-Host "ERROR: Failed to elevate permissions!" -ForegroundColor Red
        Write-Host "Please manually run this script as Administrator:" -ForegroundColor Yellow
        Write-Host "1. Right-click PowerShell and select 'Run as Administrator'" -ForegroundColor White
        Write-Host "2. Navigate to the script directory and run: .\Register-OIDC.ps1" -ForegroundColor White
        Write-Host "Error details: $($_.Exception.Message)" -ForegroundColor Red
        Wait-ForUser
        exit 1
    }
}

# The MSI installs scripts\ and bin\ side by side; also accept the DLL next to the script (dev layout)
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$candidateDirs = @(
    $scriptDir,
    (Join-Path (Split-Path -Parent $scriptDir) "bin")
)
$dllPath = $null
foreach ($dir in $candidateDirs) {
    $candidate = Join-Path $dir "OIDCCredentialProvider.dll"
    if (Test-Path $candidate) {
        $dllPath = (Resolve-Path $candidate).Path
        break
    }
}

if (-not $dllPath) {
    Write-Host "ERROR: OIDCCredentialProvider.dll not found. Searched:" -ForegroundColor Red
    foreach ($dir in $candidateDirs) {
        Write-Host "  - $(Join-Path $dir 'OIDCCredentialProvider.dll')" -ForegroundColor Yellow
    }
    Write-Host "Reinstall the MSI, or copy the DLL into one of the folders above." -ForegroundColor Yellow
    Wait-ForUser
    exit 1
}
$dllDir = Split-Path -Parent $dllPath
Write-Host "DLL found: $dllPath" -ForegroundColor Cyan

Write-Host "Proceeding with registration..." -ForegroundColor Green

$exitCode = 1
try {
    # Register the DLL
    Write-Host "Registering OIDC Credential Provider..." -ForegroundColor Cyan
    $result = Start-Process -FilePath "regsvr32.exe" -ArgumentList "/s", "`"$dllPath`"" -Wait -PassThru
    
    if ($result.ExitCode -eq 0) {
        Write-Host "SUCCESS: OIDC Credential Provider registered successfully!" -ForegroundColor Green
        
        # Create registry configuration
        Write-Host "Creating registry configuration..." -ForegroundColor Cyan
        $regPath = "HKLM:\SOFTWARE\OIDCCredentialProvider\Configuration"
        
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force | Out-Null
            Write-Host "Created registry path: $regPath" -ForegroundColor Green
        }
        
        # The provider reads the tile text/icon from ...\Display
        $displayPath = "HKLM:\SOFTWARE\OIDCCredentialProvider\Display"
        if (-not (Test-Path $displayPath)) {
            New-Item -Path $displayPath -Force | Out-Null
        }
        Set-ItemProperty -Path $displayPath -Name "DisplayName" -Value $DisplayName -Type String
        Set-ItemProperty -Path $regPath -Name "Authority" -Value $Authority -Type String
        Set-ItemProperty -Path $regPath -Name "ClientId" -Value $ClientId -Type String
        Set-ItemProperty -Path $regPath -Name "TenantId" -Value $TenantId -Type String
        Write-Host "Configured DisplayName: '$DisplayName'" -ForegroundColor Green
        Write-Host "Configured Authority: '$Authority'" -ForegroundColor Green
        Write-Host "Configured ClientId: '$ClientId'" -ForegroundColor Green

        # Client secret: own key, DACL restricted to SYSTEM and Administrators (same SDDL as the MSI)
        if ($ClientSecret) {
            $secretsSubKey = "SOFTWARE\OIDCCredentialProvider\Secrets"
            $secretsPath = "HKLM:\$secretsSubKey"
            if (-not (Test-Path $secretsPath)) {
                New-Item -Path $secretsPath -Force | Out-Null
            }
            $acl = New-Object System.Security.AccessControl.RegistrySecurity
            $acl.SetSecurityDescriptorSddlForm("D:PAI(A;OICI;KA;;;SY)(A;OICI;KA;;;BA)")
            $rights = [System.Security.AccessControl.RegistryRights]::ChangePermissions -bor `
                      [System.Security.AccessControl.RegistryRights]::SetValue -bor `
                      [System.Security.AccessControl.RegistryRights]::ReadKey
            $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($secretsSubKey,
                        [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, $rights)
            try {
                $key.SetAccessControl($acl)
                $key.SetValue("ClientSecret", $ClientSecret, [Microsoft.Win32.RegistryValueKind]::String)
            } finally {
                $key.Close()
            }
            Write-Host "Stored ClientSecret in HKLM\$secretsSubKey (SYSTEM/Administrators only)" -ForegroundColor Green
        } else {
            Write-Host "No -ClientSecret given: keeping any secret already stored (public client otherwise)" -ForegroundColor Yellow
        }
        
        # Set default icon path (you can change this)
        $iconPath = Join-Path $dllDir "tile.bmp"
        if (-not (Test-Path $iconPath)) {
            $iconPath = Join-Path $dllDir "oidc_provider.ico"
        }
        if (Test-Path $iconPath) {
            Set-ItemProperty -Path $displayPath -Name "IconPath" -Value $iconPath -Type String
            Write-Host "Set IconPath: $iconPath" -ForegroundColor Green
        } else {
            Write-Host "Warning: Icon file not found at $iconPath" -ForegroundColor Yellow
        }
        
        Write-Host ""
        Write-Host "INSTALLATION COMPLETE!" -ForegroundColor Green -BackgroundColor Black
        Write-Host "The OIDC Credential Provider should now appear on the Windows lock screen." -ForegroundColor Green
        Write-Host ""
        Write-Host "To customize the display name or icon:" -ForegroundColor Cyan
        Write-Host "1. Open Registry Editor (regedit)" -ForegroundColor White
        Write-Host "2. Navigate to: HKEY_LOCAL_MACHINE\SOFTWARE\OIDCCredentialProvider\Display" -ForegroundColor White
        Write-Host "3. Modify 'DisplayName' for custom text" -ForegroundColor White
        Write-Host "4. Modify 'IconPath' for custom icon (.ico file)" -ForegroundColor White
        Write-Host ""
        Write-Host "Lock your screen (Win+L) to see the new credential provider!" -ForegroundColor Yellow
        $exitCode = 0

    } else {
        Write-Host "ERROR: Failed to register DLL (regsvr32 exit code: $($result.ExitCode))" -ForegroundColor Red
        switch ($result.ExitCode) {
            3 { Write-Host "  The DLL could not be loaded - usually a missing dependency (install a Release build, not Debug)." -ForegroundColor Yellow }
            4 { Write-Host "  DllRegisterServer was not found in the DLL." -ForegroundColor Yellow }
            5 { Write-Host "  DllRegisterServer failed - check Administrator rights and the Application event log." -ForegroundColor Yellow }
        }
    }
} catch {
    Write-Host "ERROR: Failed to register DLL: $($_.Exception.Message)" -ForegroundColor Red
}

Write-Host ""
Wait-ForUser
exit $exitCode
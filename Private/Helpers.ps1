function Write-ADLPIcon {
    param([string]$Text)
    $line = '=' * ($Text.Length + 6)
    Write-Host "`n$line" -ForegroundColor DarkGreen
    Write-Host "  [ADLP]  $Text" -ForegroundColor Green
    Write-Host "$line" -ForegroundColor DarkGreen
}

function Write-ADLPOk   { param([string]$Text) Write-Host "  [OK]   $Text" -ForegroundColor Green }
function Write-ADLPWarn { param([string]$Text) Write-Host "  [WARN] $Text" -ForegroundColor Yellow }
function Write-ADLPInfo { param([string]$Text) Write-Host "  [INFO] $Text" -ForegroundColor Cyan }
function Write-ADLPFail { param([string]$Text) Write-Host "  [FAIL] $Text" -ForegroundColor Red }

function Test-ADLPAdministrator {
    $current = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    return $current.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-ADLPConfigFile {
    param([string]$Path)
    if (-not (Test-Path $Path)) {
        throw "Lab configuration file not found at: $Path"
    }
    try {
        $config = Import-PowerShellDataFile -Path $Path
        if (-not $config.ContainsKey('Forest') -and -not $config.ContainsKey('OrganizationalUnits')) {
            throw "Invalid lab config schema: Must contain at least 'Forest' or 'OrganizationalUnits' keys."
        }
        return $config
    }
    catch {
        throw "Failed to parse PowerShell data file [$Path]: $_"
    }
}

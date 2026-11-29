#region Console status helpers (presentation only - never part of the data stream)

function Write-ADLPIcon {
    [CmdletBinding()]
    param([Parameter(Position = 0)][string]$Text)
    $line = '=' * ($Text.Length + 10)
    Write-Host "`n$line" -ForegroundColor DarkGreen
    Write-Host "  [ADLP]  $Text" -ForegroundColor Green
    Write-Host "$line" -ForegroundColor DarkGreen
}

function Write-ADLPOk   { [CmdletBinding()] param([Parameter(Position = 0)][string]$Text) Write-Host "  [OK]   $Text" -ForegroundColor Green }
function Write-ADLPWarn { [CmdletBinding()] param([Parameter(Position = 0)][string]$Text) Write-Host "  [WARN] $Text" -ForegroundColor Yellow }
function Write-ADLPInfo { [CmdletBinding()] param([Parameter(Position = 0)][string]$Text) Write-Host "  [INFO] $Text" -ForegroundColor Cyan }
function Write-ADLPFail { [CmdletBinding()] param([Parameter(Position = 0)][string]$Text) Write-Host "  [FAIL] $Text" -ForegroundColor Red }
function Write-ADLPSkip { [CmdletBinding()] param([Parameter(Position = 0)][string]$Text) Write-Host "  [SKIP] $Text" -ForegroundColor DarkGray }

#endregion

#region Config access helpers

function Get-ADLPValue {
    <#
        Returns $Table[$Key] when the key exists and is not $null, otherwise $Default.
        StrictMode-safe replacement for $table.Key on optional configuration keys.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [AllowNull()]
        [System.Collections.IDictionary]$Table,

        [Parameter(Mandatory = $true, Position = 1)]
        [ValidateNotNullOrEmpty()]
        [string]$Key,

        [Parameter(Position = 2)]
        [AllowNull()]
        [object]$Default = $null
    )
    if ($null -ne $Table -and $Table.Contains($Key) -and $null -ne $Table[$Key]) {
        return $Table[$Key]
    }
    return $Default
}

function Test-ADLPConfigFile {
    <#
        Loads a lab configuration .psd1 and validates its basic shape.
        Throws on a missing file, a parse error, or a malformed section.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Lab configuration file not found at: $Path"
    }

    try {
        $config = Import-PowerShellDataFile -LiteralPath $Path -ErrorAction Stop
    }
    catch {
        throw "Failed to parse PowerShell data file [$Path]: $($_.Exception.Message)"
    }

    if (-not $config.ContainsKey('Forest') -and -not $config.ContainsKey('OrganizationalUnits')) {
        throw "Invalid lab config schema in [$Path]: must contain at least 'Forest' or 'OrganizationalUnits' keys."
    }

    if ($config.ContainsKey('Forest') -and $config['Forest'] -isnot [System.Collections.IDictionary]) {
        throw "Invalid lab config schema in [$Path]: 'Forest' must be a hashtable."
    }

    $listSections = @('OrganizationalUnits', 'SecurityGroups', 'TestUsers', 'SitesAndSubnets', 'GroupPolicyLinks', 'UserRightsAssignments')
    foreach ($section in $listSections) {
        if (-not $config.ContainsKey($section)) { continue }
        $index = 0
        foreach ($item in @($config[$section])) {
            if ($item -isnot [System.Collections.IDictionary]) {
                throw "Invalid lab config schema in [$Path]: '$section' entry #$index must be a hashtable."
            }
            $index++
        }
    }

    $knownKeys = @('Forest') + $listSections
    foreach ($key in $config.Keys) {
        if ($knownKeys -notcontains $key) {
            Write-Warning "Unknown top-level key '$key' in [$Path] will be ignored."
        }
    }

    return $config
}

function ConvertTo-ADLPBoolean {
    <# Normalizes Yes/No, True/False, 1/0 and [bool] config values. Throws on anything else. #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [AllowNull()]
        [AllowEmptyString()]
        [object]$Value,

        [Parameter(Mandatory = $true, Position = 1)]
        [ValidateNotNullOrEmpty()]
        [string]$SettingName
    )
    if ($Value -is [bool]) { return $Value }
    switch -Regex ([string]$Value) {
        '^(?i)(yes|true|1)$'     { return $true }
        '^(?i)(no|false|0|)$'    { return $false }
        default { throw "Invalid value '$Value' for '$SettingName'. Use 'Yes' or 'No'." }
    }
}

#endregion

#region Distinguished name and filter helpers

function Get-ADLPChildDn {
    <# Joins a domain-relative path (e.g. 'OU=Users,OU=Corp') to the domain DN. Empty path = domain root. #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Position = 0)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$RelativePath,

        [Parameter(Mandatory = $true, Position = 1)]
        [ValidateNotNullOrEmpty()]
        [string]$DomainDn
    )
    if ([string]::IsNullOrWhiteSpace($RelativePath)) { return $DomainDn }
    return "$($RelativePath.Trim().TrimEnd(',')),$DomainDn"
}

function Get-ADLPParentDn {
    <# Returns the parent DN, honouring escaped commas (e.g. 'CN=Doe\, John,OU=Users,...'). #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [ValidateNotNullOrEmpty()]
        [string]$DistinguishedName
    )
    $parts = $DistinguishedName -split '(?<!\\),', 2
    if ($parts.Count -lt 2) { return '' }
    return $parts[1]
}

function ConvertTo-ADLPRelativePath {
    <# Converts an object DN to the domain-relative path of its parent container ('' = domain root). #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [ValidateNotNullOrEmpty()]
        [string]$DistinguishedName,

        [Parameter(Mandatory = $true, Position = 1)]
        [ValidateNotNullOrEmpty()]
        [string]$DomainDn
    )
    $parentDn = Get-ADLPParentDn -DistinguishedName $DistinguishedName
    if ($parentDn -eq $DomainDn) { return '' }
    $suffix = ",$DomainDn"
    if ($parentDn.EndsWith($suffix, [System.StringComparison]::OrdinalIgnoreCase)) {
        return $parentDn.Substring(0, $parentDn.Length - $suffix.Length)
    }
    return $parentDn
}

function ConvertTo-ADLPFilterValue {
    <# Escapes a value for use inside a single-quoted AD -Filter string literal. #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [AllowEmptyString()]
        [string]$Value
    )
    return $Value -replace "'", "''"
}

function Get-ADLPPropertyValue {
    <# StrictMode-safe property read for AD objects whose optional attributes may be absent. #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [AllowNull()]
        [object]$InputObject,

        [Parameter(Mandatory = $true, Position = 1)]
        [ValidateNotNullOrEmpty()]
        [string]$Name
    )
    if ($null -eq $InputObject) { return $null }
    $property = $InputObject.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return $property.Value
}

function Get-ADLPRid {
    <# Returns the relative identifier (last SID component) of a SID string, or -1 if it cannot be parsed. #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [AllowNull()]
        [object]$Sid
    )
    $text = [string]$Sid
    $ridText = ($text -split '-')[-1]
    $rid = 0
    if ([int]::TryParse($ridText, [ref]$rid)) { return $rid }
    return -1
}

#endregion

#region Splat and result helpers

function New-ADLPAdSplat {
    <# Builds the common -Server / -Credential splat for ActiveDirectory cmdlets. #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Builds an in-memory hashtable; changes no system state.')]
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter()]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Server,

        [Parameter()]
        [AllowNull()]
        [System.Management.Automation.PSCredential]$Credential
    )
    $splat = @{}
    if (-not [string]::IsNullOrWhiteSpace($Server)) { $splat['Server'] = $Server }
    if ($null -ne $Credential) { $splat['Credential'] = $Credential }
    return $splat
}

function Add-ADLPProvisionResult {
    <# Appends one provisioning result row to the supplied list and echoes a console status line. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.List[object]]$List,

        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$ObjectType,

        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Name,

        [Parameter()]
        [AllowEmptyString()]
        [string]$Target = '',

        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$IntendedAction,

        [Parameter(Mandatory = $true)]
        [ValidateSet('Created', 'AlreadyExists', 'Drift', 'WhatIf', 'Skipped', 'Failed')]
        [string]$Result,

        [Parameter()]
        [AllowEmptyString()]
        [string]$Detail = ''
    )

    $List.Add([pscustomobject]@{
        Timestamp      = Get-Date
        ObjectType     = $ObjectType
        Name           = $Name
        Target         = $Target
        IntendedAction = $IntendedAction
        Result         = $Result
        Detail         = $Detail
    })

    $label = "$ObjectType '$Name'"
    $suffix = if ($Detail) { " - $Detail" } else { '' }
    switch ($Result) {
        'Created'       { Write-ADLPOk   "Created $label$suffix" }
        'AlreadyExists' { Write-ADLPOk   "Already exists: $label$suffix" }
        'Drift'         { Write-ADLPWarn "Drift (not changed): $label$suffix" }
        'WhatIf'        { Write-ADLPInfo "WhatIf: $IntendedAction $label$suffix" }
        'Skipped'       { Write-ADLPSkip "Skipped: $label$suffix" }
        'Failed'        { Write-ADLPFail "Failed: $IntendedAction $label$suffix" }
    }
}

function New-ADLPComplianceResult {
    <# Builds one compliance result row with a stable property set. #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Builds an in-memory object; changes no system state.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$ObjectType,

        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Name,

        [Parameter()]
        [AllowEmptyString()]
        [string]$TargetDN = '',

        [Parameter(Mandatory = $true)]
        [ValidateSet('Compliant', 'Drift', 'Missing', 'Failed', 'Skipped')]
        [string]$Status,

        [Parameter()]
        [AllowEmptyString()]
        [string]$ActualDN = '',

        [Parameter()]
        [AllowEmptyString()]
        [string]$Detail = ''
    )
    [pscustomobject]@{
        ObjectType = $ObjectType
        Name       = $Name
        TargetDN   = $TargetDN
        Status     = $Status
        ActualDN   = $ActualDN
        Detail     = $Detail
    }
}

#endregion

#region PSD1 serialization

function ConvertTo-ADLPPsd1Literal {
    <# Escapes a string as a single-quoted PowerShell literal (including typographic quotes). #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [AllowEmptyString()]
        [string]$Value
    )
    # PowerShell treats ' and the typographic quotes U+2018..U+201B as single-quote delimiters;
    # each must be doubled. Built from char codes so this file stays pure ASCII (PS 5.1 reads
    # BOM-less files as the ANSI code page).
    $quoteClass = '[' + "'" + [char]0x2018 + [char]0x2019 + [char]0x201A + [char]0x201B + ']'
    return "'" + ($Value -replace $quoteClass, '$0$0') + "'"
}

function ConvertTo-ADLPPsd1Text {
    <#
        Serializes strings, numbers, booleans, enums, arrays and dictionaries to PowerShell data
        file (.psd1) syntax that Import-PowerShellDataFile can read back.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [AllowNull()]
        [AllowEmptyString()]
        [AllowEmptyCollection()]
        [object]$InputObject,

        [Parameter(Position = 1)]
        [ValidateRange(0, 64)]
        [int]$IndentLevel = 0
    )

    $pad   = '    ' * $IndentLevel
    $inner = '    ' * ($IndentLevel + 1)

    if ($null -eq $InputObject) { return '$null' }
    if ($InputObject -is [bool]) { if ($InputObject) { return '$true' } else { return '$false' } }
    if ($InputObject -is [int] -or $InputObject -is [long] -or $InputObject -is [double] -or $InputObject -is [decimal]) {
        return [string]::Format([System.Globalization.CultureInfo]::InvariantCulture, '{0}', $InputObject)
    }
    if ($InputObject -is [string] -or $InputObject -is [char] -or $InputObject -is [enum] -or $InputObject -is [guid]) {
        return ConvertTo-ADLPPsd1Literal -Value $InputObject.ToString()
    }

    if ($InputObject -is [System.Collections.IDictionary]) {
        if ($InputObject.Count -eq 0) { return '@{}' }
        $builder = [System.Text.StringBuilder]::new()
        $null = $builder.AppendLine('@{')
        foreach ($key in $InputObject.Keys) {
            $keyText = if ([string]$key -match '^[A-Za-z_][A-Za-z0-9_]*$') { [string]$key } else { ConvertTo-ADLPPsd1Literal -Value ([string]$key) }
            $valueText = ConvertTo-ADLPPsd1Text -InputObject $InputObject[$key] -IndentLevel ($IndentLevel + 1)
            $null = $builder.AppendLine("$inner$keyText = $valueText")
        }
        $null = $builder.Append("$pad}")
        return $builder.ToString()
    }

    if ($InputObject -is [System.Collections.IEnumerable]) {
        $items = @($InputObject)
        if ($items.Count -eq 0) { return '@()' }
        $builder = [System.Text.StringBuilder]::new()
        $null = $builder.AppendLine('@(')
        foreach ($item in $items) {
            $null = $builder.AppendLine($inner + (ConvertTo-ADLPPsd1Text -InputObject $item -IndentLevel ($IndentLevel + 1)))
        }
        $null = $builder.Append("$pad)")
        return $builder.ToString()
    }

    return ConvertTo-ADLPPsd1Literal -Value $InputObject.ToString()
}

#endregion

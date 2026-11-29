function Export-ADLabConfiguration {
<#
.SYNOPSIS
    Exports a live Active Directory domain's structure to a declarative IaC configuration file.

.DESCRIPTION
    Reads OUs, security groups, AD sites and subnets (and optionally user accounts) from a live
    domain and writes them to a PowerShell data file (.psd1) in the same schema consumed by
    New-ADLabEnvironment and Test-ADLabCompliance. READ-ONLY against Active Directory.

    What is exported:
      * Forest              - DomainName, DomainNetBiosName, ForestMode, DomainMode.
      * OrganizationalUnits - all OUs except critical system OUs (e.g. Domain Controllers),
                              ordered parent-first so the file can be re-applied directly.
      * SecurityGroups      - all groups except critical system objects, groups in CN=Builtin and
                              well-known groups (RID below 1000).
      * TestUsers           - only with -IncludeUsers; excludes critical system accounts and RID
                              below 1000 (Administrator, Guest, krbtgt). Group is left empty;
                              memberships are not exported.
      * SitesAndSubnets     - every site with its subnets as an array. Site links (LinkToSite)
                              are not exported because links can span more than two sites.
    Not exported: GroupPolicyLinks, UserRightsAssignments, passwords, ACLs, attribute values beyond
    those listed above.

    After writing, the file is re-imported with Import-PowerShellDataFile to prove it parses.

    Protocols and access:
      * ActiveDirectory module -> Active Directory Web Services (TCP 9389) on the target DC.
      * WinRM / PowerShell remoting is NOT used.
    Required permissions: read access to the domain and Configuration partitions.

.PARAMETER OutputPath
    Path of the .psd1 file to write. Relative paths resolve against the current location.
    Default: C:\Temp\Reports\ADLabExport\ADLabConfig_<DnsRoot>_<yyyyMMdd_HHmmss>.psd1
    The parent folder is created if needed. An existing file at the path is overwritten.

.PARAMETER Server
    Optional domain controller to target.

.PARAMETER Credential
    Optional credential for the ActiveDirectory cmdlets.

.PARAMETER IncludeUsers
    Also export non-system user accounts into a TestUsers section. Off by default because a
    production domain may contain many accounts.

.EXAMPLE
    Export-ADLabConfiguration

    Writes C:\Temp\Reports\ADLabExport\ADLabConfig_<domain>_<timestamp>.psd1 for the current domain.

.EXAMPLE
    Export-ADLabConfiguration -OutputPath .\Configs\Exported.psd1 -Server DC01.corp.contoso.com -Credential (Get-Credential) -IncludeUsers

.OUTPUTS
    System.IO.FileInfo for the written .psd1 file.
    Output format: PowerShell data file (.psd1), UTF-8.
    Default output folder: C:\Temp\Reports\ADLabExport

.NOTES
    Author:   K Shankar R Karanth
    Website:  https://karanth.ovh
    Requires: Windows PowerShell 5.1+, ActiveDirectory module (RSAT).
    Scope:    Single domain per run.
    WinRM:    Not used.
#>
    [CmdletBinding()]
    [OutputType([System.IO.FileInfo])]
    param(
        [Parameter(Position = 0)]
        [ValidateNotNullOrEmpty()]
        [string]$OutputPath,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$Server,

        [Parameter()]
        [ValidateNotNull()]
        [PSCredential]$Credential,

        [Parameter()]
        [switch]$IncludeUsers
    )

    Set-StrictMode -Version Latest

    $adParams = New-ADLPAdSplat -Server $Server -Credential $Credential

    $domain   = Get-ADDomain @adParams -ErrorAction Stop
    $domainDn = [string]$domain.DistinguishedName
    $dnsRoot  = [string]$domain.DNSRoot
    $forest   = Get-ADForest @adParams -ErrorAction Stop

    if (-not $PSBoundParameters.ContainsKey('OutputPath')) {
        $fileName   = 'ADLabConfig_{0}_{1}.psd1' -f $dnsRoot, (Get-Date -Format 'yyyyMMdd_HHmmss')
        $OutputPath = Join-Path -Path 'C:\Temp\Reports\ADLabExport' -ChildPath $fileName
    }
    $resolvedPath = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)

    Write-ADLPIcon 'Exporting Live AD Topology to Infrastructure-as-Code Manifest'
    Write-ADLPInfo "Source Domain : $dnsRoot"
    if ($Server) { Write-ADLPInfo "Target Server : $Server" }

    # ---- OUs (parent-first) -------------------------------------------------------------------
    $ouArgs = $adParams.Clone()
    $ouArgs['Filter']     = '*'
    $ouArgs['Properties'] = @('Description', 'isCriticalSystemObject')

    $ous = @(
        Get-ADOrganizationalUnit @ouArgs -ErrorAction Stop |
            Where-Object { -not [bool](Get-ADLPPropertyValue $_ 'isCriticalSystemObject') } |
            Sort-Object -Property @{ Expression = { ([string]$_.DistinguishedName -split '(?<!\\),').Count } }, @{ Expression = { [string]$_.DistinguishedName } } |
            ForEach-Object {
                [ordered]@{
                    Name        = [string]$_.Name
                    Path        = ConvertTo-ADLPRelativePath -DistinguishedName ([string]$_.DistinguishedName) -DomainDn $domainDn
                    Description = [string](Get-ADLPPropertyValue $_ 'Description')
                }
            }
    )

    # ---- Groups (exclude built-in / well-known) -------------------------------------------------
    $builtinDn = "CN=Builtin,$domainDn"
    $groupArgs = $adParams.Clone()
    $groupArgs['Filter']     = '*'
    $groupArgs['Properties'] = @('Description', 'isCriticalSystemObject')

    $groups = @(
        Get-ADGroup @groupArgs -ErrorAction Stop |
            Where-Object {
                -not [bool](Get-ADLPPropertyValue $_ 'isCriticalSystemObject') -and
                (Get-ADLPParentDn ([string]$_.DistinguishedName)) -ne $builtinDn -and
                (Get-ADLPRid (Get-ADLPPropertyValue $_ 'SID')) -ge 1000
            } |
            Sort-Object -Property @{ Expression = { [string]$_.Name } } |
            ForEach-Object {
                [ordered]@{
                    Name        = [string]$_.Name
                    Path        = ConvertTo-ADLPRelativePath -DistinguishedName ([string]$_.DistinguishedName) -DomainDn $domainDn
                    Scope       = [string]$_.GroupScope
                    Category    = [string]$_.GroupCategory
                    Description = [string](Get-ADLPPropertyValue $_ 'Description')
                }
            }
    )

    # ---- Users (opt-in) -------------------------------------------------------------------------
    $users = @()
    if ($IncludeUsers) {
        $userArgs = $adParams.Clone()
        $userArgs['Filter']     = '*'
        $userArgs['Properties'] = @('Description', 'isCriticalSystemObject')

        $users = @(
            Get-ADUser @userArgs -ErrorAction Stop |
                Where-Object {
                    -not [bool](Get-ADLPPropertyValue $_ 'isCriticalSystemObject') -and
                    (Get-ADLPRid (Get-ADLPPropertyValue $_ 'SID')) -ge 1000
                } |
                Sort-Object -Property @{ Expression = { [string]$_.SamAccountName } } |
                ForEach-Object {
                    [ordered]@{
                        SamAccountName = [string]$_.SamAccountName
                        GivenName      = [string](Get-ADLPPropertyValue $_ 'GivenName')
                        Surname        = [string](Get-ADLPPropertyValue $_ 'Surname')
                        Path           = ConvertTo-ADLPRelativePath -DistinguishedName ([string]$_.DistinguishedName) -DomainDn $domainDn
                        Group          = ''
                        Description    = [string](Get-ADLPPropertyValue $_ 'Description')
                    }
                }
        )
    }

    # ---- Sites & subnets ------------------------------------------------------------------------
    $siteArgs = $adParams.Clone()
    $siteArgs['Filter'] = '*'

    $sites = @(
        Get-ADReplicationSite @siteArgs -ErrorAction Stop |
            Sort-Object -Property @{ Expression = { [string]$_.Name } } |
            ForEach-Object {
                $subnetArgs = $adParams.Clone()
                $subnetArgs['Filter'] = "Site -eq '$(ConvertTo-ADLPFilterValue ([string]$_.DistinguishedName))'"
                $subnetNames = @(Get-ADReplicationSubnet @subnetArgs -ErrorAction Stop | ForEach-Object { [string]$_.Name } | Sort-Object)
                [ordered]@{
                    SiteName   = [string]$_.Name
                    SubnetCIDR = $subnetNames
                }
            }
    )

    # ---- Assemble & serialize -------------------------------------------------------------------
    $export = [ordered]@{
        Forest = [ordered]@{
            DomainName        = $dnsRoot
            DomainNetBiosName = [string]$domain.NetBIOSName
            ForestMode        = [string]$forest.ForestMode
            DomainMode        = [string]$domain.DomainMode
        }
        OrganizationalUnits = $ous
        SecurityGroups      = $groups
    }
    if ($IncludeUsers) { $export['TestUsers'] = $users }
    $export['SitesAndSubnets'] = $sites

    $header = @(
        '# Exported Active Directory IaC Manifest'
        "# Source domain : $dnsRoot"
        "# Generated     : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
        '# Not exported  : GroupPolicyLinks, UserRightsAssignments, site links, group memberships, passwords.'
    ) -join [Environment]::NewLine
    $content = $header + [Environment]::NewLine + (ConvertTo-ADLPPsd1Text -InputObject $export) + [Environment]::NewLine

    $outputFolder = Split-Path -Path $resolvedPath -Parent
    if ($outputFolder -and -not (Test-Path -LiteralPath $outputFolder -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $outputFolder -Force -ErrorAction Stop
    }

    try {
        Set-Content -LiteralPath $resolvedPath -Value $content -Encoding UTF8 -ErrorAction Stop
    }
    catch {
        throw "Failed to write export file '$resolvedPath': $($_.Exception.Message)"
    }

    try {
        $null = Import-PowerShellDataFile -LiteralPath $resolvedPath -ErrorAction Stop
    }
    catch {
        throw "Export file '$resolvedPath' was written but does not parse as a PowerShell data file: $($_.Exception.Message)"
    }

    Write-ADLPOk ('Exported {0} OU(s), {1} group(s), {2} site(s){3}' -f $ous.Count, $groups.Count, $sites.Count, $(if ($IncludeUsers) { ", $($users.Count) user(s)" } else { '' }))
    Write-ADLPOk "IaC lab manifest saved to: $resolvedPath"

    Get-Item -LiteralPath $resolvedPath
}

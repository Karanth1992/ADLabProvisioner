function Test-ADLabCompliance {
<#
.SYNOPSIS
    Audits a live Active Directory environment against an IaC configuration specification to detect drift.

.DESCRIPTION
    Compares live OUs, Security Groups, Test Users, and AD Sites against a target declarative IaC
    data file (.psd1) and reports missing objects or compliance drift.

.PARAMETER ConfigPath
    Path to the declarative .psd1 lab configuration file.

.PARAMETER Server
    Optional Domain Controller to target for AD compliance auditing.

.PARAMETER Credential
    Optional PSCredential object for authenticating against remote Active Directory domain controllers.

.EXAMPLE
    Test-ADLabCompliance -ConfigPath ".\Configs\SampleLabConfig.psd1"

.EXAMPLE
    Test-ADLabCompliance -ConfigPath ".\Configs\SampleLabConfig.psd1" -Server "DC01.corp.contoso.com" -Credential (Get-Credential)

.NOTES
    Author:  K Shankar R Karanth
    Website: https://karanth.ovh
    Requires: ActiveDirectory module.
#>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [ValidateNotNullOrEmpty()]
        [string]$ConfigPath,

        [Parameter(Mandatory = $false)]
        [string]$Server,

        [Parameter(Mandatory = $false)]
        [PSCredential]$Credential
    )

    $config = Test-ADLPConfigFile -Path $ConfigPath

    $adParams = @{}
    if ($Server) { $adParams['Server'] = $Server }
    if ($Credential) { $adParams['Credential'] = $Credential }

    $domainObj = Get-ADDomain @adParams -ErrorAction Stop
    $domain    = $domainObj.DistinguishedName

    Write-ADLPIcon "Auditing Active Directory Environment for Infrastructure Drift"
    Write-ADLPInfo "Target Specification : $ConfigPath"
    Write-ADLPInfo "Target Domain        : $($domainObj.DNSRoot)"
    if ($Server) { Write-ADLPInfo "Target Server        : $Server" }

    $results = [System.Collections.Generic.List[PSCustomObject]]::new()

    # 1. Audit OUs
    if ($config.ContainsKey('OrganizationalUnits')) {
        foreach ($ou in $config.OrganizationalUnits) {
            $ouName   = $ou.Name
            $parent   = if ($ou.Path) { "$($ou.Path),$domain" } else { $domain }
            $targetDn = "OU=$ouName,$parent"

            $queryArgs = $adParams.Clone()
            $queryArgs['Filter'] = "DistinguishedName -eq '$targetDn'"

            $exists = [bool](Get-ADOrganizationalUnit @queryArgs -ErrorAction SilentlyContinue)

            $results.Add([PSCustomObject]@{
                ObjectType = 'OrganizationalUnit'
                Name       = $ouName
                TargetDN   = $targetDn
                Status     = if ($exists) { 'Compliant' } else { 'Drift / Missing' }
            })
        }
    }

    # 2. Audit Security Groups
    if ($config.ContainsKey('SecurityGroups')) {
        foreach ($group in $config.SecurityGroups) {
            $groupName = $group.Name

            $queryArgs = $adParams.Clone()
            $queryArgs['Filter'] = "Name -eq '$groupName'"

            $exists = [bool](Get-ADGroup @queryArgs -ErrorAction SilentlyContinue)

            $results.Add([PSCustomObject]@{
                ObjectType = 'SecurityGroup'
                Name       = $groupName
                TargetDN   = "$($group.Path),$domain"
                Status     = if ($exists) { 'Compliant' } else { 'Drift / Missing' }
            })
        }
    }

    # 3. Audit Test Users
    if ($config.ContainsKey('TestUsers')) {
        foreach ($user in $config.TestUsers) {
            $sam = $user.SamAccountName

            $queryArgs = $adParams.Clone()
            $queryArgs['Filter'] = "SamAccountName -eq '$sam'"

            $exists = [bool](Get-ADUser @queryArgs -ErrorAction SilentlyContinue)

            $results.Add([PSCustomObject]@{
                ObjectType = 'UserAccount'
                Name       = $sam
                TargetDN   = "$($user.Path),$domain"
                Status     = if ($exists) { 'Compliant' } else { 'Drift / Missing' }
            })
        }
    }

    # 4. Audit AD Sites
    if ($config.ContainsKey('SitesAndSubnets')) {
        foreach ($site in $config.SitesAndSubnets) {
            $siteName = $site.SiteName

            $queryArgs = $adParams.Clone()
            $queryArgs['Filter'] = "Name -eq '$siteName'"

            $exists = [bool](Get-ADReplicationSite @queryArgs -ErrorAction SilentlyContinue)

            $results.Add([PSCustomObject]@{
                ObjectType = 'ADSite'
                Name       = $siteName
                TargetDN   = "CN=$siteName,CN=Sites,CN=Configuration,$domain"
                Status     = if ($exists) { 'Compliant' } else { 'Drift / Missing' }
            })
        }
    }

    Write-Host "`n"
    $results | Format-Table ObjectType, Name, Status, TargetDN -AutoSize

    $missing = $results | Where-Object { $_.Status -ne 'Compliant' }
    if ($missing.Count -eq 0) {
        Write-ADLPOk "Zero configuration drift detected. Active Directory is 100% compliant with IaC spec."
    }
    else {
        Write-ADLPWarn "Detected $($missing.Count) drift item(s). Run 'New-ADLabEnvironment' to remediate."
    }

    return $results
}

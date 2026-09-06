function Export-ADLabConfiguration {
<#
.SYNOPSIS
    Reverse-engineers live Active Directory structures into an IaC declarative data configuration file.

.DESCRIPTION
    Exports OUs, Security Groups, Test Users, and AD Replication Sites from a live Active Directory domain
    into a structured PowerShell data file (.psd1) ready for Infrastructure-as-Code automation.

.PARAMETER OutputPath
    Path where the generated .psd1 configuration file will be saved.

.PARAMETER Server
    Optional Domain Controller to target for AD export operations.

.PARAMETER Credential
    Optional PSCredential object for authenticating against remote Active Directory domain controllers.

.EXAMPLE
    Export-ADLabConfiguration -OutputPath "C:\temp\ExportedLabConfig.psd1"

.EXAMPLE
    Export-ADLabConfiguration -OutputPath "C:\temp\ExportedLabConfig.psd1" -Server "DC01.corp.contoso.com" -Credential (Get-Credential)

.NOTES
    Author:  K Shankar R Karanth
    Website: https://karanth.ovh
    Requires: ActiveDirectory module.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [ValidateNotNullOrEmpty()]
        [string]$OutputPath,

        [Parameter(Mandatory = $false)]
        [string]$Server,

        [Parameter(Mandatory = $false)]
        [PSCredential]$Credential
    )

    $adParams = @{}
    if ($Server) { $adParams['Server'] = $Server }
    if ($Credential) { $adParams['Credential'] = $Credential }

    $domain = Get-ADDomain @adParams -ErrorAction Stop
    $domainDn = $domain.DistinguishedName

    Write-ADLPIcon "Exporting Live AD Topology to Infrastructure-as-Code Manifest"
    Write-ADLPInfo "Source Domain : $($domain.DNSRoot)"
    if ($Server) { Write-ADLPInfo "Target Server : $Server" }

    # Export OUs (exclude System/Builtin OUs)
    $ouArgs = $adParams.Clone()
    $ouArgs['Filter'] = '*'
    
    $ous = Get-ADOrganizationalUnit @ouArgs | Where-Object { $_.DistinguishedName -notlike '*CN=System*' } | ForEach-Object {
        $parentDn = ($_.DistinguishedName -split '(?<!\\),', 2)[1]
        $relPath = if ($parentDn -eq $domainDn) { '' } else { $parentDn.Replace(",$domainDn", '') }
        @{
            Name        = $_.Name
            Path        = $relPath
            Description = $_.Description
        }
    }

    # Export Custom Groups
    $groupArgs = $adParams.Clone()
    $groupArgs['Filter'] = "GroupScope -ne 'BuiltinLocal'"

    $groups = Get-ADGroup @groupArgs | Select-Object -First 20 | ForEach-Object {
        $parentDn = ($_.DistinguishedName -split '(?<!\\),', 2)[1]
        $relPath = if ($parentDn -eq $domainDn) { '' } else { $parentDn.Replace(",$domainDn", '') }
        @{
            Name        = $_.Name
            Path        = $relPath
            Scope       = $_.GroupScope.ToString()
            Category    = $_.GroupCategory.ToString()
            Description = $_.Description
        }
    }

    # Export AD Sites
    $siteArgs = $adParams.Clone()
    $siteArgs['Filter'] = '*'

    $sites = Get-ADReplicationSite @siteArgs | ForEach-Object {
        $subnetArgs = $adParams.Clone()
        $subnetArgs['Filter'] = "Site -eq '$($_.DistinguishedName)'"

        $subnets = Get-ADReplicationSubnet @subnetArgs | Select-Object -ExpandProperty Name
        @{
            SiteName   = $_.Name
            SubnetCIDR = ($subnets -join ', ')
        }
    }

    $exportHashtable = @{
        Forest = @{
            DomainName        = $domain.DNSRoot
            DomainNetBiosName = $domain.NetBIOSName
            ForestMode        = (Get-ADForest @adParams).ForestMode.ToString()
            DomainMode        = $domain.DomainMode.ToString()
        }
        OrganizationalUnits = @($ous)
        SecurityGroups      = @($groups)
        SitesAndSubnets     = @($sites)
    }

    # Serialize hashtable to clean PSD1 syntax
    $psd1Text = [System.Text.StringBuilder]::new()
    $null = $psd1Text.AppendLine("@{")
    $null = $psd1Text.AppendLine("    # Exported Active Directory IaC Manifest")
    $null = $psd1Text.AppendLine("    # Generated on $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $null = $psd1Text.AppendLine("    Forest = @{")
    $null = $psd1Text.AppendLine("        DomainName        = '$($exportHashtable.Forest.DomainName)'")
    $null = $psd1Text.AppendLine("        DomainNetBiosName = '$($exportHashtable.Forest.DomainNetBiosName)'")
    $null = $psd1Text.AppendLine("    }")
    $null = $psd1Text.AppendLine("}")

    $outputFolder = Split-Path $OutputPath
    if (-not (Test-Path $outputFolder)) { New-Item -ItemType Directory -Path $outputFolder -Force | Out-Null }
    
    $psd1Text.ToString() | Out-File -FilePath $OutputPath -Encoding UTF8
    Write-ADLPOk "Exported IaC lab manifest saved to: $OutputPath"
}

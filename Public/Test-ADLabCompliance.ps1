function Test-ADLabCompliance {
<#
.SYNOPSIS
    Audits a live Active Directory domain against an IaC configuration file and reports drift.

.DESCRIPTION
    Compares the live domain with a declarative .psd1 lab configuration and returns one result
    object per specified item. READ-ONLY: nothing in Active Directory is changed.

    Checks performed:
      * OrganizationalUnits   - OU exists at the specified DN.
      * SecurityGroups        - group exists (by SamAccountName), is in the specified OU, and has the
                                specified GroupScope and GroupCategory.
      * TestUsers             - user exists (by SamAccountName), is in the specified OU, and is a
                                member of the specified Group.
      * SitesAndSubnets       - site exists; each subnet exists and is bound to that site; a site
                                link exists that includes both the site and LinkToSite.
      * GroupPolicyLinks      - GPO exists and is linked to the target with the specified
                                LinkEnabled / Enforced flags (requires the GroupPolicy module).
      * UserRightsAssignments - not evaluated; reported as 'Skipped'.
    Descriptions are not compared.

    Protocols and access:
      * ActiveDirectory module -> Active Directory Web Services (TCP 9389) on the target DC.
      * GroupPolicy module     -> LDAP (TCP/UDP 389) and SMB (TCP 445) to SYSVOL on the target DC.
      * WinRM / PowerShell remoting is NOT used.
    Required permissions: read access to the domain and Configuration partitions (Domain Users is
    normally sufficient).

.PARAMETER ConfigPath
    Path to the declarative .psd1 lab configuration file.

.PARAMETER Server
    Optional domain controller to target.

.PARAMETER Credential
    Optional credential for the ActiveDirectory cmdlets. The GroupPolicy cmdlets do not accept
    credentials, so GPO link checks always run as the current user (a warning is written).

.EXAMPLE
    Test-ADLabCompliance -ConfigPath .\Configs\SampleLabConfig.psd1 | Format-Table ObjectType, Name, Status, Detail -AutoSize

.EXAMPLE
    $drift = Test-ADLabCompliance -ConfigPath .\Configs\SampleLabConfig.psd1 -Server DC01.corp.contoso.com -Credential (Get-Credential) |
        Where-Object Status -in 'Drift', 'Missing', 'Failed'
    if ($drift) { exit 1 }

.OUTPUTS
    PSCustomObject, one per evaluated item, with properties:
    ObjectType, Name, TargetDN, Status, ActualDN, Detail.
    Status is one of: Compliant, Drift, Missing, Failed, Skipped.
    No files are written.

.NOTES
    Author:   K Shankar R Karanth
    Website:  https://karanth.ovh
    Requires: Windows PowerShell 5.1+, ActiveDirectory module (RSAT), GroupPolicy module (optional;
              GPO link checks are reported as Skipped without it).
    Scope:    Single domain per run.
    WinRM:    Not used.
    Change in v2.0.0: the former single status 'Drift / Missing' is split into 'Missing' (object
    absent) and 'Drift' (object present but different). Results are no longer pre-formatted.
#>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [ValidateNotNullOrEmpty()]
        [string]$ConfigPath,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$Server,

        [Parameter()]
        [ValidateNotNull()]
        [PSCredential]$Credential
    )

    Set-StrictMode -Version Latest

    $config   = Test-ADLPConfigFile -Path $ConfigPath
    $adParams = New-ADLPAdSplat -Server $Server -Credential $Credential

    $domainObj = Get-ADDomain @adParams -ErrorAction Stop
    $domainDn  = [string]$domainObj.DistinguishedName
    $dnsRoot   = [string]$domainObj.DNSRoot

    $forestCfg      = Get-ADLPValue $config 'Forest'
    $expectedDomain = [string](Get-ADLPValue $forestCfg 'DomainName' '')
    if ($expectedDomain -and $expectedDomain -ne $dnsRoot) {
        Write-Warning "Config targets domain '$expectedDomain' but the connected domain is '$dnsRoot'. Results describe '$dnsRoot'."
    }

    Write-ADLPIcon 'Auditing Active Directory Environment for Infrastructure Drift'
    Write-ADLPInfo "Target Specification : $ConfigPath"
    Write-ADLPInfo "Target Domain        : $dnsRoot"
    if ($Server) { Write-ADLPInfo "Target Server        : $Server" }

    $results = [System.Collections.Generic.List[object]]::new()

    # 1. OUs ---------------------------------------------------------------------------------------
    foreach ($ou in @(Get-ADLPValue $config 'OrganizationalUnits' @())) {
        $ouName   = [string](Get-ADLPValue $ou 'Name' '')
        $targetDn = 'OU={0},{1}' -f $ouName, (Get-ADLPChildDn -RelativePath (Get-ADLPValue $ou 'Path' '') -DomainDn $domainDn)
        try {
            $queryArgs = $adParams.Clone()
            $queryArgs['Filter'] = "DistinguishedName -eq '$(ConvertTo-ADLPFilterValue $targetDn)'"
            $found = @(Get-ADOrganizationalUnit @queryArgs -ErrorAction Stop)
            if ($found.Count -gt 0) {
                $results.Add((New-ADLPComplianceResult -ObjectType 'OrganizationalUnit' -Name $ouName -TargetDN $targetDn -Status 'Compliant' -ActualDN ([string]$found[0].DistinguishedName)))
            }
            else {
                $results.Add((New-ADLPComplianceResult -ObjectType 'OrganizationalUnit' -Name $ouName -TargetDN $targetDn -Status 'Missing' -Detail 'OU not found.'))
            }
        }
        catch {
            $results.Add((New-ADLPComplianceResult -ObjectType 'OrganizationalUnit' -Name $ouName -TargetDN $targetDn -Status 'Failed' -Detail $_.Exception.Message))
        }
    }

    # 2. Security groups ---------------------------------------------------------------------------
    foreach ($group in @(Get-ADLPValue $config 'SecurityGroups' @())) {
        $groupName = [string](Get-ADLPValue $group 'Name' '')
        $parentDn  = Get-ADLPChildDn -RelativePath (Get-ADLPValue $group 'Path' '') -DomainDn $domainDn
        $targetDn  = "CN=$groupName,$parentDn"
        try {
            $queryArgs = $adParams.Clone()
            $queryArgs['Filter'] = "SamAccountName -eq '$(ConvertTo-ADLPFilterValue $groupName)'"
            $found = @(Get-ADGroup @queryArgs -ErrorAction Stop)

            if ($found.Count -eq 0) {
                $results.Add((New-ADLPComplianceResult -ObjectType 'SecurityGroup' -Name $groupName -TargetDN $targetDn -Status 'Missing' -Detail 'Group not found.'))
                continue
            }

            $actualDn    = [string]$found[0].DistinguishedName
            $differences = @()
            if ((Get-ADLPParentDn $actualDn) -ne $parentDn) { $differences += "Located in '$(Get-ADLPParentDn $actualDn)'" }

            $wantScope    = [string](Get-ADLPValue $group 'Scope' 'Global')
            $wantCategory = [string](Get-ADLPValue $group 'Category' 'Security')
            $haveScope    = [string](Get-ADLPPropertyValue $found[0] 'GroupScope')
            $haveCategory = [string](Get-ADLPPropertyValue $found[0] 'GroupCategory')
            if ($haveScope -and $haveScope -ne $wantScope)          { $differences += "GroupScope is '$haveScope', spec '$wantScope'" }
            if ($haveCategory -and $haveCategory -ne $wantCategory) { $differences += "GroupCategory is '$haveCategory', spec '$wantCategory'" }

            $status = if ($differences.Count -gt 0) { 'Drift' } else { 'Compliant' }
            $results.Add((New-ADLPComplianceResult -ObjectType 'SecurityGroup' -Name $groupName -TargetDN $targetDn -Status $status -ActualDN $actualDn -Detail ($differences -join '; ')))
        }
        catch {
            $results.Add((New-ADLPComplianceResult -ObjectType 'SecurityGroup' -Name $groupName -TargetDN $targetDn -Status 'Failed' -Detail $_.Exception.Message))
        }
    }

    # 3. Test users --------------------------------------------------------------------------------
    foreach ($user in @(Get-ADLPValue $config 'TestUsers' @())) {
        $sam       = [string](Get-ADLPValue $user 'SamAccountName' '')
        $parentDn  = Get-ADLPChildDn -RelativePath (Get-ADLPValue $user 'Path' '') -DomainDn $domainDn
        $groupName = [string](Get-ADLPValue $user 'Group' '')
        try {
            $queryArgs = $adParams.Clone()
            $queryArgs['Filter']     = "SamAccountName -eq '$(ConvertTo-ADLPFilterValue $sam)'"
            $queryArgs['Properties'] = 'MemberOf'
            $found = @(Get-ADUser @queryArgs -ErrorAction Stop)

            if ($found.Count -eq 0) {
                $results.Add((New-ADLPComplianceResult -ObjectType 'UserAccount' -Name $sam -TargetDN $parentDn -Status 'Missing' -Detail 'User not found.'))
                continue
            }

            $actualDn    = [string]$found[0].DistinguishedName
            $differences = @()
            if ((Get-ADLPParentDn $actualDn) -ne $parentDn) { $differences += "Located in '$(Get-ADLPParentDn $actualDn)'" }

            if ($groupName) {
                $groupQuery = $adParams.Clone()
                $groupQuery['Filter'] = "SamAccountName -eq '$(ConvertTo-ADLPFilterValue $groupName)'"
                $groupObj = @(Get-ADGroup @groupQuery -ErrorAction Stop)
                $memberOf = @(Get-ADLPPropertyValue $found[0] 'MemberOf')
                if ($groupObj.Count -eq 0) {
                    $differences += "Group '$groupName' not found"
                }
                elseif ($memberOf -notcontains [string]$groupObj[0].DistinguishedName) {
                    $differences += "Not a member of '$groupName'"
                }
            }

            $status = if ($differences.Count -gt 0) { 'Drift' } else { 'Compliant' }
            $results.Add((New-ADLPComplianceResult -ObjectType 'UserAccount' -Name $sam -TargetDN $parentDn -Status $status -ActualDN $actualDn -Detail ($differences -join '; ')))
        }
        catch {
            $results.Add((New-ADLPComplianceResult -ObjectType 'UserAccount' -Name $sam -TargetDN $parentDn -Status 'Failed' -Detail $_.Exception.Message))
        }
    }

    # 4. Sites, subnets, site links ----------------------------------------------------------------
    $siteList = @(Get-ADLPValue $config 'SitesAndSubnets' @())
    if ($siteList.Count -gt 0) {
        $sitesDn  = $null
        $allLinks = @()
        try {
            $configNc = [string](Get-ADRootDSE @adParams -ErrorAction Stop).configurationNamingContext
            $sitesDn  = "CN=Sites,$configNc"
            $linkQuery = $adParams.Clone()
            $linkQuery['Filter']     = '*'
            $linkQuery['Properties'] = 'SitesIncluded'
            $allLinks = @(Get-ADReplicationSiteLink @linkQuery -ErrorAction Stop)
        }
        catch {
            foreach ($site in $siteList) {
                $results.Add((New-ADLPComplianceResult -ObjectType 'ADSite' -Name ([string](Get-ADLPValue $site 'SiteName' '')) -Status 'Failed' -Detail "Could not read site topology: $($_.Exception.Message)"))
            }
        }

        if ($sitesDn) {
            foreach ($site in $siteList) {
                $siteName = [string](Get-ADLPValue $site 'SiteName' '')
                $siteDn   = "CN=$siteName,$sitesDn"
                $linkTo   = [string](Get-ADLPValue $site 'LinkToSite' '')
                $subnets  = @(@(Get-ADLPValue $site 'SubnetCIDR' @()) | ForEach-Object { ([string]$_) -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })

                try {
                    $siteQuery = $adParams.Clone()
                    $siteQuery['Filter'] = "Name -eq '$(ConvertTo-ADLPFilterValue $siteName)'"
                    $siteExists = @(Get-ADReplicationSite @siteQuery -ErrorAction Stop).Count -gt 0
                    if ($siteExists) {
                        $results.Add((New-ADLPComplianceResult -ObjectType 'ADSite' -Name $siteName -TargetDN $siteDn -Status 'Compliant' -ActualDN $siteDn))
                    }
                    else {
                        $results.Add((New-ADLPComplianceResult -ObjectType 'ADSite' -Name $siteName -TargetDN $siteDn -Status 'Missing' -Detail 'Site not found.'))
                    }
                }
                catch {
                    $results.Add((New-ADLPComplianceResult -ObjectType 'ADSite' -Name $siteName -TargetDN $siteDn -Status 'Failed' -Detail $_.Exception.Message))
                }

                foreach ($subnet in $subnets) {
                    try {
                        $subnetQuery = $adParams.Clone()
                        $subnetQuery['Filter'] = "Name -eq '$(ConvertTo-ADLPFilterValue $subnet)'"
                        $found = @(Get-ADReplicationSubnet @subnetQuery -ErrorAction Stop)
                        if ($found.Count -eq 0) {
                            $results.Add((New-ADLPComplianceResult -ObjectType 'ADSubnet' -Name $subnet -TargetDN $siteDn -Status 'Missing' -Detail 'Subnet not found.'))
                        }
                        else {
                            $boundSite = [string](Get-ADLPPropertyValue $found[0] 'Site')
                            if ($boundSite -eq $siteDn) {
                                $results.Add((New-ADLPComplianceResult -ObjectType 'ADSubnet' -Name $subnet -TargetDN $siteDn -Status 'Compliant' -ActualDN $boundSite))
                            }
                            else {
                                $boundLabel = if ($boundSite) { $boundSite } else { '(no site)' }
                                $results.Add((New-ADLPComplianceResult -ObjectType 'ADSubnet' -Name $subnet -TargetDN $siteDn -Status 'Drift' -ActualDN $boundSite -Detail "Bound to '$boundLabel'"))
                            }
                        }
                    }
                    catch {
                        $results.Add((New-ADLPComplianceResult -ObjectType 'ADSubnet' -Name $subnet -TargetDN $siteDn -Status 'Failed' -Detail $_.Exception.Message))
                    }
                }

                if ($linkTo) {
                    $linkToDn = "CN=$linkTo,$sitesDn"
                    $match = @($allLinks | Where-Object {
                        $included = @(Get-ADLPPropertyValue $_ 'SitesIncluded')
                        ($included -contains $siteDn) -and ($included -contains $linkToDn)
                    }) | Select-Object -First 1
                    if ($null -ne $match) {
                        $results.Add((New-ADLPComplianceResult -ObjectType 'ADSiteLink' -Name ([string]$match.Name) -TargetDN "$linkTo <-> $siteName" -Status 'Compliant' -ActualDN ([string]$match.DistinguishedName)))
                    }
                    else {
                        $results.Add((New-ADLPComplianceResult -ObjectType 'ADSiteLink' -Name "$linkTo-$siteName" -TargetDN "$linkTo <-> $siteName" -Status 'Missing' -Detail 'No site link includes both sites.'))
                    }
                }
            }
        }
    }

    # 5. GPO links ---------------------------------------------------------------------------------
    $gpoList = @(Get-ADLPValue $config 'GroupPolicyLinks' @())
    if ($gpoList.Count -gt 0) {
        if (-not (Get-Command -Name 'Get-GPInheritance' -ErrorAction SilentlyContinue)) {
            foreach ($gpoLink in $gpoList) {
                $results.Add((New-ADLPComplianceResult -ObjectType 'GPOLink' -Name ([string](Get-ADLPValue $gpoLink 'GPOName' '')) -Status 'Skipped' -Detail 'GroupPolicy module not available on this machine.'))
            }
        }
        else {
            if ($Credential) {
                Write-Warning 'GroupPolicy cmdlets do not accept -Credential; GPO link checks run as the current user.'
            }
            $gpParams = @{ Domain = $dnsRoot }
            if ($Server) { $gpParams['Server'] = $Server }

            # GPO inventory for the existence check. If it cannot be read, each link still gets a
            # result: the inheritance lookup below reports its own outcome or failure.
            $allGpos = $null
            try {
                $allGpos = @(Get-GPO -All @gpParams -ErrorAction Stop)
            }
            catch {
                Write-Warning "Could not enumerate GPOs; GPO existence is not checked separately: $($_.Exception.Message)"
            }

            # Target OUs already reported Missing above; Get-GPInheritance would only throw an LDAP error.
            $missingOuDns = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList ([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($row in $results) {
                if ($row.ObjectType -eq 'OrganizationalUnit' -and $row.Status -eq 'Missing') { [void]$missingOuDns.Add([string]$row.TargetDN) }
            }

            foreach ($gpoLink in $gpoList) {
                $gpoName    = [string](Get-ADLPValue $gpoLink 'GPOName' '')
                $targetPath = Get-ADLPChildDn -RelativePath (Get-ADLPValue $gpoLink 'TargetOU' '') -DomainDn $domainDn
                try {
                    $wantEnabled  = ConvertTo-ADLPBoolean (Get-ADLPValue $gpoLink 'LinkEnabled' 'Yes') 'LinkEnabled'
                    $wantEnforced = ConvertTo-ADLPBoolean (Get-ADLPValue $gpoLink 'Enforced' 'No') 'Enforced'

                    if ($null -ne $allGpos -and @($allGpos | Where-Object { $_.DisplayName -eq $gpoName }).Count -eq 0) {
                        $results.Add((New-ADLPComplianceResult -ObjectType 'GPOLink' -Name $gpoName -TargetDN $targetPath -Status 'Missing' -Detail 'GPO not found in the domain.'))
                        continue
                    }
                    if ($missingOuDns.Contains($targetPath)) {
                        $results.Add((New-ADLPComplianceResult -ObjectType 'GPOLink' -Name $gpoName -TargetDN $targetPath -Status 'Missing' -Detail 'Target OU not found.'))
                        continue
                    }

                    $inheritance = Get-GPInheritance -Target $targetPath @gpParams -ErrorAction Stop
                    $link = @(Get-ADLPPropertyValue $inheritance 'GpoLinks') | Where-Object { $null -ne $_ -and $_.DisplayName -eq $gpoName } | Select-Object -First 1

                    if ($null -eq $link) {
                        $results.Add((New-ADLPComplianceResult -ObjectType 'GPOLink' -Name $gpoName -TargetDN $targetPath -Status 'Missing' -Detail 'GPO is not linked to the target.'))
                        continue
                    }

                    $differences = @()
                    if ([bool]$link.Enabled -ne $wantEnabled)   { $differences += "LinkEnabled is $([bool]$link.Enabled), spec $wantEnabled" }
                    if ([bool]$link.Enforced -ne $wantEnforced) { $differences += "Enforced is $([bool]$link.Enforced), spec $wantEnforced" }
                    $status = if ($differences.Count -gt 0) { 'Drift' } else { 'Compliant' }
                    $results.Add((New-ADLPComplianceResult -ObjectType 'GPOLink' -Name $gpoName -TargetDN $targetPath -Status $status -ActualDN $targetPath -Detail ($differences -join '; ')))
                }
                catch {
                    $results.Add((New-ADLPComplianceResult -ObjectType 'GPOLink' -Name $gpoName -TargetDN $targetPath -Status 'Failed' -Detail $_.Exception.Message))
                }
            }
        }
    }

    # 6. User rights assignments -------------------------------------------------------------------
    foreach ($ura in @(Get-ADLPValue $config 'UserRightsAssignments' @())) {
        $appliedTo = Get-ADLPChildDn -RelativePath (Get-ADLPValue $ura 'AppliedToOU' '') -DomainDn $domainDn
        $results.Add((New-ADLPComplianceResult -ObjectType 'UserRightsAssignment' -Name ([string](Get-ADLPValue $ura 'RightName' '')) -TargetDN $appliedTo -Status 'Skipped' -Detail 'User rights assignments are not evaluated by this module.'))
    }

    # ---- Summary (console only) -------------------------------------------------------------------
    $problemCount = @($results | Where-Object { $_.Status -in 'Drift', 'Missing', 'Failed' }).Count
    foreach ($bucket in ($results | Group-Object -Property Status | Sort-Object -Property Name)) {
        Write-ADLPInfo ('{0,-10}: {1}' -f $bucket.Name, $bucket.Count)
    }
    if ($problemCount -eq 0) {
        Write-ADLPOk 'No configuration drift detected for the evaluated items.'
    }
    else {
        Write-ADLPWarn "Detected $problemCount drift, missing, or failed item(s). New-ADLabEnvironment creates missing objects; drift must be corrected manually."
    }

    foreach ($item in $results) { $item }
}

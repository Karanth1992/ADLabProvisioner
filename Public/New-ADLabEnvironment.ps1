function New-ADLabEnvironment {
<#
.SYNOPSIS
    Declaratively provisions an Active Directory lab environment from an IaC configuration file.

.DESCRIPTION
    Reads a declarative PowerShell data file (.psd1) describing OUs, security groups, test users,
    group memberships, AD sites, subnets, site links and GPO links, and creates whatever is missing.

    MAKES CHANGES to Active Directory. Supports -WhatIf and -Confirm.

    Behaviour:
      * Create-only. Existing objects are never modified, moved, or deleted. When an existing object
        differs from the spec (wrong OU, subnet bound to another site, GPO link flags differ) it is
        reported with Result 'Drift' and left untouched. Use Test-ADLabCompliance to review drift.
      * Domain guard. If the config contains Forest.DomainName and it does not match the DNS root of
        the target domain, the run stops before any change unless -AllowDomainMismatch is given.
      * Per-object isolation. A failure on one object is recorded as Result 'Failed' and the run
        continues with the next object.
      * GroupPolicyLinks link EXISTING GPOs only; GPOs are never created.
      * UserRightsAssignments are documentation only and are NOT applied. Each entry is reported
        with Result 'Skipped'.

    Protocols and access:
      * ActiveDirectory module -> Active Directory Web Services (TCP 9389) on the target DC.
      * GroupPolicy module     -> LDAP (TCP/UDP 389) and SMB (TCP 445) to SYSVOL on the target DC.
      * WinRM / PowerShell remoting is NOT used.

    Required permissions: rights to create OUs, groups, users, group memberships and GPO links in the
    target paths, plus rights to create site/subnet/site-link objects in the Configuration partition
    (typically Enterprise Admins for sites). Local elevation is not required.

.PARAMETER ConfigPath
    Path to the declarative .psd1 lab configuration file.

.PARAMETER DefaultPassword
    Initial password applied to every test user created in this run. Mandatory; when omitted
    interactively PowerShell prompts for it as a masked SecureString. Never stored or written out.

.PARAMETER Server
    Optional domain controller to target. Used for both ActiveDirectory and GroupPolicy cmdlets.
    Default: the domain's PDC emulator, so every step talks to the same DC and objects created
    earlier in the run are visible to later steps without waiting for replication.

.PARAMETER Credential
    Optional credential for the ActiveDirectory cmdlets. The GroupPolicy cmdlets do not accept
    credentials, so the GPO link step always runs as the current user (a warning is written).

.PARAMETER NoChangePasswordAtLogon
    Create users without the 'User must change password at next logon' flag. By default the flag
    is set so the shared initial password must be replaced on first use.

.PARAMETER AllowDomainMismatch
    Continue even when Forest.DomainName in the config does not match the target domain.

.EXAMPLE
    New-ADLabEnvironment -ConfigPath .\Configs\SampleLabConfig.psd1 -WhatIf

    Prompts for the initial password, then shows every action that would be taken without changing AD.

.EXAMPLE
    $pw = Read-Host -AsSecureString 'Initial lab password'
    $results = New-ADLabEnvironment -ConfigPath .\Configs\SampleLabConfig.psd1 -DefaultPassword $pw
    $results | Where-Object Result -in 'Failed', 'Drift' | Format-Table ObjectType, Name, Result, Detail

.EXAMPLE
    New-ADLabEnvironment -ConfigPath .\Configs\SampleLabConfig.psd1 -DefaultPassword $pw -Server DC01.corp.contoso.com -Credential (Get-Credential)

.OUTPUTS
    PSCustomObject, one per evaluated item, with properties:
    Timestamp, ObjectType, Name, Target, IntendedAction, Result, Detail.
    Result is one of: Created, AlreadyExists, Drift, WhatIf, Skipped, Failed.
    No files are written.

.NOTES
    Author:   K Shankar R Karanth
    Website:  https://karanth.ovh
    Requires: Windows PowerShell 5.1+, ActiveDirectory module (RSAT), GroupPolicy module (optional;
              the GPO link step is skipped without it).
    Scope:    Single domain per run.
    WinRM:    Not used.
#>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [ValidateNotNullOrEmpty()]
        [string]$ConfigPath,

        [Parameter(Mandatory = $true)]
        [ValidateNotNull()]
        [SecureString]$DefaultPassword,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$Server,

        [Parameter()]
        [ValidateNotNull()]
        [PSCredential]$Credential,

        [Parameter()]
        [switch]$NoChangePasswordAtLogon,

        [Parameter()]
        [switch]$AllowDomainMismatch
    )

    Set-StrictMode -Version Latest

    $config   = Test-ADLPConfigFile -Path $ConfigPath
    $adParams = New-ADLPAdSplat -Server $Server -Credential $Credential

    $domainObj = Get-ADDomain @adParams -ErrorAction Stop
    $domainDn  = [string]$domainObj.DistinguishedName
    $dnsRoot   = [string]$domainObj.DNSRoot

    # Pin every call (AD and GroupPolicy) to one DC so objects created earlier in the run are
    # visible to later steps without waiting for replication. Default: the PDC emulator.
    if (-not $Server) {
        $pdc = [string](Get-ADLPPropertyValue $domainObj 'PDCEmulator')
        if ($pdc) {
            $Server = $pdc
            $adParams['Server'] = $pdc
            Write-Verbose "No -Server given; pinning all operations to PDC emulator '$pdc'."
        }
    }

    # ---- Domain guard -------------------------------------------------------------------------
    $forestCfg      = Get-ADLPValue $config 'Forest'
    $expectedDomain = [string](Get-ADLPValue $forestCfg 'DomainName' '')
    if ([string]::IsNullOrWhiteSpace($expectedDomain)) {
        Write-Warning "Config has no Forest.DomainName; cannot verify that '$dnsRoot' is the intended target domain."
    }
    elseif ($expectedDomain -ne $dnsRoot) {
        $message = "Config targets domain '$expectedDomain' but the connected domain is '$dnsRoot'."
        if (-not $AllowDomainMismatch) {
            throw "$message No changes were made. Re-run with -Server pointing at the correct domain, or use -AllowDomainMismatch to override."
        }
        Write-Warning "$message Continuing because -AllowDomainMismatch was specified."
    }

    $declined = if ($WhatIfPreference) { 'WhatIf' } else { 'Skipped' }
    $results  = [System.Collections.Generic.List[object]]::new()
    # OUs that do not exist and were not created this run (WhatIf / Confirm declined).
    $pendingOuDns = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    Write-ADLPIcon 'Provisioning Active Directory Infrastructure from IaC'
    Write-ADLPInfo "Target Domain : $dnsRoot ($domainDn)"
    if ($Server) { Write-ADLPInfo "Target Server : $Server" }

    # =========================================================================
    # 1. Organizational Units
    # =========================================================================
    $ouList = @(Get-ADLPValue $config 'OrganizationalUnits' @())
    if ($ouList.Count -gt 0) {
        Write-ADLPIcon 'Step 1: Organizational Units'

        foreach ($ou in $ouList) {
            $ouName   = [string](Get-ADLPValue $ou 'Name' '')
            $parentDn = Get-ADLPChildDn -RelativePath (Get-ADLPValue $ou 'Path' '') -DomainDn $domainDn
            $targetDn = "OU=$ouName,$parentDn"

            try {
                if ([string]::IsNullOrWhiteSpace($ouName)) { throw "OU entry is missing the required 'Name' key." }

                $queryArgs = $adParams.Clone()
                $queryArgs['Filter'] = "DistinguishedName -eq '$(ConvertTo-ADLPFilterValue $targetDn)'"

                if (@(Get-ADOrganizationalUnit @queryArgs -ErrorAction Stop).Count -gt 0) {
                    Add-ADLPProvisionResult -List $results -ObjectType 'OrganizationalUnit' -Name $ouName -Target $targetDn -IntendedAction 'Create' -Result 'AlreadyExists'
                }
                elseif ($PSCmdlet.ShouldProcess($targetDn, 'Create Organizational Unit')) {
                    $createArgs = $adParams.Clone()
                    $createArgs['Name'] = $ouName
                    $createArgs['Path'] = $parentDn
                    $createArgs['ProtectedFromAccidentalDeletion'] = $false
                    $description = [string](Get-ADLPValue $ou 'Description' '')
                    if ($description) { $createArgs['Description'] = $description }

                    New-ADOrganizationalUnit @createArgs -ErrorAction Stop
                    Add-ADLPProvisionResult -List $results -ObjectType 'OrganizationalUnit' -Name $ouName -Target $targetDn -IntendedAction 'Create' -Result 'Created'
                }
                else {
                    $null = $pendingOuDns.Add($targetDn)
                    Add-ADLPProvisionResult -List $results -ObjectType 'OrganizationalUnit' -Name $ouName -Target $targetDn -IntendedAction 'Create' -Result $declined
                }
            }
            catch {
                Add-ADLPProvisionResult -List $results -ObjectType 'OrganizationalUnit' -Name $ouName -Target $targetDn -IntendedAction 'Create' -Result 'Failed' -Detail $_.Exception.Message
            }
        }
    }

    # =========================================================================
    # 2. Security Groups
    # =========================================================================
    $groupList = @(Get-ADLPValue $config 'SecurityGroups' @())
    if ($groupList.Count -gt 0) {
        Write-ADLPIcon 'Step 2: Security Groups'

        foreach ($group in $groupList) {
            $groupName = [string](Get-ADLPValue $group 'Name' '')
            $parentDn  = Get-ADLPChildDn -RelativePath (Get-ADLPValue $group 'Path' '') -DomainDn $domainDn
            $targetDn  = "CN=$groupName,$parentDn"

            try {
                if ([string]::IsNullOrWhiteSpace($groupName)) { throw "SecurityGroups entry is missing the required 'Name' key." }

                $queryArgs = $adParams.Clone()
                $queryArgs['Filter'] = "SamAccountName -eq '$(ConvertTo-ADLPFilterValue $groupName)'"
                $existing = @(Get-ADGroup @queryArgs -ErrorAction Stop)

                if ($existing.Count -gt 0) {
                    $actualDn = [string]$existing[0].DistinguishedName
                    if ((Get-ADLPParentDn $actualDn) -ne $parentDn) {
                        Add-ADLPProvisionResult -List $results -ObjectType 'SecurityGroup' -Name $groupName -Target $targetDn -IntendedAction 'Create' -Result 'Drift' -Detail "Exists at '$actualDn'; not moved."
                    }
                    else {
                        Add-ADLPProvisionResult -List $results -ObjectType 'SecurityGroup' -Name $groupName -Target $targetDn -IntendedAction 'Create' -Result 'AlreadyExists'
                    }
                }
                elseif ($PSCmdlet.ShouldProcess($targetDn, 'Create Security Group')) {
                    $createArgs = $adParams.Clone()
                    $createArgs['Name']           = $groupName
                    $createArgs['SamAccountName'] = $groupName
                    $createArgs['GroupScope']     = [string](Get-ADLPValue $group 'Scope' 'Global')
                    $createArgs['GroupCategory']  = [string](Get-ADLPValue $group 'Category' 'Security')
                    $createArgs['Path']           = $parentDn
                    $description = [string](Get-ADLPValue $group 'Description' '')
                    if ($description) { $createArgs['Description'] = $description }

                    New-ADGroup @createArgs -ErrorAction Stop
                    Add-ADLPProvisionResult -List $results -ObjectType 'SecurityGroup' -Name $groupName -Target $targetDn -IntendedAction 'Create' -Result 'Created'
                }
                else {
                    Add-ADLPProvisionResult -List $results -ObjectType 'SecurityGroup' -Name $groupName -Target $targetDn -IntendedAction 'Create' -Result $declined
                }
            }
            catch {
                Add-ADLPProvisionResult -List $results -ObjectType 'SecurityGroup' -Name $groupName -Target $targetDn -IntendedAction 'Create' -Result 'Failed' -Detail $_.Exception.Message
            }
        }
    }

    # =========================================================================
    # 3. Test Users & Group Membership
    # =========================================================================
    $userList = @(Get-ADLPValue $config 'TestUsers' @())
    if ($userList.Count -gt 0) {
        Write-ADLPIcon 'Step 3: Test Accounts'

        foreach ($user in $userList) {
            $sam         = [string](Get-ADLPValue $user 'SamAccountName' '')
            $givenName   = [string](Get-ADLPValue $user 'GivenName' '')
            $surname     = [string](Get-ADLPValue $user 'Surname' '')
            $groupName   = [string](Get-ADLPValue $user 'Group' '')
            $parentDn    = Get-ADLPChildDn -RelativePath (Get-ADLPValue $user 'Path' '') -DomainDn $domainDn
            $displayName = "$givenName $surname".Trim()
            if (-not $displayName) { $displayName = $sam }
            $targetDn    = "CN=$displayName,$parentDn"
            $userDn      = $null

            try {
                if ([string]::IsNullOrWhiteSpace($sam)) { throw "TestUsers entry is missing the required 'SamAccountName' key." }

                $queryArgs = $adParams.Clone()
                $queryArgs['Filter'] = "SamAccountName -eq '$(ConvertTo-ADLPFilterValue $sam)'"
                $existing = @(Get-ADUser @queryArgs -ErrorAction Stop)

                if ($existing.Count -gt 0) {
                    $userDn = [string]$existing[0].DistinguishedName
                    if ((Get-ADLPParentDn $userDn) -ne $parentDn) {
                        Add-ADLPProvisionResult -List $results -ObjectType 'UserAccount' -Name $sam -Target $targetDn -IntendedAction 'Create' -Result 'Drift' -Detail "Exists at '$userDn'; not moved."
                    }
                    else {
                        Add-ADLPProvisionResult -List $results -ObjectType 'UserAccount' -Name $sam -Target $targetDn -IntendedAction 'Create' -Result 'AlreadyExists'
                    }
                }
                elseif ($PSCmdlet.ShouldProcess($targetDn, 'Create User Account')) {
                    $createArgs = $adParams.Clone()
                    $createArgs['SamAccountName']        = $sam
                    $createArgs['Name']                  = $displayName
                    $createArgs['UserPrincipalName']     = "$sam@$dnsRoot"
                    $createArgs['Path']                  = $parentDn
                    $createArgs['AccountPassword']       = $DefaultPassword
                    $createArgs['Enabled']               = $true
                    $createArgs['ChangePasswordAtLogon'] = -not $NoChangePasswordAtLogon
                    $createArgs['PassThru']              = $true
                    if ($givenName) { $createArgs['GivenName'] = $givenName }
                    if ($surname)   { $createArgs['Surname']   = $surname }
                    $description = [string](Get-ADLPValue $user 'Description' '')
                    if ($description) { $createArgs['Description'] = $description }

                    $newUser = New-ADUser @createArgs -ErrorAction Stop
                    $userDn = [string](Get-ADLPPropertyValue $newUser 'DistinguishedName')
                    if (-not $userDn) { $userDn = $targetDn }
                    Add-ADLPProvisionResult -List $results -ObjectType 'UserAccount' -Name $sam -Target $targetDn -IntendedAction 'Create' -Result 'Created'
                }
                else {
                    Add-ADLPProvisionResult -List $results -ObjectType 'UserAccount' -Name $sam -Target $targetDn -IntendedAction 'Create' -Result $declined
                }
            }
            catch {
                Add-ADLPProvisionResult -List $results -ObjectType 'UserAccount' -Name $sam -Target $targetDn -IntendedAction 'Create' -Result 'Failed' -Detail $_.Exception.Message
                continue
            }

            if ([string]::IsNullOrWhiteSpace($groupName)) { continue }

            $membershipName = "$sam -> $groupName"
            try {
                $groupQuery = $adParams.Clone()
                $groupQuery['Filter'] = "SamAccountName -eq '$(ConvertTo-ADLPFilterValue $groupName)'"
                $groupObj = @(Get-ADGroup @groupQuery -ErrorAction Stop)

                if ($groupObj.Count -eq 0) {
                    if ($WhatIfPreference) {
                        Add-ADLPProvisionResult -List $results -ObjectType 'GroupMembership' -Name $membershipName -Target $groupName -IntendedAction 'AddMember' -Result 'WhatIf' -Detail 'Group would be created earlier in this run.'
                    }
                    else {
                        Add-ADLPProvisionResult -List $results -ObjectType 'GroupMembership' -Name $membershipName -Target $groupName -IntendedAction 'AddMember' -Result 'Failed' -Detail "Group '$groupName' not found."
                    }
                    continue
                }

                $groupDn = [string]$groupObj[0].DistinguishedName

                if (-not $userDn) {
                    Add-ADLPProvisionResult -List $results -ObjectType 'GroupMembership' -Name $membershipName -Target $groupDn -IntendedAction 'AddMember' -Result $declined -Detail 'User was not created in this run.'
                    continue
                }

                $memberQuery = $adParams.Clone()
                $memberQuery['Identity']   = $userDn
                $memberQuery['Properties'] = 'MemberOf'
                $userObj  = Get-ADUser @memberQuery -ErrorAction Stop
                $memberOf = @(Get-ADLPPropertyValue $userObj 'MemberOf')

                if ($memberOf -contains $groupDn) {
                    Add-ADLPProvisionResult -List $results -ObjectType 'GroupMembership' -Name $membershipName -Target $groupDn -IntendedAction 'AddMember' -Result 'AlreadyExists'
                }
                elseif ($PSCmdlet.ShouldProcess($membershipName, 'Add User to Group')) {
                    $addArgs = $adParams.Clone()
                    $addArgs['Identity'] = $groupDn
                    $addArgs['Members']  = $userDn
                    Add-ADGroupMember @addArgs -ErrorAction Stop
                    Add-ADLPProvisionResult -List $results -ObjectType 'GroupMembership' -Name $membershipName -Target $groupDn -IntendedAction 'AddMember' -Result 'Created'
                }
                else {
                    Add-ADLPProvisionResult -List $results -ObjectType 'GroupMembership' -Name $membershipName -Target $groupDn -IntendedAction 'AddMember' -Result $declined
                }
            }
            catch {
                Add-ADLPProvisionResult -List $results -ObjectType 'GroupMembership' -Name $membershipName -Target $groupName -IntendedAction 'AddMember' -Result 'Failed' -Detail $_.Exception.Message
            }
        }
    }

    # =========================================================================
    # 4. AD Sites, Subnets & Site Links
    # =========================================================================
    $siteList = @(Get-ADLPValue $config 'SitesAndSubnets' @())
    if ($siteList.Count -gt 0) {
        Write-ADLPIcon 'Step 4: Sites, Subnets & Site Links'

        $configNc = [string](Get-ADRootDSE @adParams -ErrorAction Stop).configurationNamingContext
        $sitesDn  = "CN=Sites,$configNc"

        foreach ($site in $siteList) {
            $siteName = [string](Get-ADLPValue $site 'SiteName' '')
            $siteDn   = "CN=$siteName,$sitesDn"
            $linkTo   = [string](Get-ADLPValue $site 'LinkToSite' '')
            # SubnetCIDR may be a single string, an array, or a legacy comma-separated string.
            $subnets  = @(@(Get-ADLPValue $site 'SubnetCIDR' @()) | ForEach-Object { ([string]$_) -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })

            if ([string]::IsNullOrWhiteSpace($siteName)) {
                Add-ADLPProvisionResult -List $results -ObjectType 'ADSite' -Name '' -IntendedAction 'Create' -Result 'Failed' -Detail "SitesAndSubnets entry is missing the required 'SiteName' key."
                continue
            }

            try {
                $siteQuery = $adParams.Clone()
                $siteQuery['Filter'] = "Name -eq '$(ConvertTo-ADLPFilterValue $siteName)'"

                if (@(Get-ADReplicationSite @siteQuery -ErrorAction Stop).Count -gt 0) {
                    Add-ADLPProvisionResult -List $results -ObjectType 'ADSite' -Name $siteName -Target $siteDn -IntendedAction 'Create' -Result 'AlreadyExists'
                }
                elseif ($PSCmdlet.ShouldProcess($siteDn, 'Create AD Replication Site')) {
                    $createArgs = $adParams.Clone()
                    $createArgs['Name'] = $siteName
                    New-ADReplicationSite @createArgs -ErrorAction Stop
                    Add-ADLPProvisionResult -List $results -ObjectType 'ADSite' -Name $siteName -Target $siteDn -IntendedAction 'Create' -Result 'Created'
                }
                else {
                    Add-ADLPProvisionResult -List $results -ObjectType 'ADSite' -Name $siteName -Target $siteDn -IntendedAction 'Create' -Result $declined
                }
            }
            catch {
                Add-ADLPProvisionResult -List $results -ObjectType 'ADSite' -Name $siteName -Target $siteDn -IntendedAction 'Create' -Result 'Failed' -Detail $_.Exception.Message
                continue
            }

            foreach ($subnet in $subnets) {
                try {
                    $subnetQuery = $adParams.Clone()
                    $subnetQuery['Filter'] = "Name -eq '$(ConvertTo-ADLPFilterValue $subnet)'"
                    $existingSubnet = @(Get-ADReplicationSubnet @subnetQuery -ErrorAction Stop)

                    if ($existingSubnet.Count -gt 0) {
                        $boundSite = [string](Get-ADLPPropertyValue $existingSubnet[0] 'Site')
                        if ($boundSite -ne $siteDn) {
                            $boundLabel = if ($boundSite) { $boundSite } else { '(no site)' }
                            Add-ADLPProvisionResult -List $results -ObjectType 'ADSubnet' -Name $subnet -Target $siteName -IntendedAction 'Create' -Result 'Drift' -Detail "Bound to '$boundLabel'; not changed."
                        }
                        else {
                            Add-ADLPProvisionResult -List $results -ObjectType 'ADSubnet' -Name $subnet -Target $siteName -IntendedAction 'Create' -Result 'AlreadyExists'
                        }
                    }
                    elseif ($PSCmdlet.ShouldProcess($subnet, "Create subnet bound to site $siteName")) {
                        $createArgs = $adParams.Clone()
                        $createArgs['Name'] = $subnet
                        $createArgs['Site'] = $siteName
                        New-ADReplicationSubnet @createArgs -ErrorAction Stop
                        Add-ADLPProvisionResult -List $results -ObjectType 'ADSubnet' -Name $subnet -Target $siteName -IntendedAction 'Create' -Result 'Created'
                    }
                    else {
                        Add-ADLPProvisionResult -List $results -ObjectType 'ADSubnet' -Name $subnet -Target $siteName -IntendedAction 'Create' -Result $declined
                    }
                }
                catch {
                    Add-ADLPProvisionResult -List $results -ObjectType 'ADSubnet' -Name $subnet -Target $siteName -IntendedAction 'Create' -Result 'Failed' -Detail $_.Exception.Message
                }
            }

            if ([string]::IsNullOrWhiteSpace($linkTo)) { continue }

            $linkName = "$linkTo-$siteName"
            try {
                $linkQuery = $adParams.Clone()
                $linkQuery['Filter']     = '*'
                $linkQuery['Properties'] = 'SitesIncluded'
                $linkToDn = "CN=$linkTo,$sitesDn"

                $existingLink = @(Get-ADReplicationSiteLink @linkQuery -ErrorAction Stop | Where-Object {
                    $included = @(Get-ADLPPropertyValue $_ 'SitesIncluded')
                    ($included -contains $siteDn) -and ($included -contains $linkToDn)
                })

                if ($existingLink.Count -gt 0) {
                    Add-ADLPProvisionResult -List $results -ObjectType 'ADSiteLink' -Name ([string]$existingLink[0].Name) -Target "$linkTo <-> $siteName" -IntendedAction 'Create' -Result 'AlreadyExists'
                }
                elseif ($PSCmdlet.ShouldProcess($linkName, "Create IP site link between $linkTo and $siteName")) {
                    $createArgs = $adParams.Clone()
                    $createArgs['Name']                       = $linkName
                    $createArgs['SitesIncluded']              = @($linkTo, $siteName)
                    $createArgs['InterSiteTransportProtocol'] = 'IP'
                    New-ADReplicationSiteLink @createArgs -ErrorAction Stop
                    Add-ADLPProvisionResult -List $results -ObjectType 'ADSiteLink' -Name $linkName -Target "$linkTo <-> $siteName" -IntendedAction 'Create' -Result 'Created'
                }
                else {
                    Add-ADLPProvisionResult -List $results -ObjectType 'ADSiteLink' -Name $linkName -Target "$linkTo <-> $siteName" -IntendedAction 'Create' -Result $declined
                }
            }
            catch {
                Add-ADLPProvisionResult -List $results -ObjectType 'ADSiteLink' -Name $linkName -Target "$linkTo <-> $siteName" -IntendedAction 'Create' -Result 'Failed' -Detail $_.Exception.Message
            }
        }
    }

    # =========================================================================
    # 5. Group Policy Links (existing GPOs only)
    # =========================================================================
    $gpoList = @(Get-ADLPValue $config 'GroupPolicyLinks' @())
    if ($gpoList.Count -gt 0) {
        Write-ADLPIcon 'Step 5: Group Policy Links'

        if (-not (Get-Command -Name 'New-GPLink' -ErrorAction SilentlyContinue)) {
            foreach ($gpoLink in $gpoList) {
                Add-ADLPProvisionResult -List $results -ObjectType 'GPOLink' -Name ([string](Get-ADLPValue $gpoLink 'GPOName' '')) -IntendedAction 'Link' -Result 'Skipped' -Detail 'GroupPolicy module not available on this machine.'
            }
        }
        else {
            if ($Credential) {
                Write-Warning 'GroupPolicy cmdlets do not accept -Credential; the GPO link step runs as the current user.'
            }
            $gpParams = @{ Domain = $dnsRoot }
            if ($Server) { $gpParams['Server'] = $Server }

            $allGpos = $null
            try {
                $allGpos = @(Get-GPO -All @gpParams -ErrorAction Stop)
            }
            catch {
                foreach ($gpoLink in $gpoList) {
                    Add-ADLPProvisionResult -List $results -ObjectType 'GPOLink' -Name ([string](Get-ADLPValue $gpoLink 'GPOName' '')) -IntendedAction 'Link' -Result 'Failed' -Detail "Could not enumerate GPOs: $($_.Exception.Message)"
                }
            }

            if ($null -ne $allGpos) {
                foreach ($gpoLink in $gpoList) {
                    $gpoName    = [string](Get-ADLPValue $gpoLink 'GPOName' '')
                    $targetPath = Get-ADLPChildDn -RelativePath (Get-ADLPValue $gpoLink 'TargetOU' '') -DomainDn $domainDn

                    try {
                        $wantEnabled  = ConvertTo-ADLPBoolean (Get-ADLPValue $gpoLink 'LinkEnabled' 'Yes') 'LinkEnabled'
                        $wantEnforced = ConvertTo-ADLPBoolean (Get-ADLPValue $gpoLink 'Enforced' 'No') 'Enforced'

                        $gpo = @($allGpos | Where-Object { $_.DisplayName -eq $gpoName }) | Select-Object -First 1
                        if ($null -eq $gpo) {
                            throw "GPO '$gpoName' does not exist. This module links existing GPOs only; create the GPO first."
                        }

                        if ($pendingOuDns.Contains($targetPath)) {
                            Add-ADLPProvisionResult -List $results -ObjectType 'GPOLink' -Name $gpoName -Target $targetPath -IntendedAction 'Link' -Result $declined -Detail 'Target OU was not created in this run.'
                            continue
                        }

                        $inheritance = Get-GPInheritance -Target $targetPath @gpParams -ErrorAction Stop
                        $link = @(Get-ADLPPropertyValue $inheritance 'GpoLinks') | Where-Object { $null -ne $_ -and $_.DisplayName -eq $gpoName } | Select-Object -First 1

                        if ($null -ne $link) {
                            $differences = @()
                            if ([bool]$link.Enabled -ne $wantEnabled)   { $differences += "LinkEnabled is $([bool]$link.Enabled), spec $wantEnabled" }
                            if ([bool]$link.Enforced -ne $wantEnforced) { $differences += "Enforced is $([bool]$link.Enforced), spec $wantEnforced" }

                            if ($differences.Count -gt 0) {
                                Add-ADLPProvisionResult -List $results -ObjectType 'GPOLink' -Name $gpoName -Target $targetPath -IntendedAction 'Link' -Result 'Drift' -Detail (($differences -join '; ') + '; not changed.')
                            }
                            else {
                                Add-ADLPProvisionResult -List $results -ObjectType 'GPOLink' -Name $gpoName -Target $targetPath -IntendedAction 'Link' -Result 'AlreadyExists'
                            }
                        }
                        elseif ($PSCmdlet.ShouldProcess("$gpoName -> $targetPath", 'Link Group Policy Object')) {
                            $linkArgs = $gpParams.Clone()
                            $linkArgs['Guid']        = $gpo.Id
                            $linkArgs['Target']      = $targetPath
                            $linkArgs['LinkEnabled'] = if ($wantEnabled) { 'Yes' } else { 'No' }
                            $linkArgs['Enforced']    = if ($wantEnforced) { 'Yes' } else { 'No' }
                            $null = New-GPLink @linkArgs -ErrorAction Stop
                            Add-ADLPProvisionResult -List $results -ObjectType 'GPOLink' -Name $gpoName -Target $targetPath -IntendedAction 'Link' -Result 'Created'
                        }
                        else {
                            Add-ADLPProvisionResult -List $results -ObjectType 'GPOLink' -Name $gpoName -Target $targetPath -IntendedAction 'Link' -Result $declined
                        }
                    }
                    catch {
                        Add-ADLPProvisionResult -List $results -ObjectType 'GPOLink' -Name $gpoName -Target $targetPath -IntendedAction 'Link' -Result 'Failed' -Detail $_.Exception.Message
                    }
                }
            }
        }
    }

    # =========================================================================
    # 6. User Rights Assignments (documentation only - not applied)
    # =========================================================================
    $uraList = @(Get-ADLPValue $config 'UserRightsAssignments' @())
    if ($uraList.Count -gt 0) {
        Write-ADLPIcon 'Step 6: User Rights Assignments (not applied)'
        Write-Warning 'UserRightsAssignments are documentation only. This module does not edit GPO security settings; configure them manually in the linked GPO.'

        foreach ($ura in $uraList) {
            $rightName   = [string](Get-ADLPValue $ura 'RightName' '')
            $targetGroup = [string](Get-ADLPValue $ura 'TargetGroup' '')
            $appliedTo   = Get-ADLPChildDn -RelativePath (Get-ADLPValue $ura 'AppliedToOU' '') -DomainDn $domainDn
            Add-ADLPProvisionResult -List $results -ObjectType 'UserRightsAssignment' -Name $rightName -Target $appliedTo -IntendedAction 'Apply' -Result 'Skipped' -Detail "Not applied by this module; assign '$rightName' to '$targetGroup' in a GPO linked to this OU."
        }
    }

    # ---- Summary ------------------------------------------------------------------------------
    Write-ADLPIcon 'Provisioning Summary'
    foreach ($bucket in ($results | Group-Object -Property Result | Sort-Object -Property Name)) {
        Write-ADLPInfo ('{0,-14}: {1}' -f $bucket.Name, $bucket.Count)
    }
    $failedCount = @($results | Where-Object { $_.Result -eq 'Failed' }).Count
    if ($failedCount -gt 0) {
        Write-Warning "$failedCount item(s) failed. Filter the returned objects on Result -eq 'Failed' for details."
    }

    foreach ($item in $results) { $item }
}

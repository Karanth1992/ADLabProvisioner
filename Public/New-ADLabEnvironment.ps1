function New-ADLabEnvironment {
<#
.SYNOPSIS
    Declaratively provisions an Active Directory lab environment from an IaC configuration file.

.DESCRIPTION
    Reads a declarative PowerShell data hashtable (.psd1) containing Active Directory OU trees,
    security groups, test users, site topologies, GPO links, and logon restriction rules, then provisions them idempotently.

.PARAMETER ConfigPath
    Path to the declarative .psd1 lab configuration file.

.PARAMETER Server
    Optional Domain Controller to target for AD operations.

.PARAMETER Credential
    Optional PSCredential object for authenticating against remote Active Directory domain controllers.

.PARAMETER DefaultPassword
    Default secure password applied to created test users. Defaults to 'P@ssw0rd!2026#ADLP'.

.EXAMPLE
    New-ADLabEnvironment -ConfigPath ".\Configs\SampleLabConfig.psd1"

.EXAMPLE
    New-ADLabEnvironment -ConfigPath ".\Configs\SampleLabConfig.psd1" -Server "DC01.corp.contoso.com" -Credential (Get-Credential)

.EXAMPLE
    New-ADLabEnvironment -ConfigPath ".\Configs\SampleLabConfig.psd1" -WhatIf

.NOTES
    Author:  K Shankar R Karanth
    Website: https://karanth.ovh
    Requires: ActiveDirectory module, GroupPolicy module, Run as Administrator.
#>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [ValidateNotNullOrEmpty()]
        [string]$ConfigPath,

        [Parameter(Mandatory = $false)]
        [string]$Server,

        [Parameter(Mandatory = $false)]
        [PSCredential]$Credential,

        [Parameter(Mandatory = $false)]
        [SecureString]$DefaultPassword = (ConvertTo-SecureString 'P@ssw0rd!2026#ADLP' -AsPlainText -Force)
    )

    if (-not (Test-ADLPAdministrator)) { throw "Run as Administrator." }

    $config = Test-ADLPConfigFile -Path $ConfigPath

    # Build common splat parameters for AD cmdlets
    $adParams = @{}
    if ($Server) { $adParams['Server'] = $Server }
    if ($Credential) { $adParams['Credential'] = $Credential }

    $domainObj = Get-ADDomain @adParams -ErrorAction Stop
    $domain    = $domainObj.DistinguishedName
    $dnsRoot   = $domainObj.DNSRoot

    Write-ADLPIcon "Provisioning Active Directory Infrastructure from IaC"
    Write-ADLPInfo "Target Domain : $dnsRoot ($domain)"
    if ($Server) { Write-ADLPInfo "Target Server : $Server" }

    # =========================================================================
    # 1. Provision Organizational Units (OUs)
    # =========================================================================
    if ($config.ContainsKey('OrganizationalUnits')) {
        Write-ADLPIcon "Step 1: Provisioning Organizational Units"
        
        foreach ($ou in $config.OrganizationalUnits) {
            $ouName   = $ou.Name
            $parent   = if ($ou.Path) { "$($ou.Path),$domain" } else { $domain }
            $targetDn = "OU=$ouName,$parent"

            $queryArgs = $adParams.Clone()
            $queryArgs['Filter'] = "DistinguishedName -eq '$targetDn'"

            if (Get-ADOrganizationalUnit @queryArgs -ErrorAction SilentlyContinue) {
                Write-ADLPOk "OU Already Exists: $targetDn"
            }
            else {
                if ($PSCmdlet.ShouldProcess($targetDn, "Create Organizational Unit")) {
                    $createArgs = $adParams.Clone()
                    $createArgs['Name'] = $ouName
                    $createArgs['Path'] = $parent
                    $createArgs['ProtectedFromAccidentalDeletion'] = $false
                    $createArgs['Description'] = $ou.Description
                    $createArgs['ErrorAction'] = 'Stop'

                    New-ADOrganizationalUnit @createArgs
                    Write-ADLPOk "Created OU: $targetDn"
                }
            }
        }
    }

    # =========================================================================
    # 2. Provision Security Groups
    # =========================================================================
    if ($config.ContainsKey('SecurityGroups')) {
        Write-ADLPIcon "Step 2: Provisioning Security Groups"

        foreach ($group in $config.SecurityGroups) {
            $groupName  = $group.Name
            $targetPath = "$($group.Path),$domain"

            $queryArgs = $adParams.Clone()
            $queryArgs['Filter'] = "Name -eq '$groupName'"

            if (Get-ADGroup @queryArgs -ErrorAction SilentlyContinue) {
                Write-ADLPOk "Group Already Exists: $groupName"
            }
            else {
                if ($PSCmdlet.ShouldProcess($groupName, "Create Security Group in $targetPath")) {
                    $createArgs = $adParams.Clone()
                    $createArgs['Name']          = $groupName
                    $createArgs['GroupScope']    = $group.Scope
                    $createArgs['GroupCategory'] = $group.Category
                    $createArgs['Path']          = $targetPath
                    $createArgs['Description']   = $group.Description
                    $createArgs['ErrorAction']   = 'Stop'

                    New-ADGroup @createArgs
                    Write-ADLPOk "Created Security Group: $groupName"
                }
            }
        }
    }

    # =========================================================================
    # 3. Provision Test Users & Group Assignments
    # =========================================================================
    if ($config.ContainsKey('TestUsers')) {
        Write-ADLPIcon "Step 3: Provisioning Test Accounts"

        foreach ($user in $config.TestUsers) {
            $sam        = $user.SamAccountName
            $targetPath = "$($user.Path),$domain"

            $queryArgs = $adParams.Clone()
            $queryArgs['Filter'] = "SamAccountName -eq '$sam'"

            if (Get-ADUser @queryArgs -ErrorAction SilentlyContinue) {
                Write-ADLPOk "User Already Exists: $sam"
            }
            else {
                if ($PSCmdlet.ShouldProcess($sam, "Create User Account in $targetPath")) {
                    $createArgs = $adParams.Clone()
                    $createArgs['SamAccountName']    = $sam
                    $createArgs['GivenName']         = $user.GivenName
                    $createArgs['Surname']           = $user.Surname
                    $createArgs['Name']              = "$($user.GivenName) $($user.Surname)"
                    $createArgs['UserPrincipalName'] = "$sam@$dnsRoot"
                    $createArgs['Path']              = $targetPath
                    $createArgs['AccountPassword']   = $DefaultPassword
                    $createArgs['Enabled']           = $true
                    $createArgs['Description']       = $user.Description
                    $createArgs['ErrorAction']       = 'Stop'

                    New-ADUser @createArgs
                    Write-ADLPOk "Created User Account: $sam"
                }
            }

            # Group Membership Assignment
            if ($user.Group) {
                $groupName = $user.Group

                $grpCheckArgs = $adParams.Clone()
                $grpCheckArgs['Filter'] = "Name -eq '$groupName'"
                $targetGrpObj = Get-ADGroup @grpCheckArgs -ErrorAction SilentlyContinue

                $isMember = $false
                if ($targetGrpObj) {
                    $memberArgs = $adParams.Clone()
                    $memberArgs['Identity'] = $groupName
                    $isMember = [bool](Get-ADGroupMember @memberArgs -ErrorAction SilentlyContinue | Where-Object { $_.SamAccountName -eq $sam })
                }

                if (-not $isMember) {
                    if ($PSCmdlet.ShouldProcess("$sam -> $groupName", "Add User to Group")) {
                        $addArgs = $adParams.Clone()
                        $addArgs['Identity']    = $groupName
                        $addArgs['Members']     = $sam
                        $addArgs['ErrorAction'] = 'Stop'

                        Add-ADGroupMember @addArgs
                        Write-ADLPOk "Assigned Member $sam -> Group $groupName"
                    }
                }
            }
        }
    }

    # =========================================================================
    # 4. Provision AD Sites & Subnets
    # =========================================================================
    if ($config.ContainsKey('SitesAndSubnets')) {
        Write-ADLPIcon "Step 4: Provisioning Sites & Subnets"

        foreach ($site in $config.SitesAndSubnets) {
            $siteName = $site.SiteName
            $subnet   = $site.SubnetCIDR

            $siteArgs = $adParams.Clone()
            $siteArgs['Filter'] = "Name -eq '$siteName'"

            if (Get-ADReplicationSite @siteArgs -ErrorAction SilentlyContinue) {
                Write-ADLPOk "AD Site Already Exists: $siteName"
            }
            else {
                if ($PSCmdlet.ShouldProcess($siteName, "Create AD Replication Site")) {
                    $createSiteArgs = $adParams.Clone()
                    $createSiteArgs['Name']        = $siteName
                    $createSiteArgs['ErrorAction'] = 'Stop'

                    New-ADReplicationSite @createSiteArgs
                    Write-ADLPOk "Created AD Site: $siteName"
                }
            }

            $subnetArgs = $adParams.Clone()
            $subnetArgs['Filter'] = "Name -eq '$subnet'"

            if (Get-ADReplicationSubnet @subnetArgs -ErrorAction SilentlyContinue) {
                Write-ADLPOk "Subnet Already Exists: $subnet"
            }
            else {
                if ($PSCmdlet.ShouldProcess($subnet, "Bind Subnet to Site $siteName")) {
                    $createSubnetArgs = $adParams.Clone()
                    $createSubnetArgs['Name']        = $subnet
                    $createSubnetArgs['Site']        = $siteName
                    $createSubnetArgs['ErrorAction'] = 'Stop'

                    New-ADReplicationSubnet @createSubnetArgs
                    Write-ADLPOk "Created Subnet $subnet -> Site $siteName"
                }
            }
        }
    }

    # =========================================================================
    # 5. Provision Group Policy Links
    # =========================================================================
    if ($config.ContainsKey('GroupPolicyLinks')) {
        Write-ADLPIcon "Step 5: Provisioning Group Policy Links"

        if (Get-Module -ListAvailable -Name GroupPolicy) {
            Import-Module GroupPolicy -ErrorAction SilentlyContinue
            
            foreach ($gpoLink in $config.GroupPolicyLinks) {
                $gpoName  = $gpoLink.GPOName
                $targetPath = if ($gpoLink.TargetOU) { "$($gpoLink.TargetOU),$domain" } else { $domain }

                if ($PSCmdlet.ShouldProcess("$gpoName -> $targetPath", "Link Group Policy Object")) {
                    try {
                        $gpSplat = @{
                            Name        = $gpoName
                            Target      = $targetPath
                            LinkEnabled = $gpoLink.LinkEnabled
                            Enforced    = $gpoLink.Enforced
                            ErrorAction = 'Stop'
                        }
                        if ($Server) { $gpSplat['Server'] = $Server }

                        New-GPLink @gpSplat | Out-Null
                        Write-ADLPOk "Linked GPO '$gpoName' -> $targetPath"
                    }
                    catch {
                        Write-ADLPWarn "Could not link GPO '$gpoName': $_"
                    }
                }
            }
        }
        else {
            Write-ADLPWarn "GroupPolicy module unavailable. Skipping GPO link provisioning."
        }
    }

    # =========================================================================
    # 6. User Rights Assignments & Logon Restrictions Summary
    # =========================================================================
    if ($config.ContainsKey('UserRightsAssignments')) {
        Write-ADLPIcon "Step 6: User Rights & Administrative Logon Restrictions Summary"

        foreach ($ura in $config.UserRightsAssignments) {
            Write-ADLPInfo "Policy Rule: $($ura.RightName)"
            Write-ADLPInfo "  Target Group : $($ura.TargetGroup)"
            Write-ADLPInfo "  Applied OU   : $($ura.AppliedToOU),$domain"
            Write-ADLPInfo "  Description  : $($ura.Description)"
        }
    }

    Write-ADLPIcon "Active Directory Lab Provisioning Complete!"
}

#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
<#
    Pester 5 tests for ADLabProvisioner.

    All ActiveDirectory and GroupPolicy cmdlets are replaced by global stub functions (functions take
    precedence over cmdlets) and then mocked, so these tests never load the ActiveDirectory module
    and never contact a domain controller. They run on machines without RSAT.

    Run:  Invoke-Pester -Path .\Tests
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingConvertToSecureStringWithPlainText', '', Justification = 'Fixed test fixture password; never used against a real directory.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '', Justification = 'Variables are consumed inside Pester script blocks.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Stub parameters exist only so Pester can bind and filter mocked calls.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', '', Justification = 'Untyped stub parameters; no secrets are handled.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUsePSCredentialType', '', Justification = 'Untyped stub parameters; no credentials are handled.')]
param()

BeforeAll {
    $script:ModuleRoot       = Split-Path -Path $PSScriptRoot -Parent
    $script:ManifestPath     = Join-Path -Path $script:ModuleRoot -ChildPath 'ADLabProvisioner.psd1'
    $script:SampleConfigPath = Join-Path -Path $script:ModuleRoot -ChildPath 'Configs\SampleLabConfig.psd1'
    $script:DomainDn         = 'DC=corp,DC=contoso,DC=com'
    $script:ConfigNc         = "CN=Configuration,$script:DomainDn"
    $script:SitesDn          = "CN=Sites,$script:ConfigNc"
    $script:Password         = ConvertTo-SecureString 'Fixture-Only-1!' -AsPlainText -Force
    $script:Sample           = Import-PowerShellDataFile -LiteralPath $script:SampleConfigPath

    $script:StubNames = @(
        'Get-ADDomain', 'Get-ADForest', 'Get-ADRootDSE',
        'Get-ADOrganizationalUnit', 'New-ADOrganizationalUnit',
        'Get-ADGroup', 'New-ADGroup', 'Add-ADGroupMember',
        'Get-ADUser', 'New-ADUser',
        'Get-ADReplicationSite', 'New-ADReplicationSite',
        'Get-ADReplicationSubnet', 'New-ADReplicationSubnet',
        'Get-ADReplicationSiteLink', 'New-ADReplicationSiteLink',
        'Get-GPO', 'Get-GPInheritance', 'New-GPLink'
    )
    $stub = {
        [CmdletBinding()]
        param($Server, $Credential, $Filter, $Properties, $Identity, $Name, $Path, $Description,
            $ProtectedFromAccidentalDeletion, $SamAccountName, $GroupScope, $GroupCategory, $GivenName,
            $Surname, $UserPrincipalName, $AccountPassword, $Enabled, $ChangePasswordAtLogon,
            [switch]$PassThru, $Members, $Site, $SitesIncluded, $InterSiteTransportProtocol, $Target,
            $Guid, $LinkEnabled, $Enforced, $Domain, [switch]$All)
        throw "Unmocked call to $($MyInvocation.MyCommand.Name)"
    }
    foreach ($name in $script:StubNames) {
        Set-Item -Path "Function:\global:$name" -Value $stub
    }

    Import-Module -Name $script:ManifestPath -Force -ErrorAction Stop

    # ---- Fixture builders ------------------------------------------------------------------------
    function script:Get-ExpectedGroupDn {
        param([string]$Name)
        $group = $script:Sample.SecurityGroups | Where-Object { $_.Name -eq $Name }
        "CN=$Name,$($group.Path),$script:DomainDn"
    }

    function script:Get-ExpectedUser {
        param([string]$Sam)
        $user = $script:Sample.TestUsers | Where-Object { $_.SamAccountName -eq $Sam }
        $memberOf = @()
        if ($user.Group) { $memberOf = @(Get-ExpectedGroupDn -Name $user.Group) }
        [pscustomobject]@{
            SamAccountName    = $Sam
            DistinguishedName = "CN=$($user.GivenName) $($user.Surname),$($user.Path),$script:DomainDn"
            MemberOf          = $memberOf
        }
    }

    function script:Get-FilterValue {
        param([string]$Filter)
        if ($Filter -match "-eq '(.*)'$") { return $Matches[1] -replace "''", "'" }
        return $null
    }

    # Mocks shared by every scenario: the connected domain and the GroupPolicy inventory.
    function script:Set-BaseMock {
        Mock -ModuleName ADLabProvisioner Write-Host { }
        Mock -ModuleName ADLabProvisioner Get-ADDomain {
            [pscustomobject]@{ DistinguishedName = $script:DomainDn; DNSRoot = 'corp.contoso.com'; NetBIOSName = 'CORP'; DomainMode = 'Windows2016Domain' }
        }
        Mock -ModuleName ADLabProvisioner Get-ADForest { [pscustomobject]@{ ForestMode = 'Windows2016Forest' } }
        Mock -ModuleName ADLabProvisioner Get-ADRootDSE { [pscustomobject]@{ configurationNamingContext = $script:ConfigNc } }
        Mock -ModuleName ADLabProvisioner Get-GPO {
            @(
                [pscustomobject]@{ DisplayName = 'Default Domain Policy'; Id = [guid]'31b2f340-016d-11d2-945f-00c04fb984f9' }
                [pscustomobject]@{ DisplayName = 'GPO-Tier0-Logon-Restrictions'; Id = [guid]'11111111-2222-3333-4444-555555555555' }
            )
        }
        foreach ($creator in 'New-ADOrganizationalUnit', 'New-ADGroup', 'Add-ADGroupMember', 'New-ADReplicationSite', 'New-ADReplicationSubnet', 'New-ADReplicationSiteLink', 'New-GPLink') {
            Mock -ModuleName ADLabProvisioner $creator { }
        }
        Mock -ModuleName ADLabProvisioner New-ADUser { [pscustomobject]@{ DistinguishedName = "CN=$Name,$Path" } }
    }

    # An empty domain: nothing from the spec exists yet.
    function script:Set-EmptyDomainMock {
        Set-BaseMock
        foreach ($reader in 'Get-ADOrganizationalUnit', 'Get-ADGroup', 'Get-ADUser', 'Get-ADReplicationSite', 'Get-ADReplicationSubnet', 'Get-ADReplicationSiteLink') {
            Mock -ModuleName ADLabProvisioner $reader { }
        }
        Mock -ModuleName ADLabProvisioner Get-GPInheritance { [pscustomobject]@{ GpoLinks = @() } }
    }

    # A domain that already matches the sample spec exactly.
    function script:Set-CompliantDomainMock {
        Set-BaseMock
        Mock -ModuleName ADLabProvisioner Get-ADOrganizationalUnit { [pscustomobject]@{ DistinguishedName = (Get-FilterValue $Filter) } }
        Mock -ModuleName ADLabProvisioner Get-ADGroup {
            $name = Get-FilterValue $Filter
            [pscustomobject]@{ Name = $name; DistinguishedName = (Get-ExpectedGroupDn -Name $name); GroupScope = 'Global'; GroupCategory = 'Security' }
        }
        Mock -ModuleName ADLabProvisioner Get-ADUser {
            if ($Identity) {
                $script:Sample.TestUsers | ForEach-Object { Get-ExpectedUser -Sam $_.SamAccountName } | Where-Object { $_.DistinguishedName -eq $Identity }
            }
            else {
                Get-ExpectedUser -Sam (Get-FilterValue $Filter)
            }
        }
        Mock -ModuleName ADLabProvisioner Get-ADReplicationSite { [pscustomobject]@{ Name = (Get-FilterValue $Filter) } }
        Mock -ModuleName ADLabProvisioner Get-ADReplicationSubnet {
            $cidr = Get-FilterValue $Filter
            $site = $script:Sample.SitesAndSubnets | Where-Object { $_.SubnetCIDR -eq $cidr }
            [pscustomobject]@{ Name = $cidr; Site = "CN=$($site.SiteName),$script:SitesDn" }
        }
        Mock -ModuleName ADLabProvisioner Get-ADReplicationSiteLink {
            $script:Sample.SitesAndSubnets | ForEach-Object {
                [pscustomobject]@{
                    Name              = "$($_.LinkToSite)-$($_.SiteName)"
                    DistinguishedName = "CN=$($_.LinkToSite)-$($_.SiteName),CN=IP,CN=Inter-Site Transports,$script:SitesDn"
                    SitesIncluded     = @("CN=$($_.SiteName),$script:SitesDn", "CN=$($_.LinkToSite),$script:SitesDn")
                }
            }
        }
        Mock -ModuleName ADLabProvisioner Get-GPInheritance {
            $links = @($script:Sample.GroupPolicyLinks | Where-Object {
                $expectedTarget = if ($_.TargetOU) { "$($_.TargetOU),$script:DomainDn" } else { $script:DomainDn }
                $expectedTarget -eq $Target
            } | ForEach-Object {
                [pscustomobject]@{ DisplayName = $_.GPOName; Enabled = ($_.LinkEnabled -eq 'Yes'); Enforced = ($_.Enforced -eq 'Yes') }
            })
            [pscustomobject]@{ GpoLinks = $links }
        }
    }
}

AfterAll {
    Remove-Module -Name ADLabProvisioner -Force -ErrorAction SilentlyContinue
    foreach ($name in $script:StubNames) {
        Remove-Item -Path "Function:\global:$name" -ErrorAction SilentlyContinue
    }
}

Describe 'Module manifest and structure' {
    It 'has a valid manifest at version 2.0.0' {
        $manifest = Test-ModuleManifest -Path $script:ManifestPath -ErrorAction Stop
        $manifest.Name | Should -Be 'ADLabProvisioner'
        $manifest.Version.ToString() | Should -Be '2.0.0'
    }

    It 'exports exactly the three public functions' {
        $exported = @((Get-Module -Name ADLabProvisioner).ExportedFunctions.Keys | Sort-Object)
        $exported | Should -Be @('Export-ADLabConfiguration', 'New-ADLabEnvironment', 'Test-ADLabCompliance')
    }

    It 'ships a sample config containing every section' {
        foreach ($key in 'Forest', 'OrganizationalUnits', 'SecurityGroups', 'TestUsers', 'SitesAndSubnets', 'GroupPolicyLinks', 'UserRightsAssignments') {
            $script:Sample.ContainsKey($key) | Should -BeTrue -Because "section '$key' is documented"
        }
    }
}

Describe 'Private helpers' {
    It 'Get-ADLPValue returns the default for missing or null keys' {
        InModuleScope ADLabProvisioner {
            Get-ADLPValue @{ A = 1 } 'A' 'x' | Should -Be 1
            Get-ADLPValue @{ A = 1 } 'B' 'x' | Should -Be 'x'
            Get-ADLPValue @{ A = $null } 'A' 'x' | Should -Be 'x'
            Get-ADLPValue $null 'A' 'x' | Should -Be 'x'
        }
    }

    It 'Get-ADLPChildDn joins relative paths and handles the domain root' {
        InModuleScope ADLabProvisioner {
            Get-ADLPChildDn -RelativePath '' -DomainDn 'DC=x,DC=y' | Should -Be 'DC=x,DC=y'
            Get-ADLPChildDn -RelativePath 'OU=A,OU=B' -DomainDn 'DC=x,DC=y' | Should -Be 'OU=A,OU=B,DC=x,DC=y'
        }
    }

    It 'Get-ADLPParentDn respects escaped commas' {
        InModuleScope ADLabProvisioner {
            Get-ADLPParentDn 'CN=Doe\, John,OU=Users,DC=x' | Should -Be 'OU=Users,DC=x'
            Get-ADLPParentDn 'DC=x' | Should -Be ''
        }
    }

    It 'ConvertTo-ADLPRelativePath strips the domain DN' {
        InModuleScope ADLabProvisioner {
            ConvertTo-ADLPRelativePath 'OU=Admins,OU=Tier0,OU=Corp,DC=x,DC=y' 'DC=x,DC=y' | Should -Be 'OU=Tier0,OU=Corp'
            ConvertTo-ADLPRelativePath 'OU=Corp,DC=x,DC=y' 'DC=x,DC=y' | Should -Be ''
        }
    }

    It 'ConvertTo-ADLPFilterValue escapes single quotes' {
        InModuleScope ADLabProvisioner {
            ConvertTo-ADLPFilterValue "O'Brien" | Should -Be "O''Brien"
        }
    }

    It 'ConvertTo-ADLPBoolean accepts Yes/No and rejects other values' {
        InModuleScope ADLabProvisioner {
            ConvertTo-ADLPBoolean 'Yes' 'X' | Should -BeTrue
            ConvertTo-ADLPBoolean 'no' 'X' | Should -BeFalse
            ConvertTo-ADLPBoolean $true 'X' | Should -BeTrue
            { ConvertTo-ADLPBoolean 'maybe' 'X' } | Should -Throw '*Invalid value*'
        }
    }

    It 'ConvertTo-ADLPPsd1Text output round-trips through Import-PowerShellDataFile' {
        $path = Join-Path -Path $TestDrive -ChildPath 'roundtrip.psd1'
        InModuleScope ADLabProvisioner -Parameters @{ Path = $path } {
            param($Path)
            $tricky = "O'Brien " + [char]0x2018 + 'quoted' + [char]0x2019
            $data = [ordered]@{
                Text   = $tricky
                Number = 42
                Flag   = $true
                Empty  = @()
                One    = @('only')
                Nested = @([ordered]@{ Name = 'A'; Path = '' }, [ordered]@{ Name = 'B'; Path = 'OU=A' })
            }
            Set-Content -LiteralPath $Path -Value (ConvertTo-ADLPPsd1Text $data) -Encoding UTF8
            $back = Import-PowerShellDataFile -LiteralPath $Path
            $back.Text | Should -BeExactly $tricky
            $back.Number | Should -Be 42
            $back.Flag | Should -BeTrue
            @($back.Empty).Count | Should -Be 0
            @($back.One) | Should -Be @('only')
            $back.Nested[1].Path | Should -Be 'OU=A'
        }
    }

    It 'Test-ADLPConfigFile throws for a missing file' {
        InModuleScope ADLabProvisioner {
            { Test-ADLPConfigFile -Path 'C:\NonExistentPath\Config.psd1' } | Should -Throw '*not found*'
        }
    }

    It 'Test-ADLPConfigFile rejects a section entry that is not a hashtable' {
        $path = Join-Path -Path $TestDrive -ChildPath 'bad.psd1'
        Set-Content -LiteralPath $path -Value "@{ OrganizationalUnits = @('NotAHashtable') }"
        InModuleScope ADLabProvisioner -Parameters @{ Path = $path } {
            param($Path)
            { Test-ADLPConfigFile -Path $Path } | Should -Throw '*must be a hashtable*'
        }
    }
}

Describe 'New-ADLabEnvironment' {
    It 'requires -DefaultPassword and supports -WhatIf' {
        $cmd = Get-Command -Name New-ADLabEnvironment
        $cmd.Parameters['DefaultPassword'].Attributes.Where({ $_ -is [System.Management.Automation.ParameterAttribute] }).Mandatory | Should -Contain $true
        $cmd.Parameters.ContainsKey('WhatIf') | Should -BeTrue
        $cmd.Parameters.ContainsKey('Confirm') | Should -BeTrue
    }

    Context 'domain guard' {
        BeforeEach {
            Set-EmptyDomainMock
            Mock -ModuleName ADLabProvisioner Get-ADDomain { [pscustomobject]@{ DistinguishedName = 'DC=other,DC=local'; DNSRoot = 'other.local' } }
        }

        It 'refuses to run against a domain that does not match Forest.DomainName' {
            { New-ADLabEnvironment -ConfigPath $script:SampleConfigPath -DefaultPassword $script:Password } | Should -Throw '*connected domain is*No changes were made*'
            Should -Invoke -ModuleName ADLabProvisioner New-ADOrganizationalUnit -Times 0 -Exactly
        }

        It 'continues with -AllowDomainMismatch' {
            $null = New-ADLabEnvironment -ConfigPath $script:SampleConfigPath -DefaultPassword $script:Password -AllowDomainMismatch -WarningAction SilentlyContinue
            Should -Invoke -ModuleName ADLabProvisioner New-ADOrganizationalUnit -Times 12 -Exactly
        }
    }

    Context 'empty domain' {
        BeforeEach { Set-EmptyDomainMock }

        It 'creates every object in the spec and returns structured results' {
            $results = @(New-ADLabEnvironment -ConfigPath $script:SampleConfigPath -DefaultPassword $script:Password -WarningAction SilentlyContinue)

            Should -Invoke -ModuleName ADLabProvisioner New-ADOrganizationalUnit -Times 12 -Exactly
            Should -Invoke -ModuleName ADLabProvisioner New-ADGroup -Times 3 -Exactly
            Should -Invoke -ModuleName ADLabProvisioner New-ADUser -Times 3 -Exactly -ParameterFilter { $ChangePasswordAtLogon -eq $true }
            Should -Invoke -ModuleName ADLabProvisioner New-ADReplicationSite -Times 2 -Exactly
            Should -Invoke -ModuleName ADLabProvisioner New-ADReplicationSubnet -Times 2 -Exactly
            Should -Invoke -ModuleName ADLabProvisioner New-ADReplicationSiteLink -Times 2 -Exactly
            Should -Invoke -ModuleName ADLabProvisioner New-GPLink -Times 2 -Exactly

            $results | ForEach-Object { $_.PSObject.TypeNames[0] } | Should -Not -BeLike 'Microsoft.PowerShell.Commands.Internal.Format*'
            @($results | Where-Object ObjectType -eq 'UserRightsAssignment' | Where-Object Result -eq 'Skipped').Count | Should -Be 2
        }

        It 'honours -NoChangePasswordAtLogon' {
            $null = New-ADLabEnvironment -ConfigPath $script:SampleConfigPath -DefaultPassword $script:Password -NoChangePasswordAtLogon -WarningAction SilentlyContinue
            Should -Invoke -ModuleName ADLabProvisioner New-ADUser -Times 3 -Exactly -ParameterFilter { $ChangePasswordAtLogon -eq $false }
        }

        It 'makes no changes with -WhatIf' {
            $results = @(New-ADLabEnvironment -ConfigPath $script:SampleConfigPath -DefaultPassword $script:Password -WhatIf -WarningAction SilentlyContinue)
            foreach ($creator in 'New-ADOrganizationalUnit', 'New-ADGroup', 'New-ADUser', 'Add-ADGroupMember', 'New-ADReplicationSite', 'New-ADReplicationSubnet', 'New-ADReplicationSiteLink', 'New-GPLink') {
                Should -Invoke -ModuleName ADLabProvisioner $creator -Times 0 -Exactly
            }
            @($results | Where-Object Result -eq 'WhatIf').Count | Should -BeGreaterThan 0
        }

        It 'reports WhatIf (not Failed) for a GPO link whose target OU is not created yet' {
            Mock -ModuleName ADLabProvisioner Get-GPInheritance { throw 'The specified target does not exist' }
            $results = @(New-ADLabEnvironment -ConfigPath $script:SampleConfigPath -DefaultPassword $script:Password -WhatIf -WarningAction SilentlyContinue)
            $link = $results | Where-Object { $_.ObjectType -eq 'GPOLink' -and $_.Name -eq 'GPO-Tier0-Logon-Restrictions' }
            $link.Result | Should -Be 'WhatIf'
        }

        It 'pins operations to the PDC emulator when -Server is not given' {
            Mock -ModuleName ADLabProvisioner Get-ADDomain {
                [pscustomobject]@{ DistinguishedName = $script:DomainDn; DNSRoot = 'corp.contoso.com'; PDCEmulator = 'DC01.corp.contoso.com' }
            }
            $null = New-ADLabEnvironment -ConfigPath $script:SampleConfigPath -DefaultPassword $script:Password -WarningAction SilentlyContinue
            Should -Invoke -ModuleName ADLabProvisioner New-ADOrganizationalUnit -Times 12 -Exactly -ParameterFilter { $Server -eq 'DC01.corp.contoso.com' }
            Should -Invoke -ModuleName ADLabProvisioner New-GPLink -Times 2 -Exactly -ParameterFilter { $Server -eq 'DC01.corp.contoso.com' }
        }

        It 'isolates a failure on one object and continues' {
            Mock -ModuleName ADLabProvisioner New-ADGroup { throw 'Access is denied' }
            $results = @(New-ADLabEnvironment -ConfigPath $script:SampleConfigPath -DefaultPassword $script:Password -WarningAction SilentlyContinue)

            $failedGroups = @($results | Where-Object { $_.ObjectType -eq 'SecurityGroup' -and $_.Result -eq 'Failed' })
            $failedGroups.Count | Should -Be 3
            $failedGroups[0].Detail | Should -BeLike '*Access is denied*'
            Should -Invoke -ModuleName ADLabProvisioner New-ADUser -Times 3 -Exactly
        }
    }

    Context 'groups exist, users do not' {
        BeforeEach {
            Set-CompliantDomainMock
            Mock -ModuleName ADLabProvisioner Get-ADUser {
                if ($Identity) { [pscustomobject]@{ DistinguishedName = $Identity; MemberOf = @() } }
            }
        }

        It 'creates the users and adds them to their groups' {
            $results = @(New-ADLabEnvironment -ConfigPath $script:SampleConfigPath -DefaultPassword $script:Password -WarningAction SilentlyContinue)
            Should -Invoke -ModuleName ADLabProvisioner New-ADUser -Times 3 -Exactly
            Should -Invoke -ModuleName ADLabProvisioner Add-ADGroupMember -Times 2 -Exactly
            Should -Invoke -ModuleName ADLabProvisioner Add-ADGroupMember -Times 1 -Exactly -ParameterFilter {
                $Identity -eq "CN=T0-Administrators,OU=Groups,OU=Corp,$script:DomainDn" -and $Members -eq "CN=Alex Turner,OU=Admins,OU=Tier0,OU=Corp,$script:DomainDn"
            }
            @($results | Where-Object { $_.ObjectType -eq 'GroupMembership' -and $_.Result -eq 'Created' }).Count | Should -Be 2
        }
    }

    Context 'domain already matches the spec' {
        BeforeEach { Set-CompliantDomainMock }

        It 'is idempotent: creates nothing and re-links no GPOs' {
            $results = @(New-ADLabEnvironment -ConfigPath $script:SampleConfigPath -DefaultPassword $script:Password -WarningAction SilentlyContinue)
            foreach ($creator in 'New-ADOrganizationalUnit', 'New-ADGroup', 'New-ADUser', 'Add-ADGroupMember', 'New-ADReplicationSite', 'New-ADReplicationSubnet', 'New-ADReplicationSiteLink', 'New-GPLink') {
                Should -Invoke -ModuleName ADLabProvisioner $creator -Times 0 -Exactly
            }
            @($results | Where-Object { $_.Result -notin 'AlreadyExists', 'Skipped' }) | Should -BeNullOrEmpty
        }

        It 'reports a group in the wrong OU as Drift without moving it' {
            Mock -ModuleName ADLabProvisioner Get-ADGroup {
                $name = Get-FilterValue $Filter
                [pscustomobject]@{ Name = $name; DistinguishedName = "CN=$name,CN=Users,$script:DomainDn"; GroupScope = 'Global'; GroupCategory = 'Security' }
            }
            $results = @(New-ADLabEnvironment -ConfigPath $script:SampleConfigPath -DefaultPassword $script:Password -WarningAction SilentlyContinue)
            @($results | Where-Object { $_.ObjectType -eq 'SecurityGroup' -and $_.Result -eq 'Drift' }).Count | Should -Be 3
            Should -Invoke -ModuleName ADLabProvisioner New-ADGroup -Times 0 -Exactly
        }
    }
}

Describe 'Test-ADLabCompliance' {
    It 'reports a fully compliant domain and emits only data objects' {
        Set-CompliantDomainMock
        $results = @(Test-ADLabCompliance -ConfigPath $script:SampleConfigPath)

        $results | ForEach-Object { $_.PSObject.TypeNames[0] } | Should -Not -BeLike 'Microsoft.PowerShell.Commands.Internal.Format*'
        @($results | Where-Object { $_.Status -notin 'Compliant', 'Skipped' }) | Should -BeNullOrEmpty
        @($results | Where-Object ObjectType -eq 'GPOLink').Count | Should -Be 2
        @($results | Where-Object ObjectType -eq 'ADSiteLink').Count | Should -Be 2
    }

    It 'reports Missing for an empty domain' {
        Set-EmptyDomainMock
        $results = @(Test-ADLabCompliance -ConfigPath $script:SampleConfigPath)
        @($results | Where-Object { $_.ObjectType -eq 'OrganizationalUnit' -and $_.Status -eq 'Missing' }).Count | Should -Be 12
        @($results | Where-Object { $_.ObjectType -eq 'UserAccount' -and $_.Status -eq 'Missing' }).Count | Should -Be 3
    }

    It 'reports a GPO link as Missing, not Failed, when its target OU does not exist' {
        Set-EmptyDomainMock
        Mock -ModuleName ADLabProvisioner Get-GPInheritance { throw 'There is no such object on the server.' }
        $results = @(Test-ADLabCompliance -ConfigPath $script:SampleConfigPath)
        $link = $results | Where-Object { $_.ObjectType -eq 'GPOLink' -and $_.Name -eq 'GPO-Tier0-Logon-Restrictions' }
        $link.Status | Should -Be 'Missing'
        $link.Detail | Should -Be 'Target OU not found.'
    }

    It 'reports a GPO link as Missing when the GPO does not exist' {
        Set-CompliantDomainMock
        Mock -ModuleName ADLabProvisioner Get-GPO { @([pscustomobject]@{ DisplayName = 'Default Domain Policy'; Id = [guid]'31b2f340-016d-11d2-945f-00c04fb984f9' }) }
        $results = @(Test-ADLabCompliance -ConfigPath $script:SampleConfigPath)
        $link = $results | Where-Object { $_.ObjectType -eq 'GPOLink' -and $_.Name -eq 'GPO-Tier0-Logon-Restrictions' }
        $link.Status | Should -Be 'Missing'
        $link.Detail | Should -Be 'GPO not found in the domain.'
        ($results | Where-Object { $_.ObjectType -eq 'GPOLink' -and $_.Name -eq 'Default Domain Policy' }).Status | Should -Be 'Compliant'
    }

    It 'detects location, membership, scope and subnet drift' {
        Set-CompliantDomainMock
        Mock -ModuleName ADLabProvisioner Get-ADGroup {
            $name = Get-FilterValue $Filter
            $scope = if ($name -eq 'T1-ServerAdmins') { 'Universal' } else { 'Global' }
            [pscustomobject]@{ Name = $name; DistinguishedName = (Get-ExpectedGroupDn -Name $name); GroupScope = $scope; GroupCategory = 'Security' }
        }
        Mock -ModuleName ADLabProvisioner Get-ADUser {
            $user = Get-ExpectedUser -Sam (Get-FilterValue $Filter)
            if ($user.SamAccountName -eq 'adm-alex-t0') { $user.MemberOf = @() }
            if ($user.SamAccountName -eq 'jdoe') { $user.DistinguishedName = "CN=John Doe,CN=Users,$script:DomainDn" }
            $user
        }
        Mock -ModuleName ADLabProvisioner Get-ADReplicationSubnet {
            [pscustomobject]@{ Name = (Get-FilterValue $Filter); Site = "CN=Default-First-Site-Name,$script:SitesDn" }
        }

        $results = @(Test-ADLabCompliance -ConfigPath $script:SampleConfigPath)
        ($results | Where-Object Name -eq 'T1-ServerAdmins').Status | Should -Be 'Drift'
        ($results | Where-Object Name -eq 'adm-alex-t0').Detail | Should -BeLike '*Not a member*'
        ($results | Where-Object Name -eq 'jdoe').Detail | Should -BeLike '*Located in*'
        @($results | Where-Object { $_.ObjectType -eq 'ADSubnet' -and $_.Status -eq 'Drift' }).Count | Should -Be 2
    }

    It 'handles exactly one drift item under StrictMode' {
        Set-CompliantDomainMock
        $path = Join-Path -Path $TestDrive -ChildPath 'one.psd1'
        Set-Content -LiteralPath $path -Value "@{ Forest = @{ DomainName = 'corp.contoso.com' }; OrganizationalUnits = @(@{ Name = 'Corp'; Path = '' }) }"
        Mock -ModuleName ADLabProvisioner Get-ADOrganizationalUnit { }
        $results = @(Test-ADLabCompliance -ConfigPath $path)
        $results.Count | Should -Be 1
        $results[0].Status | Should -Be 'Missing'
    }

    It 'reports Failed rather than Missing when a lookup errors' {
        Set-CompliantDomainMock
        Mock -ModuleName ADLabProvisioner Get-ADUser { throw 'Access is denied' }
        $results = @(Test-ADLabCompliance -ConfigPath $script:SampleConfigPath)
        @($results | Where-Object { $_.ObjectType -eq 'UserAccount' -and $_.Status -eq 'Failed' }).Count | Should -Be 3
    }
}

Describe 'Export-ADLabConfiguration' {
    BeforeEach {
        Set-BaseMock
        Mock -ModuleName ADLabProvisioner Get-ADOrganizationalUnit {
            @(
                [pscustomobject]@{ Name = 'Admins'; DistinguishedName = "OU=Admins,OU=Tier0,OU=Corp,$script:DomainDn"; Description = 'T0 admins'; isCriticalSystemObject = $null }
                [pscustomobject]@{ Name = 'Corp'; DistinguishedName = "OU=Corp,$script:DomainDn"; Description = "O'Brien's root"; isCriticalSystemObject = $null }
                [pscustomobject]@{ Name = 'Domain Controllers'; DistinguishedName = "OU=Domain Controllers,$script:DomainDn"; Description = ''; isCriticalSystemObject = $true }
                [pscustomobject]@{ Name = 'Tier0'; DistinguishedName = "OU=Tier0,OU=Corp,$script:DomainDn"; Description = $null; isCriticalSystemObject = $null }
            )
        }
        Mock -ModuleName ADLabProvisioner Get-ADGroup {
            @(
                [pscustomobject]@{ Name = 'Domain Admins'; DistinguishedName = "CN=Domain Admins,CN=Users,$script:DomainDn"; GroupScope = 'Global'; GroupCategory = 'Security'; SID = 'S-1-5-21-1-2-3-512'; Description = ''; isCriticalSystemObject = $true }
                [pscustomobject]@{ Name = 'Administrators'; DistinguishedName = "CN=Administrators,CN=Builtin,$script:DomainDn"; GroupScope = 'DomainLocal'; GroupCategory = 'Security'; SID = 'S-1-5-32-544'; Description = ''; isCriticalSystemObject = $true }
                [pscustomobject]@{ Name = 'T0-Administrators'; DistinguishedName = "CN=T0-Administrators,OU=Groups,OU=Corp,$script:DomainDn"; GroupScope = 'Global'; GroupCategory = 'Security'; SID = 'S-1-5-21-1-2-3-1105'; Description = 'Tier 0'; isCriticalSystemObject = $null }
            )
        }
        Mock -ModuleName ADLabProvisioner Get-ADUser {
            @(
                [pscustomobject]@{ SamAccountName = 'Administrator'; GivenName = $null; Surname = $null; DistinguishedName = "CN=Administrator,CN=Users,$script:DomainDn"; SID = 'S-1-5-21-1-2-3-500'; Description = ''; isCriticalSystemObject = $true }
                [pscustomobject]@{ SamAccountName = 'jdoe'; GivenName = 'John'; Surname = 'Doe'; DistinguishedName = "CN=John Doe,OU=Users,OU=Corp,$script:DomainDn"; SID = 'S-1-5-21-1-2-3-1200'; Description = 'User'; isCriticalSystemObject = $null }
            )
        }
        Mock -ModuleName ADLabProvisioner Get-ADReplicationSite {
            @(
                [pscustomobject]@{ Name = 'Headquarters'; DistinguishedName = "CN=Headquarters,$script:SitesDn" }
                [pscustomobject]@{ Name = 'Empty-Site'; DistinguishedName = "CN=Empty-Site,$script:SitesDn" }
            )
        }
        Mock -ModuleName ADLabProvisioner Get-ADReplicationSubnet {
            if ($Filter -like '*CN=Headquarters,*') {
                [pscustomobject]@{ Name = '10.10.0.0/16' }
                [pscustomobject]@{ Name = '10.11.0.0/16' }
            }
        }
    }

    It 'writes every section, excludes system objects, and round-trips' {
        $path = Join-Path -Path $TestDrive -ChildPath 'export.psd1'
        $file = Export-ADLabConfiguration -OutputPath $path
        $file | Should -BeOfType [System.IO.FileInfo]

        $data = Import-PowerShellDataFile -LiteralPath $path
        $data.Forest.DomainName | Should -Be 'corp.contoso.com'
        $data.Forest.ForestMode | Should -Be 'Windows2016Forest'

        @($data.OrganizationalUnits.Name) | Should -Be @('Corp', 'Tier0', 'Admins')
        $data.OrganizationalUnits[0].Description | Should -Be "O'Brien's root"
        $data.OrganizationalUnits[2].Path | Should -Be 'OU=Tier0,OU=Corp'

        @($data.SecurityGroups).Count | Should -Be 1
        $data.SecurityGroups[0].Name | Should -Be 'T0-Administrators'
        $data.SecurityGroups[0].Path | Should -Be 'OU=Groups,OU=Corp'

        $data.ContainsKey('TestUsers') | Should -BeFalse
        ($data.SitesAndSubnets | Where-Object SiteName -eq 'Headquarters').SubnetCIDR | Should -Be @('10.10.0.0/16', '10.11.0.0/16')
        @(($data.SitesAndSubnets | Where-Object SiteName -eq 'Empty-Site').SubnetCIDR).Count | Should -Be 0
    }

    It 'exports non-system users with -IncludeUsers' {
        $path = Join-Path -Path $TestDrive -ChildPath 'users.psd1'
        $null = Export-ADLabConfiguration -OutputPath $path -IncludeUsers
        $data = Import-PowerShellDataFile -LiteralPath $path
        @($data.TestUsers).Count | Should -Be 1
        $data.TestUsers[0].SamAccountName | Should -Be 'jdoe'
        $data.TestUsers[0].Path | Should -Be 'OU=Users,OU=Corp'
    }

    It 'resolves a bare file name against the current location' {
        Push-Location -LiteralPath $TestDrive
        try {
            $file = Export-ADLabConfiguration -OutputPath 'bare.psd1'
            $file.FullName | Should -Be (Join-Path -Path $TestDrive -ChildPath 'bare.psd1')
        }
        finally {
            Pop-Location
        }
    }

    It 'produces a file that Test-ADLabCompliance can consume' {
        $path = Join-Path -Path $TestDrive -ChildPath 'consumable.psd1'
        $null = Export-ADLabConfiguration -OutputPath $path
        Set-CompliantDomainMock
        { Test-ADLabCompliance -ConfigPath $path } | Should -Not -Throw
    }
}

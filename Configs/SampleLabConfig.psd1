@{
    # Declarative Active Directory Infrastructure-as-Code Configuration
    Forest = @{
        DomainName        = 'corp.contoso.com'
        DomainNetBiosName = 'CORP'
        ForestMode        = 'WinThreshold'
        DomainMode        = 'WinThreshold'
    }

    OrganizationalUnits = @(
        @{ Name = 'Corp'; Path = ''; Description = 'Root Enterprise OU' }
        
        # Administrative Tiering Structure
        @{ Name = 'Tier0'; Path = 'OU=Corp'; Description = 'Tier 0 Control Plane' }
        @{ Name = 'Admins'; Path = 'OU=Tier0,OU=Corp'; Description = 'Tier 0 Administrator Accounts' }
        @{ Name = 'Servers'; Path = 'OU=Tier0,OU=Corp'; Description = 'Tier 0 Core Infrastructure' }

        @{ Name = 'Tier1'; Path = 'OU=Corp'; Description = 'Tier 1 Server Management' }
        @{ Name = 'Admins'; Path = 'OU=Tier1,OU=Corp'; Description = 'Tier 1 Administrator Accounts' }
        @{ Name = 'Servers'; Path = 'OU=Tier1,OU=Corp'; Description = 'Tier 1 Member Servers' }

        @{ Name = 'Tier2'; Path = 'OU=Corp'; Description = 'Tier 2 Workstation Management' }
        @{ Name = 'Admins'; Path = 'OU=Tier2,OU=Corp'; Description = 'Tier 2 Administrator Accounts' }
        @{ Name = 'Workstations'; Path = 'OU=Tier2,OU=Corp'; Description = 'Tier 2 End-User Devices' }

        # Standard User & Resource OUs
        @{ Name = 'Users'; Path = 'OU=Corp'; Description = 'Standard Business Users' }
        @{ Name = 'Groups'; Path = 'OU=Corp'; Description = 'Security and Distribution Groups' }
    )

    SecurityGroups = @(
        @{
            Name        = 'T0-Administrators'
            Path        = 'OU=Groups,OU=Corp'
            Scope       = 'Global'
            Category    = 'Security'
            Description = 'Tier 0 Domain Control Plane Administrators'
        }
        @{
            Name        = 'T1-ServerAdmins'
            Path        = 'OU=Groups,OU=Corp'
            Scope       = 'Global'
            Category    = 'Security'
            Description = 'Tier 1 Member Server Administrators'
        }
        @{
            Name        = 'T2-WorkstationAdmins'
            Path        = 'OU=Groups,OU=Corp'
            Scope       = 'Global'
            Category    = 'Security'
            Description = 'Tier 2 Workstation Support Technicians'
        }
    )

    TestUsers = @(
        @{
            SamAccountName = 'adm-alex-t0'
            GivenName      = 'Alex'
            Surname        = 'Turner'
            Path           = 'OU=Admins,OU=Tier0,OU=Corp'
            Group          = 'T0-Administrators'
            Description    = 'Tier 0 Domain Admin Account'
        }
        @{
            SamAccountName = 'adm-sam-t1'
            GivenName      = 'Sam'
            Surname        = 'Reid'
            Path           = 'OU=Admins,OU=Tier1,OU=Corp'
            Group          = 'T1-ServerAdmins'
            Description    = 'Tier 1 Server Admin Account'
        }
        @{
            SamAccountName = 'jdoe'
            GivenName      = 'John'
            Surname        = 'Doe'
            Path           = 'OU=Users,OU=Corp'
            Group          = ''
            Description    = 'Standard Business User'
        }
    )

    SitesAndSubnets = @(
        @{
            SiteName   = 'Headquarters'
            SubnetCIDR = '10.10.0.0/16'
            LinkToSite = 'Default-First-Site-Name'
        }
        @{
            SiteName   = 'Branch-East'
            SubnetCIDR = '10.20.0.0/16'
            LinkToSite = 'Headquarters'
        }
    )

    GroupPolicyLinks = @(
        @{
            GPOName     = 'Default Domain Policy'
            TargetOU    = '' # Domain root link
            LinkEnabled = 'Yes'
            Enforced    = 'No'
        }
        @{
            GPOName     = 'GPO-Tier0-Logon-Restrictions'
            TargetOU    = 'OU=Workstations,OU=Tier2,OU=Corp'
            LinkEnabled = 'Yes'
            Enforced    = 'Yes'
        }
    )

    UserRightsAssignments = @(
        @{
            RightName   = 'SeDenyInteractiveLogonRight'
            TargetGroup = 'T0-Administrators'
            AppliedToOU = 'OU=Workstations,OU=Tier2,OU=Corp'
            Description = 'Block Tier 0 Admins from Interactive Logon on Tier 2 Workstations'
        }
        @{
            RightName   = 'SeDenyNetworkLogonRight'
            TargetGroup = 'T0-Administrators'
            AppliedToOU = 'OU=Workstations,OU=Tier2,OU=Corp'
            Description = 'Block Tier 0 Admins from Network Logon on Tier 2 Workstations'
        }
    )
}

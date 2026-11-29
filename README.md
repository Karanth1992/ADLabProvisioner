# ADLabProvisioner

> **Declarative Infrastructure-as-Code (IaC) Active Directory Provisioning, Compliance Auditing & Export Engine**

[![PowerShell Version](https://img.shields.io/badge/PowerShell-5.1%20%7C%207.x-5391FE?style=flat-square&logo=powershell&logoColor=white)](https://github.com/Karanth1992/ADLabProvisioner)
[![Platform](https://img.shields.io/badge/Platform-Windows%20Server-0078D4?style=flat-square&logo=windows&logoColor=white)](https://github.com/Karanth1992/ADLabProvisioner)
[![License](https://img.shields.io/badge/License-MIT-green.svg?style=flat-square)](LICENSE)

`ADLabProvisioner` is an enterprise PowerShell module that converts Active Directory domain provisioning and tiering management into a declarative **Infrastructure-as-Code (IaC)** workflow. Instead of manually creating OUs, groups, users, and site topologies through GUI tools or one-off scripts, `ADLabProvisioner` defines your target Active Directory state in structured `.psd1` data files.

Detailed write-ups and walkthroughs are published at **[karanth.ovh](https://karanth.ovh)**.

Looking for operational health checks or server bootstrapping? See **[ADOpsKit](https://github.com/Karanth1992/ADOpsKit)** (operational monitoring and diagnostics) and **[ADSetupKit](https://github.com/Karanth1992/ADSetupKit)** (bare-metal to DC promotion toolkit).

---

## 🏗️ Architecture & Workflow

```mermaid
graph TD
    A[IaC Config File: SampleLabConfig.psd1] --> B[New-ADLabEnvironment]
    B --> C{Target AD Domain / DC}
    C --> D[1. Organizational Units: Tier0 / Tier1 / Tier2]
    C --> E[2. Security Groups & Membership]
    C --> F[3. User Accounts & Passwords]
    C --> G[4. AD Sites & Subnet Bindings]
    C --> H[5. Links to existing GPOs]
    
    C --> I[Test-ADLabCompliance]
    I --> J[Drift & Audit Report]
    
    C --> K[Export-ADLabConfiguration]
    K --> L[Exported Manifest .psd1]
```

---

## 🌟 Key Features

- 🏗️ **Idempotent Lab Provisioning (`New-ADLabEnvironment`)**: Creates missing OUs, security groups, test accounts, group memberships, sites, subnets, site links and links to existing GPOs from a single declarative manifest. Safe to re-run. Returns one result object per item (`Created`, `AlreadyExists`, `Drift`, `WhatIf`, `Skipped`, `Failed`).
- 🔍 **Configuration Drift Auditing (`Test-ADLabCompliance`)**: Read-only. Compares a live domain against the spec. It checks that objects exist, OU location, group scope and category, group membership, subnet-to-site binding, site links and GPO link flags. Returns `Compliant`, `Drift`, `Missing`, `Failed` or `Skipped` per item.
- 📤 **State Exporter (`Export-ADLabConfiguration`)**: Read-only. Exports OUs, non-system groups, sites and subnets (and optionally users) into a `.psd1` that `New-ADLabEnvironment` and `Test-ADLabCompliance` can consume directly. The file is re-imported after writing to prove it parses.
- 🛡️ **Safety**: `-WhatIf` / `-Confirm`. A domain guard refuses to run when `Forest.DomainName` doesn't match the target domain. One failed object never aborts the run. `-Server` / `-Credential` targeting is supported.

### Behaviour and limitations

- **Create-only.** Existing objects are never modified, moved or deleted. Differences are reported as `Drift` for you to correct manually.
- **Initial password.** `-DefaultPassword` is mandatory (prompted as a masked SecureString if omitted). Users are created with *change password at next logon* unless `-NoChangePasswordAtLogon` is given.
- **GPOs** must already exist. The module only creates links. GroupPolicy cmdlets cannot take `-Credential`, so the GPO step runs as the current user.
- **`UserRightsAssignments`** are documentation only and are **not applied**. They are reported as `Skipped`.
- **Protocols:** AD Web Services (TCP 9389) for the ActiveDirectory module, plus LDAP/SMB for GroupPolicy. WinRM is not used.
- **Exporter scope:** GPO links, user rights, site links, group memberships and passwords are not exported.

---

## 📂 Directory Structure

```text
ADLabProvisioner/
├── ADLabProvisioner.psd1          # Module Manifest
├── ADLabProvisioner.psm1          # Module Loader
├── .pssa.psd1                     # PSScriptAnalyzer Linter Config
├── .github/workflows/ci.yml       # CI: PSScriptAnalyzer + Pester 5 on Windows PowerShell 5.1
├── Configs/
│   └── SampleLabConfig.psd1       # Declarative IaC specification template
├── Private/
│   └── Helpers.ps1                # Logging, UI, and Schema validation helpers
├── Public/
│   ├── New-ADLabEnvironment.ps1   # Idempotent IaC Provisioning Orchestrator
│   ├── Export-ADLabConfiguration.ps1 # Reverse-engineer live AD into IaC configuration
│   └── Test-ADLabCompliance.ps1  # Audit live AD against IaC spec for configuration drift
└── Tests/
    └── ADLabProvisioner.Tests.ps1 # Automated Pester unit tests
```

---

## 🚀 Quick Start

### 1. Import Module
```powershell
Import-Module .\ADLabProvisioner.psd1 -Force
```

### 2. Preview Provisioning (Dry Run / WhatIf)
```powershell
$pw = Read-Host -AsSecureString 'Initial lab password'
New-ADLabEnvironment -ConfigPath ".\Configs\SampleLabConfig.psd1" -DefaultPassword $pw -WhatIf
```

### 3. Execute Idempotent Provisioning
```powershell
$results = New-ADLabEnvironment -ConfigPath ".\Configs\SampleLabConfig.psd1" -DefaultPassword $pw
$results | Where-Object Result -in 'Failed', 'Drift' | Format-Table ObjectType, Name, Result, Detail
```

### 4. Target a Remote Domain Controller with Credentials
```powershell
$cred = Get-Credential
New-ADLabEnvironment -ConfigPath ".\Configs\SampleLabConfig.psd1" -DefaultPassword $pw -Server "DC01.corp.contoso.com" -Credential $cred
```

### 5. Audit Live AD for Configuration Drift
```powershell
Test-ADLabCompliance -ConfigPath ".\Configs\SampleLabConfig.psd1" | Format-Table ObjectType, Name, Status, Detail -AutoSize
```

### 6. Export an Existing Domain to a Manifest
```powershell
# Default: C:\Temp\Reports\ADLabExport\ADLabConfig_<domain>_<yyyyMMdd_HHmmss>.psd1
Export-ADLabConfiguration
Export-ADLabConfiguration -OutputPath ".\Configs\Exported.psd1" -IncludeUsers
```

---

## 📋 Declarative Schema (`SampleLabConfig.psd1`)

```powershell
@{
    Forest = @{
        DomainName        = 'corp.contoso.com'
        DomainNetBiosName = 'CORP'
    }

    OrganizationalUnits = @(
        @{ Name = 'Corp'; Path = ''; Description = 'Root Enterprise OU' }
        @{ Name = 'Tier0'; Path = 'OU=Corp'; Description = 'Tier 0 Control Plane' }
        @{ Name = 'Admins'; Path = 'OU=Tier0,OU=Corp'; Description = 'Tier 0 Administrator Accounts' }
        @{ Name = 'Workstations'; Path = 'OU=Tier2,OU=Corp'; Description = 'Tier 2 End-User Devices' }
    )

    SecurityGroups = @(
        @{ Name = 'T0-Administrators'; Path = 'OU=Groups,OU=Corp'; Scope = 'Global'; Category = 'Security' }
    )

    TestUsers = @(
        @{ SamAccountName = 'adm-alex-t0'; GivenName = 'Alex'; Surname = 'Turner'; Path = 'OU=Admins,OU=Tier0,OU=Corp'; Group = 'T0-Administrators' }
    )

    SitesAndSubnets = @(
        # SubnetCIDR accepts a single string or an array; LinkToSite creates an IP site link.
        @{ SiteName = 'Headquarters'; SubnetCIDR = @('10.10.0.0/16', '10.11.0.0/16'); LinkToSite = 'Default-First-Site-Name' }
    )

    GroupPolicyLinks = @(
        # The GPO must already exist; only the link is created.
        @{ GPOName = 'GPO-Tier0-Logon-Restrictions'; TargetOU = 'OU=Workstations,OU=Tier2,OU=Corp'; LinkEnabled = 'Yes'; Enforced = 'Yes' }
    )
}
```

---

## 🧪 Running Automated Pester Unit Tests

The tests need **Pester 5** and mock every ActiveDirectory and GroupPolicy cmdlet. They never load the ActiveDirectory module or contact a domain controller, and they run on machines without RSAT. CI runs both commands below on every push (`.github/workflows/ci.yml`).

```powershell
# Run Pester test suite (Pester 5.x)
Import-Module Pester -MinimumVersion 5.0.0
Invoke-Pester -Path .\Tests

# Run PSScriptAnalyzer linting
Invoke-ScriptAnalyzer -Path . -Recurse -Settings .pssa.psd1
```

---

## 🔗 Related Tooling & References

* 🛡️ **[ADOpsKit](https://github.com/Karanth1992/ADOpsKit):** Active Directory Operational Health, Replication Topology Diagrams, and Security Audit Module (Available on [PowerShell Gallery](https://www.powershellgallery.com/packages/ADOpsKit)).
* ⚙️ **[ADSetupKit](https://github.com/Karanth1992/ADSetupKit):** Windows Server provisioning and Active Directory domain controller bootstrapping toolkit.
* 📜 **[powershell-scripts](https://github.com/Karanth1992/powershell-scripts):** Standalone Active Directory admin scripts and multi-stage AI architecture documentation engine.
* 🌐 **[karanth.ovh](https://www.karanth.ovh):** Field notes, troubleshooting guides, and AD architectural deep-dives.

---

## 📜 Author & License

- **Author**: K Shankar R Karanth ([@Karanth1992](https://github.com/Karanth1992))
- **Website**: [karanth.ovh](https://karanth.ovh)
- **License**: MIT — see [LICENSE](LICENSE)

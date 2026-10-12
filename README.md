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
    C --> H[5. GPO Links & Logon Restrictions]
    
    C --> I[Test-ADLabCompliance]
    I --> J[Drift & Audit Report]
    
    C --> K[Export-ADLabConfiguration]
    K --> L[Exported Manifest .psd1]
```

---

## 🌟 Key Features

- 🏗️ **Idempotent Lab Provisioning (`New-ADLabEnvironment`)**: Provisions complete Active Directory environments (OUs, Security Groups, Test Accounts, Sites, Subnets, GPO Links) from a single declarative manifest file. Safe to re-run.
- 🔍 **Configuration Drift Auditing (`Test-ADLabCompliance`)**: Compares a live Active Directory domain against a target IaC `.psd1` specification and highlights missing objects or policy drift.
- 📤 **Reverse-Engineering State Exporter (`Export-ADLabConfiguration`)**: Scans an existing Active Directory forest and exports its structure into a clean IaC `.psd1` declarative template.
- 🛡️ **Remote Targeting & Safety**: Full support for `-Server`, `-Credential`, and `-WhatIf` / `SupportsShouldProcess` dry-run validation.

---

## 📂 Directory Structure

```text
ADLabProvisioner/
├── ADLabProvisioner.psd1          # Module Manifest
├── ADLabProvisioner.psm1          # Module Loader
├── .pssa.psd1                     # PSScriptAnalyzer Linter Config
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
New-ADLabEnvironment -ConfigPath ".\Configs\SampleLabConfig.psd1" -WhatIf
```

### 3. Execute Idempotent Provisioning
```powershell
New-ADLabEnvironment -ConfigPath ".\Configs\SampleLabConfig.psd1"
```

### 4. Target a Remote Domain Controller with Credentials
```powershell
$cred = Get-Credential
New-ADLabEnvironment -ConfigPath ".\Configs\SampleLabConfig.psd1" -Server "DC01.corp.contoso.com" -Credential $cred
```

### 5. Audit Live AD for Configuration Drift
```powershell
Test-ADLabCompliance -ConfigPath ".\Configs\SampleLabConfig.psd1"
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

    GroupPolicyLinks = @(
        @{ GPOName = 'GPO-Tier0-Logon-Restrictions'; TargetOU = 'OU=Workstations,OU=Tier2,OU=Corp'; LinkEnabled = 'Yes'; Enforced = 'Yes' }
    )
}
```

---

## 🧪 Running Automated Pester Unit Tests

```powershell
# Run Pester test suite
Invoke-Pester -Path .\Tests\ADLabProvisioner.Tests.ps1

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

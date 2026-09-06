# Pester Unit Tests for ADLabProvisioner

$ModuleRoot = Resolve-Path "$PSScriptRoot\.."
$ManifestPath = Join-Path $ModuleRoot "ADLabProvisioner.psd1"
$SampleConfigPath = Join-Path $ModuleRoot "Configs\SampleLabConfig.psd1"

Describe "ADLabProvisioner Module Manifest & Structure" {
    It "Module manifest file should exist" {
        (Test-Path $ManifestPath) | Should Be $true
    }

    It "Module manifest should be valid" {
        $manifest = Test-ModuleManifest -Path $ManifestPath -ErrorAction Stop
        $manifest.Name | Should Be "ADLabProvisioner"
        $manifest.Version.ToString() | Should Be "1.0.0"
    }

    It "FunctionsToExport should explicitly list exactly 3 public functions" {
        $manifest = Import-PowerShellDataFile -Path $ManifestPath
        $manifest.FunctionsToExport.Count | Should Be 3
        ($manifest.FunctionsToExport -contains "New-ADLabEnvironment") | Should Be $true
        ($manifest.FunctionsToExport -contains "Export-ADLabConfiguration") | Should Be $true
        ($manifest.FunctionsToExport -contains "Test-ADLabCompliance") | Should Be $true
    }

    It "Sample configuration template file should exist and be valid PSD1 data" {
        (Test-Path $SampleConfigPath) | Should Be $true
        $config = Import-PowerShellDataFile -Path $SampleConfigPath
        $config.ContainsKey('Forest') | Should Be $true
        $config.ContainsKey('OrganizationalUnits') | Should Be $true
        $config.ContainsKey('SecurityGroups') | Should Be $true
        $config.ContainsKey('TestUsers') | Should Be $true
        $config.ContainsKey('SitesAndSubnets') | Should Be $true
        $config.ContainsKey('GroupPolicyLinks') | Should Be $true
        $config.ContainsKey('UserRightsAssignments') | Should Be $true
    }
}

Describe "ADLabProvisioner Private Helpers" {
    BeforeAll {
        . (Join-Path $ModuleRoot "Private\Helpers.ps1")
    }

    It "Test-ADLPConfigFile should throw for non-existent file path" {
        { Test-ADLPConfigFile -Path "C:\NonExistentPath\Config.psd1" } | Should Throw
    }

    It "Test-ADLPConfigFile should parse valid configuration successfully" {
        $parsed = Test-ADLPConfigFile -Path $SampleConfigPath
        $parsed.Forest.DomainName | Should Be 'corp.contoso.com'
    }
}

Describe "ADLabProvisioner Cmdlet Binding & Parameters" {
    BeforeAll {
        Import-Module $ManifestPath -Force
    }

    It "New-ADLabEnvironment should support ShouldProcess (-WhatIf)" {
        $cmd = Get-Command New-ADLabEnvironment
        $cmd.CmdletBinding | Should Be $true
        $cmd.Parameters.ContainsKey('WhatIf') | Should Be $true
        $cmd.Parameters.ContainsKey('Confirm') | Should Be $true
    }

    It "All public cmdlets should accept -Server and -Credential parameters" {
        foreach ($func in @('New-ADLabEnvironment', 'Export-ADLabConfiguration', 'Test-ADLabCompliance')) {
            $cmd = Get-Command $func
            $cmd.Parameters.ContainsKey('Server') | Should Be $true
            $cmd.Parameters.ContainsKey('Credential') | Should Be $true
        }
    }
}

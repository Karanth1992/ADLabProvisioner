@{
    # Write-Host is used only by the Write-ADLP* console status helpers in Private\Helpers.ps1;
    # all data is returned as objects on the pipeline.
    ExcludeRules = @(
        'PSAvoidUsingWriteHost'
    )
}

$privateFiles = @(Get-ChildItem -LiteralPath (Join-Path -Path $PSScriptRoot -ChildPath 'Private') -Filter '*.ps1' -File -ErrorAction Stop)
foreach ($file in $privateFiles) { . $file.FullName }

$publicFiles = @(Get-ChildItem -LiteralPath (Join-Path -Path $PSScriptRoot -ChildPath 'Public') -Filter '*.ps1' -File -ErrorAction Stop)
foreach ($file in $publicFiles) { . $file.FullName }

Export-ModuleMember -Function $publicFiles.BaseName

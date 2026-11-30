#Requires -Version 5.1
[CmdletBinding()]
param([ValidateSet('win-x64','win-arm64')][string]$Runtime = 'win-x64')

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$output = Join-Path $root "artifacts\$Runtime"
foreach ($project in 'Service','Dashboard') {
    $name = "RemoteDWatchdog.$project"
    $source = Join-Path $root "src\$name\$name.csproj"
    $destination = Join-Path $output $project
    dotnet publish $source --configuration Release --runtime $Runtime --self-contained true --output $destination
    if ($LASTEXITCODE -ne 0) { throw "Publish failed for $name." }
}
Write-Host "Published to $output."

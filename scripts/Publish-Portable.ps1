#Requires -Version 5.1
[CmdletBinding()]
param([string]$PublishedDirectory)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$artifacts = Join-Path $root 'artifacts'
$stage = Join-Path $artifacts ('portable-' + [guid]::NewGuid().ToString('N'))
New-Item -Path $stage -ItemType Directory -Force | Out-Null
if (-not $PublishedDirectory) {
    $PublishedDirectory = Join-Path $stage 'published'
    foreach ($component in 'Service','Dashboard') {
        $name = "RemoteDWatchdog.$component"
        dotnet publish (Join-Path $root "src\$name\$name.csproj") --configuration Release --self-contained false -p:UseAppHost=false --output (Join-Path $PublishedDirectory $component)
        if ($LASTEXITCODE -ne 0) { throw "Publish failed for $name." }
    }
}

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$payload = Join-Path $stage 'payload.zip'
$archive = [IO.Compression.ZipFile]::Open($payload, [IO.Compression.ZipArchiveMode]::Create)
try {
    foreach ($component in 'Service','Dashboard') {
        $folder = Get-Item -LiteralPath (Join-Path $PublishedDirectory $component)
        foreach ($file in Get-ChildItem -LiteralPath $folder.FullName -Recurse -File) {
            if ($file.Extension -in '.pdb','.exe') { continue }
            $relative = $file.FullName.Substring($folder.FullName.Length + 1).Replace('\','/')
            [IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                $archive, $file.FullName, "$component/$relative", [IO.Compression.CompressionLevel]::Optimal) | Out-Null
        }
    }
} finally { $archive.Dispose() }

$compiler = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$source = Join-Path $root 'portable\Portable.cs'
$executable = Join-Path $stage 'RemoteDWatchdog.exe'
$icon = Join-Path $root 'src\RemoteDWatchdog.Dashboard\RemoteDWatchdog.ico'
& $compiler /nologo /target:winexe /platform:x64 "/out:$executable" "/win32icon:$icon" "/resource:$icon,RemoteDWatchdog.Shortcut.ico" "/resource:$payload,RemoteDWatchdog.Portable.zip" /reference:System.Windows.Forms.dll /reference:System.ServiceProcess.dll /reference:System.IO.Compression.dll /reference:System.IO.Compression.FileSystem.dll /reference:System.Web.Extensions.dll $source
if ($LASTEXITCODE -ne 0) { throw 'Portable launcher compilation failed.' }
$check = Start-Process -FilePath $executable -ArgumentList '--verify-package' -WindowStyle Hidden -Wait -PassThru
if ($check.ExitCode -ne 0) { throw 'Invalid portable payload.' }
Copy-Item -LiteralPath $executable -Destination $artifacts -Force
Write-Host "Created $artifacts\RemoteDWatchdog.exe."

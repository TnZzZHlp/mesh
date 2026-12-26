#Requires -Version 5.1
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
if ($env:PROCESSOR_ARCHITECTURE -ne 'AMD64') { throw 'Run in Windows x64 PowerShell.' }

$binary = Join-Path $PSScriptRoot 'mesh.exe'
if (!(Test-Path -LiteralPath $binary -PathType Leaf)) {
    if (!(Test-Path "$PSScriptRoot\crates\mesh-cli\Cargo.toml")) {
        throw 'Place mesh.exe beside install.ps1 or run from a Mesh checkout.'
    }
    Get-Command cargo, npm.cmd | Out-Null
    Push-Location $PSScriptRoot
    try {
        npm.cmd --prefix web ci
        if ($LASTEXITCODE) { throw 'npm ci failed' }
        npm.cmd --prefix web run build
        if ($LASTEXITCODE) { throw 'Web build failed' }
        cargo build --locked --release -p mesh-cli --bin mesh --target-dir target
        if ($LASTEXITCODE) { throw 'Mesh build failed' }
        $binary = Join-Path $PSScriptRoot 'target\release\mesh.exe'
    } finally { Pop-Location }
}
& $binary --version
if ($LASTEXITCODE) { throw 'Mesh verification failed' }

$dest = Join-Path $env:ProgramFiles 'Mesh'
$tmp = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ([guid]::NewGuid().ToString()))
try {
    $zip = Join-Path $tmp.FullName 'wintun.zip'
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -UseBasicParsing -Uri 'https://www.wintun.net/builds/wintun-0.14.1.zip' -OutFile $zip
    if ((Get-FileHash $zip -Algorithm SHA256).Hash -ne '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51') {
        throw 'Wintun SHA256 mismatch'
    }
    Expand-Archive -LiteralPath $zip -DestinationPath $tmp.FullName
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    Copy-Item -LiteralPath "$tmp\wintun\bin\amd64\wintun.dll" -Destination $dest -Force
    Copy-Item -LiteralPath "$tmp\wintun\LICENSE.txt" -Destination "$dest\Wintun-LICENSE.txt" -Force
    if ($binary -ne "$dest\mesh.exe") { Copy-Item -LiteralPath $binary -Destination $dest -Force }
} finally { Remove-Item -LiteralPath $tmp.FullName -Recurse -Force }

$state = Join-Path $env:ProgramData 'Mesh'
if (!(Test-Path -LiteralPath $state)) {
    New-Item -ItemType Directory -Path $state | Out-Null
}
icacls.exe $state /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE) { throw 'Failed to secure Mesh state directory' }
$path = [Environment]::GetEnvironmentVariable('Path', 'Machine')
if (($path -split ';') -notcontains $dest) {
    [Environment]::SetEnvironmentVariable('Path', "$path;$dest", 'Machine')
}
Write-Host "Installed $dest\mesh.exe"
Write-Host 'Open a new administrator terminal: mesh host  or  mesh join NETWORK_ID'

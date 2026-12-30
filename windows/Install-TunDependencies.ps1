#Requires -Version 5.1
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
if ($env:PROCESSOR_ARCHITECTURE -ne 'AMD64') {
    throw 'Run this installer from 64-bit PowerShell on Windows x64.'
}

$destination = Join-Path $PSScriptRoot '..\third_party\windows-tun'
New-Item -ItemType Directory -Path $destination -Force | Out-Null
$staging = Join-Path $destination ([guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $staging | Out-Null

$assets = @(
    @{
        Name = 'tun2socks'
        Url = 'https://github.com/xjasonlyu/tun2socks/releases/download/v2.6.0/tun2socks-windows-amd64.zip'
        Sha256 = '1429e2e3b1ea09052da2c65e5005538b5730d63da37e304f4ad6fd2698a66695'
    },
    @{
        Name = 'wintun'
        Url = 'https://www.wintun.net/builds/wintun-0.14.1.zip'
        Sha256 = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
    }
)

try {
    foreach ($asset in $assets) {
        $archive = Join-Path $staging ($asset.Name + '.zip')
        & curl.exe --fail --location --silent --show-error --max-time 90 --output $archive $asset.Url
        if ($LASTEXITCODE -ne 0) { throw "Could not download $($asset.Name) (curl exit $LASTEXITCODE)." }
        if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $asset.Sha256) {
            throw "SHA-256 mismatch for $($asset.Name)."
        }
        Expand-Archive -LiteralPath $archive -DestinationPath $staging
    }

    Copy-Item -LiteralPath (Join-Path $staging 'tun2socks-windows-amd64.exe') `
        -Destination (Join-Path $destination 'tun2socks.exe')
    Copy-Item -LiteralPath (Join-Path $staging 'wintun\bin\amd64\wintun.dll') -Destination $destination
    Copy-Item -LiteralPath (Join-Path $staging 'wintun\LICENSE.txt') `
        -Destination (Join-Path $destination 'wintun-LICENSE.txt')
    Write-Host "Verified TUN dependencies installed in: $destination"
} finally {
    Remove-Item -LiteralPath $staging -Recurse -Force
}

# Builds the ZenTrust client installer.
#   packaging\windows\build-msi.ps1 -Exe target\release\zt-node.exe -Version 0.0.1 -Out zentrust-node.msi
# Needs the WiX Toolset v5 (dotnet tool install --global wix --version 5.0.2)
# and both extensions
#   wix extension add -g WixToolset.Firewall.wixext/5.0.2
#   wix extension add -g WixToolset.UI.wixext/5.0.2
# Release builds are then signed with the company's code-signing
# certificate (signtool sign /fd sha256 /tr <timestamp url> ...): an
# unsigned installer works, but SmartScreen warns about it.
param(
  [Parameter(Mandatory)] [string] $Exe,
  [Parameter(Mandatory)] [string] $Version,
  [Parameter(Mandatory)] [string] $Out
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$work = Join-Path ([IO.Path]::GetTempPath()) ("zt-msi-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path "$work\dist" | Out-Null
try {
  # Wintun, the TUN driver tun-rs loads; redistributed unmodified under
  # its prebuilt-binaries licence. Pinned by hash.
  $wintunUrl = 'https://www.wintun.net/builds/wintun-0.14.1.zip'
  $wintunSha = '07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51'
  Invoke-WebRequest -Uri $wintunUrl -OutFile "$work\wintun.zip"
  $got = (Get-FileHash -Algorithm SHA256 "$work\wintun.zip").Hash
  if ($got -ne $wintunSha) { throw "wintun.zip has SHA-256 $got, expected $wintunSha" }
  Expand-Archive "$work\wintun.zip" -DestinationPath "$work\wintun"
  Copy-Item "$work\wintun\wintun\bin\amd64\wintun.dll" "$work\dist\wintun.dll"
  Copy-Item $Exe "$work\dist\zt-node.exe"
  # the tray app is built beside zt-node.exe (same package)
  $tray = Join-Path (Split-Path -Parent $Exe) 'zt-tray.exe'
  if (-not (Test-Path $tray)) { throw "$tray not found: build the zt-node package (both binaries)" }
  Copy-Item $tray "$work\dist\zt-tray.exe"
  Copy-Item (Join-Path (Split-Path -Parent $Exe) 'zt-desktop.exe') "$work\dist\zt-desktop.exe"
  & "$here\branding.ps1" -Out "$work\dist"
  Copy-Item "$here\notice.rtf" "$work\dist\notice.rtf"
  wix build -arch x64 -ext WixToolset.Firewall.wixext -ext WixToolset.UI.wixext -d "Version=$Version" -d "BinDir=$work\dist" "$here\zentrust-node.wxs" -o $Out
  if ($LASTEXITCODE -ne 0) { throw "wix build failed" }
  Write-Host "built $Out"
} finally {
  Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}

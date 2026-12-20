# Build the managed Windows profile using WiX 5 and a local certificate.
param(
 [Parameter(Mandatory)][string]$Version,
 [Parameter(Mandatory)][string]$Agent,
 [Parameter(Mandatory)][string]$Wintun,
 [Parameter(Mandatory)][string]$SignerId,
 [Parameter(Mandatory)][string]$SignTool,
 [Parameter(Mandatory)][string]$WiX,
 [Parameter(Mandatory)][string]$UiExtension,
 [Parameter(Mandatory)][string]$Destination,
 [string]$TimestampUrl,
 [switch]$Lab
)
$ErrorActionPreference='Stop'
$here=$PSScriptRoot
$compiler="$env:windir\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if(!$Lab){throw "This package is configured only for the lab feed."}
$certificate=Get-Item -LiteralPath "Cert:\CurrentUser\My\$SignerId"
if(!$certificate.HasPrivateKey -or $certificate.NotAfter -le (Get-Date).AddDays(7)){throw "Signing certificate unavailable or expires too soon"}
if((& $Agent --version) -ne "zt-node $Version"){throw "Agent version mismatch"}
if((Get-AuthenticodeSignature "$Wintun\bin\amd64\wintun.dll").Status -ne 'Valid'){throw 'Driver signature required'}
function Set-BuildSignature([string]$File){
 $options=@('sign','/fd','SHA256','/sha1',$SignerId)
 if($TimestampUrl){$options+=@('/tr',$TimestampUrl,'/td','SHA256')}
 & $SignTool @options $File|Out-Null
 if($LASTEXITCODE -or (Get-AuthenticodeSignature -LiteralPath $File).SignerCertificate.Thumbprint -ne $SignerId){throw "Signing failed on $File"}
}
$out=(New-Item -ItemType Directory -Path $Destination -Force).FullName
$dist=(New-Item -ItemType Directory -Path "$out\bin" -Force).FullName
Export-Certificate -Cert $certificate -FilePath "$dist\release.cer"|Out-Null
$pin=(Get-FileHash "$dist\release.cer").Hash.ToLowerInvariant()
"internal static class BuildInfo {internal const string Version = ""$Version"";internal const string Signer = ""$pin"";}"|Set-Content -Encoding ascii "$out\BuildInfo.cs"
'<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges><requestedExecutionLevel level="asInvoker" uiAccess="false"/></requestedPrivileges></security></trustInfo><application xmlns="urn:schemas-microsoft-com:asm.v3"><windowsSettings><dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true</dpiAware></windowsSettings></application></assembly>'|Set-Content -Encoding ascii "$out\app.manifest"
Copy-Item $Agent "$dist\zt-node.exe" -Force
Copy-Item "$Wintun\bin\amd64\wintun.dll" "$dist\wintun.dll" -Force
Copy-Item "$Wintun\LICENSE.txt" "$dist\Wintun-LICENSE.txt" -Force
Copy-Item "$here\connect.rtf" "$dist\notice.rtf" -Force
& "$here\branding.ps1" -Out $dist
$common=@('/nologo','/optimize+','/platform:x64','/codepage:65001','/target:winexe','/r:System.Web.Extensions.dll','/r:System.Security.dll')
& $compiler @common /r:System.ServiceProcess.dll "/out:$dist\ConnectService.exe" "$out\BuildInfo.cs" "$here\ConnectService.cs" "$here\ConnectUpdates.cs"
if($LASTEXITCODE){throw 'Service compilation failed'}
& $compiler @common "/out:$dist\ZenTrust.AgentLink.exe" "$out\BuildInfo.cs" "$here\..\..\services\registration\AgentLink.cs"
if($LASTEXITCODE){throw 'Discovery compilation failed'}
& $compiler @common /r:System.Windows.Forms.dll /r:System.Drawing.dll "/win32manifest:$out\app.manifest" "/win32icon:$dist\ZenTrust.ico" "/out:$dist\ZenTrustConnect.exe" "$out\BuildInfo.cs" "$here\ConnectClient.cs"
if($LASTEXITCODE){throw 'Client compilation failed'}
foreach($file in 'zt-node.exe','ZenTrustConnect.exe','ZenTrust.AgentLink.exe','ConnectService.exe'){Set-BuildSignature "$dist\$file"}
$msi="$out\ZenTrustConnect-$Version.msi"
& $WiX build -arch x64 -ext $UiExtension -d "Version=$Version" -d "BinDir=$dist" "$here\connect.wxs" -o $msi
if($LASTEXITCODE){throw 'MSI compilation failed'}
Set-BuildSignature $msi
$package=Get-Item $msi
$v=[Version]$Version
$meta=[ordered]@{product='zentrust-connect';channel='lab';version=$Version;arch='amd64';sequence=($v.Major*100000000L+$v.Minor*100000L+$v.Build);expires=[DateTimeOffset]::UtcNow.AddDays(7).ToUnixTimeSeconds();sha256=(Get-FileHash $msi).Hash.ToLowerInvariant();size=$package.Length}
$raw=[Text.Encoding]::UTF8.GetBytes(($meta|ConvertTo-Json -Compress))
$key=[Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($certificate)
try{
 $signature=$key.SignData($raw,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
 [IO.File]::WriteAllBytes("$out\release.json",$raw)
 [IO.File]::WriteAllBytes("$out\release.sig",$signature)
}finally{$key.Dispose()}
Write-Output "$Version $($meta.sha256)"

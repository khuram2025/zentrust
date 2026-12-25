# Sign the release manifest locally. Production binaries use Microsoft Artifact Signing.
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
 [string]$Dlib,
 [string]$Metadata,
 [switch]$Lab
)
$ErrorActionPreference='Stop'
$here=$PSScriptRoot
$compiler="$env:windir\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if(!$Lab -and (!$Dlib -or !$Metadata)){throw 'Microsoft Artifact Signing Dlib and metadata are required'}
$channel=if($Lab){'lab'}else{'stable'}
if($Version -notmatch '^\d+\.\d+\.\d+$' -or [version]$Version -gt [version]'255.255.65535' -or ([version]$Version).Minor -gt 255 -or ([version]$Version).Build -gt 65535){throw 'Invalid MSI version'}
$certificate=Get-Item -LiteralPath "Cert:\CurrentUser\My\$SignerId"
if(!$certificate.HasPrivateKey -or $certificate.NotAfter -le (Get-Date).AddDays(7)){throw "Signing certificate unavailable or expires too soon"}
if((& $Agent --version) -ne "zt-node $Version"){throw "Agent version mismatch"}
if((Get-AuthenticodeSignature "$Wintun\bin\amd64\wintun.dll").Status -ne 'Valid'){throw 'Driver signature required'}
function Set-BuildSignature([string]$File){
 $options=@('sign','/fd','SHA256')
 if($Lab){
   $options+=@('/sha1',$SignerId)
   if($TimestampUrl){$options+=@('/tr',$TimestampUrl,'/td','SHA256')}
 }else{
   $options+=@('/tr','http://timestamp.acs.microsoft.com','/td','SHA256','/dlib',$Dlib,'/dmdf',$Metadata)
 }
 if((Get-AuthenticodeSignature -LiteralPath $File).Status -eq 'NotSigned'){
   & $SignTool @options $File|Out-Null
   if($LASTEXITCODE){throw "Signing failed on $File"}
 }
 $sig=Get-AuthenticodeSignature -LiteralPath $File
 if($Lab){
   if($sig.SignerCertificate.Thumbprint -ne $SignerId){throw 'Unexpected lab signer'}
 }else{
   if($sig.Status -ne 'Valid' -or !$sig.TimeStamperCertificate -or $sig.SignerCertificate.GetNameInfo('SimpleName',$false) -cne 'Zentryc LLC'){throw "Publisher or timestamp verification failed on $File"}
   & $SignTool verify /pa /all /tw $File | Out-Null
   if($LASTEXITCODE){throw "Authenticode verification failed on $File"}
 }
}
$out=(New-Item -ItemType Directory -Path $Destination -Force).FullName
$dist=(New-Item -ItemType Directory -Path "$out\bin" -Force).FullName
Export-Certificate -Cert $certificate -FilePath "$dist\release.cer"|Out-Null
$pin=(Get-FileHash "$dist\release.cer").Hash.ToLowerInvariant()
"internal static class BuildInfo {internal const string Version = ""$Version"";internal const string Signer = ""$pin"";internal static readonly string Channel = ""$channel"";}"|Set-Content -Encoding ascii "$out\BuildInfo.cs"
'<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges><requestedExecutionLevel level="asInvoker" uiAccess="false"/></requestedPrivileges></security></trustInfo><application xmlns="urn:schemas-microsoft-com:asm.v3"><windowsSettings><dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true</dpiAware></windowsSettings></application></assembly>'|Set-Content -Encoding ascii "$out\app.manifest"
Copy-Item $Agent "$dist\zt-node.exe" -Force
Copy-Item "$Wintun\bin\amd64\wintun.dll" "$dist\wintun.dll" -Force
Copy-Item "$Wintun\LICENSE.txt" "$dist\Wintun-LICENSE.txt" -Force
Copy-Item "$here\connect.rtf" "$dist\notice.rtf" -Force
& "$here\branding.ps1" -Out $dist
$common=@('/nologo','/optimize+','/platform:x64','/codepage:65001','/target:winexe','/r:System.Web.Extensions.dll','/r:System.Security.dll')
& $compiler @common /r:System.ServiceProcess.dll "/out:$dist\ConnectService.exe" "$out\BuildInfo.cs" "$here\ConnectService.cs" "$here\ConnectUpdates.cs" "$here\TrayUpgrade.cs"
if($LASTEXITCODE){throw 'Service compilation failed'}
& $compiler @common /define:CONNECT_PACKAGE "/out:$dist\ZenTrust.AgentLink.exe" "$out\BuildInfo.cs" "$here\..\..\services\registration\AgentLink.cs"
if($LASTEXITCODE){throw 'Discovery compilation failed'}
& $compiler @common /r:System.Windows.Forms.dll /r:System.Drawing.dll "/win32manifest:$out\app.manifest" "/win32icon:$dist\ZenTrust.ico" "/out:$dist\ZenTrustConnect.exe" "$out\BuildInfo.cs" "$here\ConnectClient.cs" "$here\ConnectExperience.cs" "$here\ConnectPeers.cs" "$here\ConnectPath.cs"
if($LASTEXITCODE){throw 'Client compilation failed'}
foreach($file in 'zt-node.exe','ZenTrustConnect.exe','ZenTrust.AgentLink.exe','ConnectService.exe'){Set-BuildSignature "$dist\$file"}
$msi="$out\ZenTrustConnect-$Version.msi"
& $WiX build -arch x64 -ext $UiExtension -d "Version=$Version" -d "BinDir=$dist" "$here\connect.wxs" -o $msi
if($LASTEXITCODE){throw 'MSI compilation failed'}
Set-BuildSignature $msi
$package=Get-Item $msi
$v=[Version]$Version
$meta=[ordered]@{product='zentrust-connect';channel=$channel;version=$Version;arch='amd64';sequence=($v.Major*100000000L+$v.Minor*100000L+$v.Build);expires=[DateTimeOffset]::UtcNow.AddDays(30).ToUnixTimeSeconds();sha256=(Get-FileHash $msi).Hash.ToLowerInvariant();size=$package.Length}
$raw=[Text.Encoding]::UTF8.GetBytes(($meta|ConvertTo-Json -Compress))
$key=[Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($certificate)
try{
 $signature=$key.SignData($raw,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
 [IO.File]::WriteAllBytes("$out\release.json",$raw)
 [IO.File]::WriteAllBytes("$out\release.sig",$signature)
}finally{$key.Dispose()}
Write-Output "$Version $($meta.sha256)"

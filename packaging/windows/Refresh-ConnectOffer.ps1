# Extend an existing, signed Connect offer without changing the MSI bytes.
# Write the pair to a new directory for atomic promotion by the operator.
param(
 [Parameter(Mandatory)][string]$Release,
 [Parameter(Mandatory)][string]$Destination,
 [Parameter(Mandatory)][string]$SignerId
)
$ErrorActionPreference='Stop'
$cert=Get-Item -LiteralPath "Cert:\CurrentUser\My\$SignerId"
if(!$cert.HasPrivateKey -or $cert.NotAfter -lt (Get-Date).AddDays(31)){throw 'Manifest signing key unavailable or near expiry'}
$raw=[IO.File]::ReadAllBytes((Resolve-Path "$Release\release.json"))
$sig=[IO.File]::ReadAllBytes((Resolve-Path "$Release\release.sig"))
$key=[Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
$hash=[Security.Cryptography.HashAlgorithmName]::SHA256
$padding=[Security.Cryptography.RSASignaturePadding]::Pkcs1
try{
 if(!$key.VerifyData($raw,$sig,$hash,$padding)){throw 'Existing offer is not signed by the selected manifest key'}
 $m=([Text.Encoding]::UTF8.GetString($raw)|ConvertFrom-Json)
 if($m.product -cne 'zentrust-connect' -or $m.arch -cne 'amd64' -or $m.channel -cne 'stable' -or $m.version -notmatch '^\d+\.\d+\.\d+$'){throw 'Unexpected package'}
 $version=[version]$m.version
 if($m.sequence -ne ($version.Major*100000000L+$version.Minor*100000L+$version.Build)){throw 'Invalid sequence'}
 $msi=Get-Item -LiteralPath "$Release\agent.msi"
 $auth=Get-AuthenticodeSignature -LiteralPath $msi.FullName
 if($auth.Status -ne 'Valid' -or !$auth.TimeStamperCertificate -or $auth.SignerCertificate.GetNameInfo('SimpleName',$false) -cne 'Zentryc LLC'){throw 'Invalid MSI publisher or timestamp'}
 if($msi.Length -ne $m.size -or (Get-FileHash $msi.FullName).Hash -ne $m.sha256){throw 'Incorrect package digest or size'}
 $dest=(New-Item -ItemType Directory -Path $Destination).FullName
 $m.expires=[DateTimeOffset]::UtcNow.AddDays(30).ToUnixTimeSeconds()
 $body=[Text.Encoding]::UTF8.GetBytes(($m|ConvertTo-Json -Compress))
 $signature=$key.SignData($body,$hash,$padding)
 Copy-Item -LiteralPath $msi.FullName -Destination "$dest\agent.msi"
 if((Get-FileHash "$dest\agent.msi").Hash -ne $m.sha256){throw 'Package changed during staging'}
 [IO.File]::WriteAllBytes("$dest\release.json",$body)
 [IO.File]::WriteAllBytes("$dest\release.sig",$signature)
 Write-Output "Refreshed $version through $([DateTimeOffset]::FromUnixTimeSeconds($m.expires).ToString('u'))"
}finally{$key.Dispose()}

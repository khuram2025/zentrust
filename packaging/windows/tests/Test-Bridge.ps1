# Drive the actual bridge against stand-ins for gateways on loopback.
# This test never reads an installed profile and needs no service, network,
# certificate or administrator.
$ErrorActionPreference='Stop'
$dir=Join-Path ([IO.Path]::GetTempPath()) "zt-bridge-$([Guid]::NewGuid().ToString('N'))"
New-Item -Type Directory -Path $dir|Out-Null
try{
 $bridge="$PSScriptRoot\..\..\..\services\registration\AgentLink.cs"
 $compiler="$env:windir\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
 $common=@('/nologo','/optimize+','/platform:x64','/codepage:65001','/r:System.Web.Extensions.dll','/r:System.Security.dll')
 # As it ships, and alone. Both must build without the test program, and must
 # not contain the way in which that one leads addresses to loopback.
 [IO.File]::WriteAllText("$dir\BuildInfo.cs",'internal static class BuildInfo {internal const string Version = "1.0.0";}')
 & $compiler @common /target:winexe /define:CONNECT_PACKAGE "/out:$dir\Shipped.exe" "$dir\BuildInfo.cs" $bridge
 if($LASTEXITCODE){throw 'Bridge build failed'}
 & $compiler @common /target:winexe "/out:$dir\Alone.exe" $bridge
 if($LASTEXITCODE){throw 'Bridge does not build alone'}
 foreach($file in 'Shipped.exe','Alone.exe'){
  $type=[Reflection.Assembly]::Load([IO.File]::ReadAllBytes("$dir\$file")).GetType('AgentLink')
  $names=@($type.GetMethods([Reflection.BindingFlags]'NonPublic,Public,Static')|ForEach-Object Name)
  if($names -notcontains 'OpenDirect' -or $names -contains 'Reach' -or $names -contains 'Reached'){throw "Test code in $file"}
 }
 & $compiler @common /main:BridgeTest "/out:$dir\BridgeTest.exe" $bridge "$PSScriptRoot\DiscoveryChecks.cs" "$PSScriptRoot\BridgeTest.cs"
 if($LASTEXITCODE){throw 'Bridge harness build failed'}
 & "$dir\BridgeTest.exe" $dir
 $result=$LASTEXITCODE
}finally{
 # Only this run has written there. Also after a test that did not end.
 [IO.Directory]::Delete($dir,$true)
}
exit $result

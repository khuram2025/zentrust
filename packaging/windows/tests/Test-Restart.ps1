# Compile the actual client UI against a private, temporary HKCU registry key.
# This test never loads the service or calls a system restart API. With an
# existing folder in -Images it also saves a picture of every tested state.
param([string]$Images)
$ErrorActionPreference='Stop'
$id=[Guid]::NewGuid().ToString('N')
$dir=Join-Path ([IO.Path]::GetTempPath()) "zt-restart-$id"
$testKey="SOFTWARE\ZenTrustUITest-$id"
New-Item -Type Directory -Path $dir|Out-Null
try{
 $code=Get-Content "$PSScriptRoot\..\ConnectClient.cs" -Raw -Encoding UTF8
 $code=$code.Replace('Registry.LocalMachine','Registry.CurrentUser').Replace('SOFTWARE\ZenTrust\Connect',$testKey)
 $code=$code -replace 'static bool Admin\(\)\{[^\r\n]+','static bool Admin(){return true;}'
 if($code.Contains('LocalMachine') -or !$code.Contains('static bool Admin(){return true;}')){throw 'Unexpected test source'}
 $experience="$PSScriptRoot\..\ConnectExperience.cs"
 [IO.File]::WriteAllText("$dir\Client.cs",$code)
 $compiler="$env:windir\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
 & $compiler /nologo /platform:x64 /codepage:65001 /main:RestartTest /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.Web.Extensions.dll "/out:$dir\RestartTest.exe" "$dir\Client.cs" $experience "$PSScriptRoot\..\ConnectPeers.cs" "$PSScriptRoot\..\ConnectPath.cs" "$PSScriptRoot\RestartTest.cs"
 if($LASTEXITCODE){throw 'UI harness build failed'}
 if($Images){& "$dir\RestartTest.exe" (Resolve-Path -LiteralPath $Images).Path}else{& "$dir\RestartTest.exe"}
 if($LASTEXITCODE){throw "UI restart test failed ($LASTEXITCODE)"}
}finally{
 [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($testKey,$false)
 foreach($file in 'Client.cs','RestartTest.exe'){
  [IO.File]::Delete((Join-Path $dir $file))
 }
 [IO.Directory]::Delete($dir,$false)
}

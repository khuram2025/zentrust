# Compile the service unsigned, with a private folder and registry key, and
# check what it tells the client window. It never runs as a service here,
# needs no administrator and cannot reach the installed profile or Windows DNS.
$ErrorActionPreference='Stop'
$id=[Guid]::NewGuid().ToString('N')
$dir=Join-Path ([IO.Path]::GetTempPath()) "zt-control-$id"
$testKey="SOFTWARE\ZenTrustUITest-$id"
New-Item -ItemType Directory -Path "$dir\state\Gateway"|Out-Null
try{
 function Set-Private([string]$Code,[string]$From,[string]$To){
  if(!$Code.Contains($From)){throw "Unexpected test source: $From"}
  $Code.Replace($From,$To)
 }
 $service=Get-Content "$PSScriptRoot\..\ConnectService.cs" -Raw -Encoding UTF8
 $service=Set-Private $service 'Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"ZenTrustConnect")' 'Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"state")'
 $service=Set-Private $service '@"WindowsPowerShell\v1.0\powershell.exe"' '"no-such-program.exe"'
 $updates=Get-Content "$PSScriptRoot\..\ConnectUpdates.cs" -Raw -Encoding UTF8
 $sources=@()
 foreach($item in @{Service=$service;Updates=$updates}.GetEnumerator()){
  $code=Set-Private $item.Value 'Registry.LocalMachine' 'Registry.CurrentUser'
  $code=Set-Private $code 'SOFTWARE\ZenTrust\Connect' $testKey
  if($code.Contains('LocalMachine.') -or $code.Contains('CommonApplicationData')){throw 'Unexpected test source'}
  [IO.File]::WriteAllText("$dir\$($item.Key).cs",$code)
  $sources+="$dir\$($item.Key).cs"
 }
 [IO.File]::WriteAllText("$dir\BuildInfo.cs",'internal static class BuildInfo {internal const string Version="1.0.0";internal const string Signer="";internal static readonly string Channel="lab";}')
 $compiler="$env:windir\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
 & $compiler /nologo /platform:x64 /codepage:65001 /main:ControlTest /r:System.Web.Extensions.dll /r:System.Security.dll /r:System.ServiceProcess.dll "/out:$dir\ControlTest.exe" "$dir\BuildInfo.cs" @sources "$PSScriptRoot\..\TrayUpgrade.cs" "$PSScriptRoot\ControlTest.cs"
 if($LASTEXITCODE){throw 'Service test build failed'}
 & "$dir\ControlTest.exe"
 if($LASTEXITCODE){throw "Service test failed ($LASTEXITCODE)"}
}finally{
 [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($testKey,$false)
 foreach($file in 'BuildInfo.cs','Service.cs','Updates.cs','ControlTest.exe','state\enrolment.json','state\status.json','state\Gateway\link.json','state\Gateway\connection.txt'){
  [IO.File]::Delete((Join-Path $dir $file))
 }
 foreach($folder in 'state\Gateway','state',''){[IO.Directory]::Delete((Join-Path $dir $folder),$false)}
}

# Exercise the service's Windows readback logic without touching the OS.
$ErrorActionPreference='Stop'
$source=Get-Content -LiteralPath "$PSScriptRoot\..\ConnectService.cs" -Raw
$match=[regex]::Match($source,'(?s)const string DnsCommand=@"(.*?)";')
if(!$match.Success){throw 'Missing DNS command'}
$mock=@'
$script:rules=@()
function Get-DnsClientNrptRule { $script:rules }
function Add-DnsClientNrptRule($Namespace,$NameServers,$Comment) {
 if($env:ZT_TEST_FAULT -ne 'dns'){
  $script:rules+=([pscustomobject]@{Name='id';Namespace=$Namespace;NameServers=$NameServers;Comment=$Comment})
 }
}
function Remove-DnsClientNrptRule($Name,[switch]$Force) { throw 'Unexpected delete' }
function Get-NetIPAddress($InterfaceAlias,$AddressFamily) {
 if ($InterfaceAlias -ne 'zt-0123456789ab'){throw 'Wrong membership adapter'}
 [pscustomobject]@{IPAddress=if($env:ZT_TEST_FAULT -eq 'native-ip'){'10.2.1.3'}else{'10.2.1.2'}}
}
function Get-NetRoute($InterfaceAlias,$AddressFamily) {
 if($env:ZT_TEST_FAULT -like 'native*'){
  if($InterfaceAlias -ne 'zt-0123456789ab'){throw 'Wrong route interface'}
  if($env:ZT_TEST_FAULT -ne 'native-missing'){[pscustomobject]@{Protocol='NetMgmt';DestinationPrefix='192.0.2.0/28'}}
  return
 }
 if($InterfaceAlias -ne 'ztp4' -or $AddressFamily -ne 'IPv4'){throw 'Wrong adapter'}
 [pscustomobject]@{Protocol='Local';DestinationPrefix='224.0.0.0/4'}
 if($env:ZT_TEST_FAULT -ne 'missing'){
  [pscustomobject]@{Protocol='NetMgmt';DestinationPrefix='192.0.2.0/28'}
 }
}
'@
function Test-Readback([string]$Fault,[int]$Expected){
 $start=New-Object Diagnostics.ProcessStartInfo
 $start.FileName="$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
 $start.UseShellExecute=$false
 $start.CreateNoWindow=$true
 $start.RedirectStandardError=$true
 $start.EnvironmentVariables['ZT_TEST_FAULT']=$Fault
 $start.EnvironmentVariables['ZT_DNS_PLAN']='{"corp.example":"192.0.2.1"}'
 $start.EnvironmentVariables['ZT_CONNECT_ROUTES']=if($Fault -eq 'stale'){'[]'}else{'["192.0.2.0/28"]'}
 if($Fault -like 'native*'){$start.EnvironmentVariables['ZT_CONNECT_ROUTES']='{"zt-0123456789ab":{"ip":"10.2.1.2","prefixes":["192.0.2.0/28"]}}'}
 $code=$mock+[Environment]::NewLine+$match.Groups[1].Value
 $start.Arguments='-NoProfile -NonInteractive -EncodedCommand '+[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
 $child=[Diagnostics.Process]::Start($start)
 try{
  $details=$child.StandardError.ReadToEnd()
  $child.WaitForExit()
  if($child.ExitCode -ne $Expected){throw "Unexpected $Fault status $($child.ExitCode) $details"}
 }finally{$child.Dispose()}
}
Test-Readback 'matched' 0
Test-Readback 'missing' 2
Test-Readback 'stale' 2
Test-Readback 'dns' 1
Test-Readback 'native' 0
Test-Readback 'native-ip' 2
Test-Readback 'native-missing' 2
Write-Output 'Passed membership address and interface route checks'
Write-Output 'Passed matching routes, missing route, stale route and DNS readback failure'

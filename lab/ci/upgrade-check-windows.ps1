# The Windows client's upgrade and rollback with the EXACT installers from
# two earlier CI runs, on a disposable CI runner (no TPM, so the software key
# provider). What the pilot does on its Windows VM, minus the enrolment.
#
#   lab\ci\upgrade-check-windows.ps1 -Base base\zentrust-node.msi -Next next\zentrust-node.msi -Out out
#
# Destructive for the machine it runs on.
param(
  [Parameter(Mandatory)] [string] $Base,
  [Parameter(Mandatory)] [string] $Next,
  [Parameter(Mandatory)] [string] $Out
)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$Base = (Resolve-Path $Base).Path
$Next = (Resolve-Path $Next).Path
$noTpm = '--tpm software up --windows-service'
$state = 'C:\ProgramData\ZenTrust'
$results = [System.Collections.Generic.List[string]]::new()

function Msi([string[]] $argv) {
  (Start-Process msiexec -Wait -PassThru -ArgumentList $argv).ExitCode
}
function SvcArgs { (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\ZenTrust' -ErrorAction SilentlyContinue).ImagePath }
function Installed {
  @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' | Get-ItemProperty |
    Where-Object DisplayName -eq 'ZenTrust')
}
function Running { (Get-Service ZenTrust -ErrorAction SilentlyContinue).Status -eq 'Running' }
function Check([string] $name, [bool] $ok, [string] $detail) {
  $line = "| $name | $(if ($ok) { 'PASS' } else { 'FAIL' }) | $detail |"
  $results.Add($line); Write-Host $line
  if (-not $ok) { throw "$name failed: $detail" }
}
function Note([string] $name, [string] $detail) {
  $line = "| $name | NOTE | $detail |"
  $results.Add($line); Write-Host $line
}
function Wait-Running { for ($i = 0; $i -lt 20 -and -not (Running); $i++) { Start-Sleep -Seconds 1 }; Running }

$files = @(
  "BASE  $((Get-FileHash $Base -Algorithm SHA256).Hash.ToLower())  $(Split-Path -Leaf $Base)",
  "NEXT  $((Get-FileHash $Next -Algorithm SHA256).Hash.ToLower())  $(Split-Path -Leaf $Next)"
)
$files | Set-Content "$Out\tested-files.txt"
$files | ForEach-Object { Write-Host $_ }
$results.Add('| Step | Result | Detail |')
$results.Add('| --- | --- | --- |')

try {
  # 1. the pilot path: BASE, then NEXT with the arguments passed again
  $rc = Msi @('/i', $Base, '/qn', '/l*v', "$Out\base.log", "ZT_SERVICE_ARGS=`"$noTpm`"")
  Check 'install BASE without a TPM' ($rc -eq 0 -and (Wait-Running)) "exit $rc, version $((Installed).DisplayVersion)"
  $baseVersion = (Installed).DisplayVersion
  Set-Content -Path "$state\ci-marker" -Value 'stands in for the enrolment'
  $rc = Msi @('/i', $Next, '/qn', '/l*v', "$Out\upgrade.log", "ZT_SERVICE_ARGS=`"$noTpm`"")
  $p = Installed
  Check 'upgrade to NEXT, arguments passed again' ($rc -eq 0 -and (Wait-Running) -and $p.Count -eq 1) "exit $rc, $baseVersion -> $($p.DisplayVersion)"
  Check 'service arguments after the upgrade' ((SvcArgs) -match [regex]::Escape($noTpm)) (SvcArgs)
  Check 'state kept across the upgrade' (Test-Path "$state\ci-marker") $state
  $v = & 'C:\Program Files\ZenTrust\zt-node.exe' --version
  Check 'client binary is NEXT' ($v -match [regex]::Escape($p.DisplayVersion)) $v
  $saved = (Get-ItemProperty 'HKLM:\SOFTWARE\ZenTrust' -ErrorAction SilentlyContinue).ServiceArgs
  Check 'NEXT saved the arguments for later upgrades' ($saved -eq $noTpm) "$saved"
  # 2. downgrade refused, rollback by uninstall and reinstall
  $rc = Msi @('/i', $Base, '/qn', "ZT_SERVICE_ARGS=`"$noTpm`"")
  Check 'downgrade over NEXT is refused' ($rc -ne 0 -and (Running) -and (Installed).DisplayVersion -eq $p.DisplayVersion) "exit $rc, NEXT still running"
  $rc = Msi @('/x', $Next, '/qn')
  Check 'rollback: uninstall NEXT' ($rc -eq 0 -and -not (Get-Service ZenTrust -ErrorAction SilentlyContinue) -and (Test-Path "$state\ci-marker")) "exit $rc, service removed, state kept"
  $rc = Msi @('/i', $Base, '/qn', "ZT_SERVICE_ARGS=`"$noTpm`"")
  Check 'rollback: install BASE again' ($rc -eq 0 -and (Wait-Running) -and (Installed).DisplayVersion -eq $baseVersion -and (Test-Path "$state\ci-marker")) "exit $rc, version $((Installed).DisplayVersion), state kept"
  $rc = Msi @('/x', $Base, '/qn')
  Check 'clean up' ($rc -eq 0) "exit $rc"

  # 3. the gap: BASE did not save its arguments, so an upgrade without them
  # falls back to the TPM default
  $rc = Msi @('/i', $Base, '/qn', "ZT_SERVICE_ARGS=`"$noTpm`"")
  Check 'install BASE without a TPM (again)' ($rc -eq 0 -and (Wait-Running)) "exit $rc"
  $rc = Msi @('/i', $Next, '/qn', '/l*v', "$Out\upgrade-noargs.log")
  $a = SvcArgs
  Note 'upgrade from BASE without passing the arguments' "exit $rc; service $((Get-Service ZenTrust -ErrorAction SilentlyContinue).Status); arguments now: $a"
  # either the TPM default is installed, or the upgrade fails because the
  # service cannot start with it and BASE stays: both mean "pass them again"
  Check 'documented gap: an upgrade from BASE without the arguments does not keep the no-TPM setting' (($a -match '--tpm platform') -or ($rc -ne 0)) "exit $rc; $a"
  foreach ($m in @($Next, $Base)) { Msi @('/x', $m, '/qn') | Out-Null }
} finally {
  $results | Set-Content "$Out\results.md"
  if ($env:GITHUB_STEP_SUMMARY) {
    "## Windows client: upgrade and rollback with the exact CI installers" | Add-Content $env:GITHUB_STEP_SUMMARY
    '```' | Add-Content $env:GITHUB_STEP_SUMMARY
    $files | Add-Content $env:GITHUB_STEP_SUMMARY
    '```' | Add-Content $env:GITHUB_STEP_SUMMARY
    $results | Add-Content $env:GITHUB_STEP_SUMMARY
  }
}

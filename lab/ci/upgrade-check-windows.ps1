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
if ($env:GITHUB_ACTIONS) {
  # the hashes as annotations, readable without downloading anything
  foreach ($f in $files) {
    $w = $f -split '\s+'
    Write-Host "::notice title=sha256 $($w[0].ToLower()) $($w[2])::$($w[1])"
  }
}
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

  # 3. an upgrade WITHOUT passing the arguments. What is right depends on
  # BASE: from 0.0.3 the installer saves them, so the upgrade must keep the
  # no-TPM setting; 0.0.1 did not save them, so the upgrade falls back to the
  # TPM default (the documented gap: pass them again).
  $rc = Msi @('/i', $Base, '/qn', "ZT_SERVICE_ARGS=`"$noTpm`"")
  Check 'install BASE without a TPM (again)' ($rc -eq 0 -and (Wait-Running)) "exit $rc"
  $baseSaved = (Get-ItemProperty 'HKLM:\SOFTWARE\ZenTrust' -ErrorAction SilentlyContinue).ServiceArgs
  $rc = Msi @('/i', $Next, '/qn', '/l*v', "$Out\upgrade-noargs.log")
  $a = SvcArgs
  Note 'upgrade from BASE without passing the arguments' "BASE $baseVersion saved: '$baseSaved'; exit $rc; service $((Get-Service ZenTrust -ErrorAction SilentlyContinue).Status); arguments now: $a"
  if ($baseSaved -eq $noTpm) {
    $saved = (Get-ItemProperty 'HKLM:\SOFTWARE\ZenTrust' -ErrorAction SilentlyContinue).ServiceArgs
    Check 'BASE saved its arguments: an upgrade without them keeps the no-TPM setting' ($rc -eq 0 -and (Wait-Running) -and ($a -match [regex]::Escape($noTpm)) -and ($a -notmatch '--tpm platform') -and $saved -eq $noTpm) "exit $rc; $a; saved '$saved'"
    Check 'client binary is NEXT after the upgrade without arguments' ((& 'C:\Program Files\ZenTrust\zt-node.exe' --version) -match [regex]::Escape($p.DisplayVersion)) $p.DisplayVersion
  } elseif (-not $baseSaved -and ([version]$baseVersion -ge [version]'0.0.3')) {
    Check 'BASE saved the arguments it was given' $false "BASE $baseVersion (0.0.3 and later save them) saved nothing"
  } elseif (-not $baseSaved) {
    # either the TPM default is installed, or the upgrade fails because the
    # service cannot start with it and BASE stays: both mean "pass them again"
    Check 'documented gap (BASE saved nothing): an upgrade without the arguments does not keep the no-TPM setting' (($a -match '--tpm platform') -or ($rc -ne 0)) "exit $rc; $a"
  } else {
    Check 'BASE saved the arguments it was given' $false "saved '$baseSaved', given '$noTpm'"
  }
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

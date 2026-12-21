# Runs the console walkthrough on Windows against a locally built controller,
# a throwaway PostgreSQL cluster and installed Chrome, on loopback only. The
# Windows counterpart of run.sh.
#
# Needs: cargo on PATH (and CARGO_TARGET_DIR if the build goes elsewhere than
# target\), PostgreSQL binaries (-PgBin or ZT_PG_BIN), Node.js, and the
# playwright-core package where node finds it (-NodePath or ZT_E2E_NODE_PATH,
# a node_modules folder outside the console's package.json).
# Every password is generated for this run and never printed; the cluster,
# controller state and node state are removed at the end.
param(
  [string]$PgBin = $(if ($env:ZT_PG_BIN) { $env:ZT_PG_BIN } else { Join-Path $HOME '.cache\zentrust-dev\pgsql\bin' }),
  [string]$NodePath = $env:ZT_E2E_NODE_PATH,
  [string]$Channel = 'chrome',
  [switch]$NoBuild
)
# native tools write progress to stderr; failures are caught by exit code instead
$ErrorActionPreference = 'Continue'
$here = $PSScriptRoot
$root = (Resolve-Path (Join-Path $here '..\..')).Path
$started = Get-Date

function Get-FreePort([string]$Kind = 'tcp') {
  if ($Kind -eq 'udp') {
    $u = New-Object System.Net.Sockets.UdpClient (New-Object System.Net.IPEndPoint ([System.Net.IPAddress]::Loopback, 0))
    try { return $u.Client.LocalEndPoint.Port } finally { $u.Close() }
  }
  $l = New-Object System.Net.Sockets.TcpListener ([System.Net.IPAddress]::Loopback, 0)
  $l.Start(); try { return $l.LocalEndpoint.Port } finally { $l.Stop() }
}
function New-Secret([int]$Bytes) {
  $b = New-Object byte[] $Bytes
  [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
  return -join ($b | ForEach-Object { $_.ToString('x2') })
}
# Runs a tool with output in files rather than pipes: a server that pg_ctl starts inherits its
# handles, and Windows PowerShell puts a byte order mark in front of text piped to a program.
# Standard input, which may hold a generated password, goes through a file deleted at once.
function Invoke-Tool([string]$Exe, [string[]]$Arguments, [string]$Stdin) {
  $name = [System.IO.Path]::GetFileNameWithoutExtension($Exe)
  $out = Join-Path $work "$name.out"; $err = Join-Path $work "$name.err"
  $options = @{ FilePath = $Exe; ArgumentList = ($Arguments | ForEach-Object { '"' + $_ + '"' }); NoNewWindow = $true; PassThru = $true
    RedirectStandardOutput = $out; RedirectStandardError = $err }
  $stdinFile = $null
  if ($Stdin) {
    $stdinFile = Join-Path $work ('stdin-' + (New-Secret 6))
    [System.IO.File]::WriteAllText($stdinFile, $Stdin + "`n", (New-Object System.Text.UTF8Encoding $false))
    $options.RedirectStandardInput = $stdinFile
  }
  try {
    $p = Start-Process @options
    $null = $p.Handle  # keeps the exit code readable in Windows PowerShell
    $p.WaitForExit()
  } finally { if ($stdinFile) { Remove-Item -Force $stdinFile } }
  # postgres in single-user mode reports a failed statement but still exits 0
  $text = (Get-Content -Raw $out, $err -ErrorAction SilentlyContinue) -join "`n"
  if ($p.ExitCode -or $text -match '(?m)\b(ERROR|FATAL):') {
    $text -split "`n" | Where-Object { $_ -match 'error|fatal' -and -not ($pgPassword -and $_.Contains($pgPassword)) -and -not ($env:ZT_ADMIN_PASSWORD -and $_.Contains($env:ZT_ADMIN_PASSWORD)) } | Select-Object -First 5
    throw "$name failed with exit code $($p.ExitCode)"
  }
}
function Invoke-Pg([string]$Tool, [string[]]$Arguments, [string]$Stdin) { Invoke-Tool (Join-Path $PgBin "$Tool.exe") $Arguments $Stdin }

if (-not (Test-Path (Join-Path $PgBin 'pg_ctl.exe'))) { throw "PostgreSQL binaries not found in $PgBin" }
if ($NodePath) { $env:NODE_PATH = $NodePath }

if (-not $NoBuild) {
  Push-Location $root
  try {
    $drive = Get-PSDrive ((Resolve-Path $root).Path.Substring(0, 1))
    if ($drive.Free -lt 6GB) { throw ('only {0:N1} GB free on {1}:, a debug build needs about 6 GB' -f ($drive.Free / 1GB), $drive.Name) }
    # A target directory shared with another checkout of this workspace can hand cargo stale
    # artifacts of the same crates; point CARGO_TARGET_DIR at one for this checkout alone.
    foreach ($package in 'zt-controller', 'zt-node') {
      cargo build --locked -p $package
      if ($LASTEXITCODE) { throw "cargo build -p $package failed" }
    }
    Push-Location console
    try { npm.cmd run build; if ($LASTEXITCODE) { throw 'console build failed' } } finally { Pop-Location }
  } finally { Pop-Location }
}
$target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $root 'target' }

$work = Join-Path ([System.IO.Path]::GetTempPath()) ('zt-e2e-' + (New-Secret 6))
New-Item -ItemType Directory $work | Out-Null
$cluster = Join-Path $work 'pg'
$ctl = $null
$pgStarted = $false
try {
  # the target directory may be shared: run copies, so another build cannot swap them mid-run
  $bin = Join-Path $work 'bin'
  New-Item -ItemType Directory $bin | Out-Null
  foreach ($exe in 'zt-controller.exe', 'zt-node.exe') { Copy-Item (Join-Path $target "debug\$exe") $bin -ErrorAction Stop }

  # throwaway PostgreSQL: no trust logins, one role with a generated password
  $pgPort = Get-FreePort
  $pgPassword = New-Secret 30
  Invoke-Pg initdb @('-D', $cluster, '-U', 'postgres', '-E', 'UTF8', '--locale=C', '--auth=reject')
  Invoke-Pg postgres @('--single', '-D', $cluster, 'postgres') "CREATE ROLE zte2e LOGIN CREATEDB PASSWORD '$pgPassword';"
  Set-Content -Encoding ascii (Join-Path $cluster 'pg_hba.conf') 'host all zte2e 127.0.0.1/32 scram-sha-256'
  Invoke-Pg pg_ctl @('-D', $cluster, '-w', '-l', (Join-Path $work 'pg.log'), '-o', "-h 127.0.0.1 -p $pgPort", 'start')
  $pgStarted = $true
  $env:PGPASSWORD = $pgPassword
  Invoke-Pg psql @('-X', '-w', '-q', '-v', 'ON_ERROR_STOP=1', '-h', '127.0.0.1', '-p', "$pgPort", '-U', 'zte2e', '-d', 'postgres', '-c', 'CREATE DATABASE zt_e2e')
  Remove-Item Env:PGPASSWORD

  $adminPort = Get-FreePort; $devicePort = Get-FreePort; $edgePort = Get-FreePort udp
  $env:ZT_DATABASE_URL = "postgres://zte2e:$pgPassword@127.0.0.1:$pgPort/zt_e2e"
  $env:ZT_ADMIN_PASSWORD = 'e2e ' + (New-Secret 12)
  $env:ZT_NODE_BIN = Join-Path $bin 'zt-node.exe'
  $env:ZT_NODE_STATE = Join-Path $work 'node'
  $env:ZT_E2E_OUT = if ($env:ZT_E2E_OUT) { $env:ZT_E2E_OUT } else { Join-Path $root 'console\e2e-out' }
  $env:ZT_E2E_CONSOLE = "https://localhost:$adminPort/"
  $env:ZT_E2E_DEVICE_API = "https://127.0.0.1:$devicePort"
  $env:ZT_E2E_CHANNEL = $Channel
  New-Item -ItemType Directory $env:ZT_NODE_STATE | Out-Null

  $controller = Join-Path $bin 'zt-controller.exe'
  Invoke-Tool $controller @('create-user', '--username', 'admin', '--role', 'owner') $env:ZT_ADMIN_PASSWORD
  $log = Join-Path $work 'ctl.log'
  $ctl = Start-Process -FilePath $controller -PassThru -NoNewWindow -RedirectStandardOutput $log -RedirectStandardError (Join-Path $work 'ctl.err') -ArgumentList @(
    'serve', '--state-dir', (Join-Path $work 'ctl'), '--device-listen', "127.0.0.1:$devicePort", '--admin-listen', "127.0.0.1:$adminPort",
    '--edge-listen', "127.0.0.1:$edgePort", '--console-dir', (Join-Path $root 'console\dist'), '--name', 'localhost')
  $text = ''
  for ($i = 0; $i -lt 100 -and $text -notmatch 'controller listening'; $i++) {
    Start-Sleep -Milliseconds 200
    $text = ((Get-Content -Raw $log -ErrorAction SilentlyContinue) + (Get-Content -Raw (Join-Path $work 'ctl.err') -ErrorAction SilentlyContinue)) -replace "\x1b\[[0-9;]*m", ''
    if ($ctl.HasExited) { break }
  }
  if ($text -notmatch 'pin=(\S+)') { $text -split "`n" | Select-Object -Last 30; throw 'controller did not start' }
  $env:PIN = $Matches[1]

  node (Join-Path $here 'walkthrough.cjs')
  $failed = $LASTEXITCODE
  if ($failed) {
    '--- controller log ---'
    ((Get-Content -Raw $log) + (Get-Content -Raw (Join-Path $work 'ctl.err'))) -replace "\x1b\[[0-9;]*m", '' -split "`n" | Select-Object -Last 50
  }
  'walkthrough {0} in {1:N0} s' -f $(if ($failed) { 'FAILED' } else { 'passed' }), ((Get-Date) - $started).TotalSeconds
  exit $failed
} finally {
  if ($ctl -and -not $ctl.HasExited) { Stop-Process -Id $ctl.Id -Force; $ctl.WaitForExit() }
  Get-Process zt-node -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$work*" } | Stop-Process -Force
  if ($pgStarted) { & (Join-Path $PgBin 'pg_ctl.exe') -D $cluster -w -m fast stop *> $null }
  foreach ($name in 'ZT_DATABASE_URL', 'ZT_ADMIN_PASSWORD', 'PIN', 'PGPASSWORD') { Remove-Item "Env:$name" -ErrorAction SilentlyContinue }
  Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}

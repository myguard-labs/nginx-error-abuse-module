# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/verify-windows-msvc.ps1 -- what the MSVC build must do. Run it in the
# nginx build directory, after nmake:
#   the module is linked in, valid directives pass and an unknown one is refused;
#   a ban survives a restart, one worker owns the snapshot, a live lease is not
#   stolen and a stale one is reclaimed.
# Binds 127.0.0.1:18080. ci/tests/tools/test_windows_snapshot.py runs the wait for
# the snapshot on its own; it finds that part by its first and last line.
$ErrorActionPreference = 'Stop'

if (-not (Test-Path objs\nginx.exe)) { throw 'nginx.exe missing' }
if (-not (Test-Path objs\addon\src\ngx_http_error_abuse_win32.obj)) {
  throw 'Win32 module object missing'
}
if ((Get-Content objs\ngx_modules.c -Raw) -notmatch
    'ngx_http_error_abuse_module') { throw 'module table entry missing' }
New-Item -ItemType Directory -Force -Path conf, logs, temp, html | Out-Null
$snapshot = ((Resolve-Path temp).Path -replace '\\', '/') + '/abuse.state'
function Write-Config([string]$directive, [string]$location) {
  @(
    'worker_processes 2;',
    'error_log logs/error.log notice;',
    'events { worker_connections 64; }',
    'http {',
    "  $directive",
    '  server {',
    '    listen 127.0.0.1:18080;',
    "    location / { $location }",
    '  }',
    '}'
  ) | Set-Content -Encoding ascii conf/nginx.conf
}
function Test-Config {
  $stdout = 'logs/config.stdout'
  $stderr = 'logs/config.stderr'
  $process = Start-Process -FilePath (Resolve-Path .\objs\nginx.exe) `
    -ArgumentList '-p', '.', '-c', 'conf/nginx.conf', '-t' `
    -Wait -PassThru -NoNewWindow `
    -RedirectStandardOutput $stdout -RedirectStandardError $stderr
  Get-Content $stdout, $stderr | Write-Host
  return $process.ExitCode
}
Write-Config '' 'root html;'
$exitCode = Test-Config
if ($exitCode -ne 0) {
  throw "baseline configuration failed (exit $exitCode)"
}
$baseZone = 'error_abuse_zone zone=abuse:1m interval=10s ' +
            'threshold=2 block=60s;'
Write-Config $baseZone 'error_abuse zone=abuse; root html;'
$exitCode = Test-Config
if ($exitCode -ne 0) {
  throw "non-persistent zone failed (exit $exitCode)"
}
$zone = 'error_abuse_zone zone=abuse:1m interval=10s ' +
        'threshold=2 block=60s ' +
        "persist=$snapshot persist_interval=200ms;"
Write-Config $zone 'error_abuse zone=abuse; root html;'
$exitCode = Test-Config
if ($exitCode -ne 0) {
  throw "valid directive rejected (exit $exitCode)"
}
Write-Config 'error_abuse_NOT_A_DIRECTIVE on;' 'root html;'
$exitCode = Test-Config
if ($exitCode -eq 0) { throw 'bogus directive accepted' }

# Persistence and ownership, with a real server.
@(
  'worker_processes 2;',
  'error_log logs/error.log notice;',
  'events { worker_connections 64; }',
  'http {',
  "  $zone",
  '  server {',
  '    listen 127.0.0.1:18080;',
  '    location = /health { root html; }',
  '    location / { error_abuse zone=abuse; root html; }',
  '  }',
  '}'
) | Set-Content -Encoding ascii conf/nginx.conf
Set-Content -Encoding ascii -NoNewline html/health 'ok'

function Start-Nginx {
  $p = Start-Process -FilePath (Resolve-Path .\objs\nginx.exe) `
    -ArgumentList '-p', '.', '-c', 'conf/nginx.conf' `
    -PassThru -NoNewWindow
  foreach ($i in 1..60) {
    try {
      Invoke-WebRequest -Uri 'http://127.0.0.1:18080/health' `
        -SkipHttpErrorCheck -ConnectionTimeoutSeconds 2 `
        -OperationTimeoutSeconds 2 | Out-Null
      return $p
    } catch { Start-Sleep -Milliseconds 250 }
  }
  if (Test-Path logs/error.log) {
    Get-Content logs/error.log | Write-Host
  }
  if ($p.HasExited) { Write-Host "nginx exited with $($p.ExitCode)" }
  throw 'nginx did not become ready'
}
function Stop-Nginx([System.Diagnostics.Process]$p) {
  & .\objs\nginx.exe -p . -c conf/nginx.conf -s stop
  if ($LASTEXITCODE -ne 0) { throw 'nginx stop failed' }
  if (-not $p.WaitForExit(15000)) { throw 'nginx did not stop' }
}
function Status {
  return (Invoke-WebRequest -Uri 'http://127.0.0.1:18080/missing' `
    -SkipHttpErrorCheck -ConnectionTimeoutSeconds 5 `
    -OperationTimeoutSeconds 5).StatusCode
}

$proc = Start-Nginx
try {
  if ((Status) -ne 404 -or (Status) -ne 404) {
    throw 'requests before the threshold did not return 404'
  }
  $snapshotReady = $false
  foreach ($i in 1..40) {
    try {
      $snapshotReady = (Get-Item -LiteralPath $snapshot -ErrorAction Stop).Length -gt 24
    } catch {
      # Windows replacement can briefly hide or lock the snapshot.
    }
    if ($snapshotReady) { break }
    Start-Sleep -Milliseconds 250
  }
  if (-not $snapshotReady) {
    throw 'populated snapshot was not written'
  }
  $owners = @(Select-String -Path logs/error.log -SimpleMatch `
    'acquired persistence ownership').Count
  if ($owners -ne 1) { throw "expected one persistence owner, got $owners" }
} finally { Stop-Nginx $proc }

Clear-Content logs/error.log
$slot = "$snapshot.eab-tmp/snapshot"
$unrelated = "$snapshot.eab-tmp/unrelated"
$legacy = "$snapshot.tmp.1.deadbeef"
[IO.File]::WriteAllText($slot, 'interrupted')
[IO.File]::WriteAllText($unrelated, 'keep')
[IO.File]::WriteAllText($legacy, 'legacy')
$lease = [IO.File]::Open("$snapshot.eab-tmp/owner", 'Open', 'ReadWrite', 'None')
$proc = $null
try {
  $proc = Start-Nginx
  if ((Status) -ne 429) { throw 'restart did not restore blocked state' }
  Start-Sleep -Milliseconds 500
  if ([IO.File]::ReadAllText($slot) -ne 'interrupted') {
    throw 'live temporary snapshot lease was stolen'
  }
  $lease.Dispose()
  $lease = $null
  $reclaimed = $false
  foreach ($i in 1..40) {
    if (-not (Test-Path -LiteralPath $slot)) { $reclaimed = $true; break }
    Start-Sleep -Milliseconds 250
  }
  if (-not $reclaimed) { throw 'stale snapshot slot was not reclaimed' }
  if ([IO.File]::ReadAllText($unrelated) -ne 'keep' -or
      [IO.File]::ReadAllText($legacy) -ne 'legacy') {
    throw 'unrelated snapshot files changed'
  }
} finally {
  if ($null -ne $lease) { $lease.Dispose() }
  if ($null -ne $proc) { Stop-Nginx $proc }
}

# Replaces the Claude Proxy installed on this PC with a new build and puts the previous one back
# if the new one does not come up. Claude Code on this PC talks through the program, so the swap has
# to be one unattended script: stop -> copy -> start -> wait for the bridge -> roll back on failure.
#
# Start it detached, so that it survives the pause in the connection of the session that started it:
#   powershell -NoProfile -Command "Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = 'powershell -NoProfile -ExecutionPolicy Bypass -File \"<path-to-repo>\update_installed.ps1\"' }"
# The outcome is in %LOCALAPPDATA%\ClaudeProxy\update.log (the last line is OK, ROLLED BACK or FAILED).
#
# -Config <file>: settings to put in place of config.json together with the new program (already
# encrypted for this Windows user, as save_config writes them). The settings come back with the
# previous program on a rollback: a newer program may write them in a form the older one cannot read.
param([string]$New = (Join-Path $PSScriptRoot 'src\dist\ClaudeProxy.exe'), [string]$Config = '')

$dir = Join-Path $env:LOCALAPPDATA 'ClaudeProxy'
$exe = Join-Path $dir 'ClaudeProxy.exe'
$prev = Join-Path $dir 'ClaudeProxy.prev.exe'
$cfg = Join-Path $dir 'config.json'
$cfgPrev = Join-Path $dir 'config.prev.json'
$log = Join-Path $dir 'update.log'

function Say($text) { Add-Content -LiteralPath $log -Value ("{0:yyyy-MM-dd HH:mm:ss} UTC {1}" -f ([DateTime]::UtcNow), $text) -Encoding UTF8 }

function Test-Bridge {
  # the bridge answers /proxy.pac with its own header; asked directly, without any system proxy
  try {
    $c = New-Object Net.Sockets.TcpClient
    $c.ReceiveTimeout = 3000
    $c.Connect('127.0.0.1', 18080)
    $s = $c.GetStream()
    $q = [Text.Encoding]::ASCII.GetBytes("GET /proxy.pac HTTP/1.1`r`nHost: 127.0.0.1`r`n`r`n")
    $s.Write($q, 0, $q.Length)
    $buf = New-Object byte[] 2048
    $n = $s.Read($buf, 0, $buf.Length)
    $c.Close()
    return [Text.Encoding]::ASCII.GetString($buf, 0, $n) -match 'X-Claude-Proxy'
  } catch { return $false }
}

function Stop-Program {
  Get-Process ClaudeProxy -ErrorAction SilentlyContinue | Stop-Process -Force
  for ($i = 0; $i -lt 40 -and (Get-Process ClaudeProxy -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 250 }
}

function Start-Program {
  # a process of its own, not a child of this script
  $r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = "`"$exe`" --minimized"; CurrentDirectory = $dir }
  if ($r.ReturnValue -ne 0) { Say "start failed: code $($r.ReturnValue)"; return $false }
  for ($i = 0; $i -lt 60; $i++) {
    Start-Sleep -Milliseconds 500
    if (Test-Bridge) {
      # the bridge opens before the window is built: a program that dies while starting must not count
      Start-Sleep -Seconds 6
      if (-not (Test-Bridge)) { return $false }
      return (Test-Exit)
    }
  }
  return $false
}

function Test-Exit {
  # An open port is not enough: on 16.11.2026 the program came up with broken settings, the port
  # answered and Claude was dead. So a real request has to get out through Claude's port.
  for ($i = 0; $i -lt 3; $i++) {
    $ip = & curl.exe -s -m 25 -x http://127.0.0.1:18080 https://api.ipify.org 2>$null
    if ($ip -match '^\d+\.\d+\.\d+\.\d+$') { Say "a request through the program gets out from $ip"; return $true }
    Start-Sleep -Seconds 3
  }
  Say 'the bridge answers, but nothing gets out through it'
  return $false
}

function Copy-Retry($from, $to) {
  for ($i = 0; $i -lt 20; $i++) {
    try { Copy-Item -LiteralPath $from -Destination $to -Force -ErrorAction Stop; return $true } catch { Start-Sleep -Milliseconds 500 }
  }
  return $false
}

function Restore-Previous {
  Stop-Program
  $ok = Copy-Retry $prev $exe
  if (Test-Path -LiteralPath $cfgPrev) { Copy-Item -LiteralPath $cfgPrev -Destination $cfg -Force }
  return ($ok -and (Start-Program))
}

if (-not (Test-Path -LiteralPath $New)) { Say "FAILED: no file $New"; exit 1 }
if (-not (Test-Path -LiteralPath $exe)) { Say "FAILED: the program is not installed ($exe)"; exit 1 }
if ($Config -and -not (Test-Path -LiteralPath $Config)) { Say "FAILED: no file $Config"; exit 1 }
Say "update from $New ($((Get-Item -LiteralPath $New).Length) bytes)$(if ($Config) { ', with new settings' })"
Copy-Item -LiteralPath $exe -Destination $prev -Force
Copy-Item -LiteralPath $cfg -Destination $cfgPrev -Force
Stop-Program
if (-not (Copy-Retry $New $exe)) {
  Say 'cannot replace the file, starting the previous version again'
  if (Start-Program) { Say 'ROLLED BACK: the file was not replaced' } else { Say 'FAILED: the previous version does not start either' }
  exit 1
}
if ($Config) { Copy-Item -LiteralPath $Config -Destination $cfg -Force }
if (Start-Program) { Say 'OK: the new version answers on 127.0.0.1:18080'; exit 0 }
Say 'the new version did not come up, putting the previous one back'
if (Restore-Previous) { Say 'ROLLED BACK: the previous version is running'; exit 1 }
Say 'FAILED: nothing is running - start Claude Proxy from the desktop; ClaudeProxy.prev.exe and config.prev.json are the previous version'
exit 1

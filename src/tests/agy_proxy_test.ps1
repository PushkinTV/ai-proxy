param([string]$Python = (Join-Path $env:LOCALAPPDATA 'Programs\Python\Python310\python.exe'))
$ErrorActionPreference = 'Stop'
$script:taskPython = $Python
$taskTestRoot = Join-Path ([IO.Path]::GetTempPath()) ('agy-launcher-test-' + [guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory((Join-Path $taskTestRoot 'ClaudeProxy')) | Out-Null
$taskOriginalLocal = $env:LOCALAPPDATA
$taskOriginalValues = @{}
foreach ($taskKey in @('HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','NO_PROXY')) {
    $taskOriginalValues[$taskKey] = [Environment]::GetEnvironmentVariable($taskKey, 'Process')
}
try {
    $env:LOCALAPPDATA = $taskTestRoot
    $taskConfigPath = Join-Path $taskTestRoot 'ClaudeProxy\config.json'
    [IO.File]::WriteAllText($taskConfigPath, '{"listen_port":19000,"services":{"google":true}}')
    $env:HTTPS_PROXY = 'http://before.invalid:9090'
    $env:HTTP_PROXY = 'http://before.invalid:9091'
    Remove-Item -LiteralPath 'Env:\ALL_PROXY' -ErrorAction SilentlyContinue
    $env:NO_PROXY = 'old.invalid'
    . (Join-Path $PSScriptRoot '..\agy_proxy.ps1')
    function Get-Command {
        param($Name, $CommandType, $ErrorAction)
        if ($Name -ne 'agy.exe') { throw 'Unexpected command lookup' }
        [pscustomobject]@{Source=$script:taskPython}
    }
    $taskCode = 'import os,sys,json; print(json.dumps({"url":os.environ.get("HTTPS_PROXY"),"no_proxy":os.environ.get("NO_PROXY"),"args":sys.argv[1:]}))'
    $taskResult = agy -c $taskCode 'two words' 'x"y' | ConvertFrom-Json
    if ($taskResult.url -ne 'http://127.0.0.1:19003') { throw 'Wrong proxy port' }
    if ($taskResult.no_proxy -ne 'localhost,127.0.0.1,::1') { throw 'Loopback not bypassed' }
    if ($taskResult.args[0] -ne 'two words' -or $taskResult.args[1] -ne 'x"y') { throw 'Arguments were changed' }
    if ($env:HTTPS_PROXY -ne 'http://before.invalid:9090' -or $env:HTTP_PROXY -ne 'http://before.invalid:9091' -or $env:ALL_PROXY) {
        throw 'Environment was not restored'
    }
    if ($null -ne [Environment]::GetEnvironmentVariable('ALL_PROXY', 'Process')) {
        throw 'An absent ALL_PROXY variable was recreated'
    }
    agy -c 'import sys; sys.exit(7)'
    if ($LASTEXITCODE -ne 7) { throw "Exit status was changed: $LASTEXITCODE" }
    if ($env:NO_PROXY -ne 'old.invalid') { throw 'NO_PROXY was not restored after an error' }
    $taskInputResult = 'pipeline-value' | agy -c 'import sys,json; print(json.dumps(sys.stdin.read().strip()))' | ConvertFrom-Json
    if ($taskInputResult -ne 'pipeline-value') { throw 'stdin was not forwarded' }
    [IO.File]::WriteAllText($taskConfigPath, '{"services":{"google":false}}')
    $taskResult = agy -c $taskCode | ConvertFrom-Json
    if ($taskResult.url -ne 'http://before.invalid:9090') { throw 'Disabled service changed the environment' }
    [IO.File]::WriteAllText($taskConfigPath, '{broken')
    $taskRejected = $false
    try { agy -c $taskCode | Out-Null } catch { $taskRejected = $true }
    if (-not $taskRejected) { throw 'Invalid config was ignored' }
    'PASS: proxy port, loopback, arguments, stdin, exit status, environment restoration, disabled service and invalid config'
} finally {
    $env:LOCALAPPDATA = $taskOriginalLocal
    foreach ($taskKey in $taskOriginalValues.Keys) {
        [Environment]::SetEnvironmentVariable($taskKey, $taskOriginalValues[$taskKey], 'Process')
    }
}

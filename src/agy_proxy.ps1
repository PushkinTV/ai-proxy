# Loaded by the user's PowerShell profile. Original agy.exe is never renamed.
# Proxy settings exist only during the CLI call and are restored even on error.
function global:agy {
    $taskAgyCommand = Get-Command agy.exe -CommandType Application -ErrorAction Stop
    $taskAgyArguments = @($args)
    $taskAgyExpectsInput = $MyInvocation.ExpectingInput
    $taskAgyConfigPath = Join-Path $env:LOCALAPPDATA 'ClaudeProxy\config.json'
    $taskAgyUseProxy = $false
    if (Test-Path -LiteralPath $taskAgyConfigPath) {
        try {
            $taskAgyConfig = Get-Content -LiteralPath $taskAgyConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
            $taskAgyUseProxy = [bool]$taskAgyConfig.services.google
        } catch {
            throw 'Не удалось прочитать настройки Claude Proxy для agy.'
        }
    }
    $taskAgyBefore = @{}
    if ($taskAgyUseProxy) {
        $taskAgyPort = if ($taskAgyConfig.listen_port) { [int]$taskAgyConfig.listen_port + 3 } else { 18083 }
        $taskAgyUrl = 'http://127.0.0.1:' + $taskAgyPort
        $taskAgyValues = @{HTTP_PROXY=$taskAgyUrl; HTTPS_PROXY=$taskAgyUrl; ALL_PROXY=$taskAgyUrl;
                          NO_PROXY='localhost,127.0.0.1,::1'}
        foreach ($taskAgyKey in $taskAgyValues.Keys) {
            $taskAgyBefore[$taskAgyKey] = [Environment]::GetEnvironmentVariable($taskAgyKey, 'Process')
        }
    }
    try {
        if ($taskAgyUseProxy) {
            foreach ($taskAgyKey in $taskAgyValues.Keys) {
                [Environment]::SetEnvironmentVariable($taskAgyKey, $taskAgyValues[$taskAgyKey], 'Process')
            }
        }
        if ($taskAgyExpectsInput) {
            $input | & $taskAgyCommand.Source @taskAgyArguments
        } else {
            & $taskAgyCommand.Source @taskAgyArguments
        }
    } finally {
        foreach ($taskAgyKey in $taskAgyBefore.Keys) {
            if ($null -eq $taskAgyBefore[$taskAgyKey]) {
                Remove-Item -LiteralPath ('Env:\' + $taskAgyKey) -ErrorAction SilentlyContinue
            } else {
                [Environment]::SetEnvironmentVariable($taskAgyKey, $taskAgyBefore[$taskAgyKey], 'Process')
            }
        }
    }
}

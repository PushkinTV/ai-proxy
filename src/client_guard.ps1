# Invoked inside the existing Windows network scan or elevated helper.
function Get-ClaudeClientPaths([string]$profile) {
    $patterns = @(
        '.vscode\extensions\anthropic.claude-code-*\resources\native-binary\claude.exe',
        '.vscode-insiders\extensions\anthropic.claude-code-*\resources\native-binary\claude.exe',
        '.cursor\extensions\anthropic.claude-code-*\resources\native-binary\claude.exe',
        '.local\bin\claude.exe', '.local\share\claude\versions\*.exe',
        'AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\bin\claude.exe',
        'AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\node_modules\@anthropic-ai\claude-code-win32-*\claude.exe',
        'AppData\Local\AnthropicClaude\claude.exe','AppData\Local\AnthropicClaude\Update.exe',
        'AppData\Local\AnthropicClaude\app-*\claude.exe','AppData\Local\AnthropicClaude\app-*\squirrel.exe',
        'AppData\Local\AnthropicClaude\app-*\resources\chrome-native-host.exe',
        'AppData\Local\AnthropicClaude\app-*\resources\claude-ssh-askpass.exe',
        'AppData\Local\AnthropicClaude\app-*\resources\claude-ssh-broker.exe',
        'AppData\Local\AnthropicClaude\app-*\resources\claude-ssh-proxy.exe',
        'AppData\Local\AnthropicClaude\app-*\resources\app.asar.unpacked\resources\github-mcp\github-mcp-server.exe'
    )
    $files = foreach ($pattern in $patterns) {
        Get-Item -Path (Join-Path ([WildcardPattern]::Escape($profile)) $pattern) -ErrorAction SilentlyContinue |
            Where-Object { !$_.PSIsContainer } | ForEach-Object FullName
    }
    $files | Sort-Object -Unique
}

function Invoke-ClaudeGuard([string]$mode,[string]$sid) {
    $ErrorActionPreference = 'Stop'
    if ($sid -notmatch '^S-1-5-\d+(-\d+)+$' -or $mode -notin @('check','on','off')) {throw 'Invalid guard request'}
    $profile = (Get-ItemProperty -LiteralPath ("HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\"+$sid)).ProfileImagePath
    $group = 'ClaudeProxy.Clients.'+$sid
    $fw = New-Object -ComObject HNetCfg.FwPolicy2
    $rules = @($fw.Rules | Where-Object Grouping -eq $group)
    if ($mode -eq 'off') {
        foreach ($rule in $rules) { $fw.Rules.Remove($rule.Name) }
        return
    }
    $range = '0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255,::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'
    $missing = 0
    $paths = @(Get-ClaudeClientPaths $profile)
    foreach ($path in $paths) {
        $matchesForPath = @($rules | Where-Object { $_.ApplicationName -ieq $path })
        $valid = @($matchesForPath | Where-Object { $_.Enabled -and $_.Action -eq 0 -and $_.Direction -eq 2 -and $_.Protocol -eq 256 -and $_.Profiles -eq 2147483647 -and $_.RemoteAddresses -ieq $range })
        if ($valid.Count) { continue }
        $missing++
        if ($mode -eq 'on') {
            $rule = New-Object -ComObject HNetCfg.FWRule
            # Add before removing an obsolete rule, so repair never opens a direct path.
            $rule.Name = $group+'.'+[guid]::NewGuid().ToString('N')
            $rule.Grouping = $group
            $rule.Description = 'Claude Proxy: this client connects through the loopback bridge'
            $rule.Direction=2; $rule.Action=0; $rule.Protocol=256
            $rule.ApplicationName=$path; $rule.RemoteAddresses=$range
            $rule.Profiles=2147483647; $rule.Enabled=$true; $fw.Rules.Add($rule)
            foreach ($obsolete in $matchesForPath) { $fw.Rules.Remove($obsolete.Name) }
        }
    }
    if ($mode -eq 'check') { return @{ready=($missing -eq 0); owned=($rules.Count -gt 0); missing=$missing; found=@($paths).Count} }
}

function Get-GoogleClientPaths([string]$profile) {
    $patterns = @(
        'AppData\Local\Programs\antigravity\Antigravity.exe',
        'AppData\Local\Programs\antigravity\resources\bin\*.exe',
        'AppData\Local\Programs\Antigravity IDE\Antigravity.exe',
        'AppData\Local\Programs\Antigravity IDE\resources\bin\*.exe',
        'AppData\Local\agy\bin\agy.exe',
        'AppData\Local\Antigravity\Antigravity.exe',
        'AppData\Local\Antigravity\resources\bin\*.exe'
    )
    $files = foreach ($pattern in $patterns) {
        Get-Item -Path (Join-Path ([WildcardPattern]::Escape($profile)) $pattern) -ErrorAction SilentlyContinue |
            Where-Object { !$_.PSIsContainer } | ForEach-Object FullName
    }
    $files
    foreach ($rel in @('Antigravity','Programs\Antigravity','Programs\Antigravity IDE')) {
        $base = Join-Path $env:ProgramFiles $rel
        Get-Item -Path (Join-Path $base 'Antigravity.exe'),(Join-Path $base 'resources\bin\*.exe') -ErrorAction SilentlyContinue | ForEach-Object FullName
    }
}

function Get-OpenAIClientPaths([string]$profile) {
    $patterns = @('AppData\Local\OpenAI\Codex\bin\*\codex.exe','AppData\Local\Programs\ChatGPT\ChatGPT.exe',
                  'AppData\Local\Programs\Codex\Codex.exe','.vscode\extensions\openai.chatgpt-*\bin\windows-*\codex.exe',
                  '.local\bin\codex.exe','AppData\Roaming\npm\node_modules\@openai\codex\node_modules\@openai\codex-win32-*\vendor\*\codex\codex.exe')
    foreach ($pattern in $patterns) {
        Get-Item -Path (Join-Path ([WildcardPattern]::Escape($profile)) $pattern) -ErrorAction SilentlyContinue | Where-Object { !$_.PSIsContainer } | ForEach-Object FullName
    }
    # Store updates move the executable. Discover the registered package even when closed.
    $roots = @(Get-AppxPackage -Name 'OpenAI.*' -ErrorAction SilentlyContinue | Where-Object { $_.Name -in 'OpenAI.Codex','OpenAI.ChatGPT','OpenAI.ChatGPT-Desktop' } | ForEach-Object InstallLocation)
    foreach ($dir in $roots) {
        if (!$dir) {continue}
        foreach ($rel in @('app\ChatGPT.exe','app\Codex.exe','ChatGPT.exe','app\resources\codex.exe')) {
            $target=Join-Path $dir $rel
            if (Test-Path -LiteralPath $target -PathType Leaf) { $target }
        }
    }
    Get-Process -Name 'ChatGPT','codex' -ErrorAction SilentlyContinue | ForEach-Object {
        if ($_.Path -match '\\WindowsApps\\OpenAI\.(Codex|ChatGPT[-.A-Za-z]*)_[^\\]+\\') { $_.Path }
    }
}

function Invoke-GoogleGuard([string]$mode,[string]$sid) {
    Invoke-ServiceGuard $mode $sid 'Google'
}

function Invoke-OpenAIGuard([string]$mode,[string]$sid) {
    Invoke-ServiceGuard $mode $sid 'OpenAI'
}

function Invoke-ServiceGuard([string]$mode,[string]$sid,[ValidateSet('Google','OpenAI')][string]$service) {
    $ErrorActionPreference = 'Stop'
    if ($sid -notmatch '^S-1-5-\d+(-\d+)+$' -or $mode -notin @('check','on','off')) {throw 'Invalid guard request'}
    $profile = (Get-ItemProperty -LiteralPath ("HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\"+$sid)).ProfileImagePath
    $group = 'ClaudeProxy.'+$service+'.'+$sid
    $fw = New-Object -ComObject HNetCfg.FwPolicy2
    $rules = @($fw.Rules | Where-Object Grouping -eq $group)
    if ($mode -eq 'off') {
        foreach ($rule in $rules) { $fw.Rules.Remove($rule.Name) }
        return
    }
    $range = '0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255,::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'
    $missing = 0
    $paths = if ($service -eq 'Google') { Get-GoogleClientPaths $profile } else { Get-OpenAIClientPaths $profile }
    $paths = @($paths | Sort-Object -Unique)
    foreach ($path in $paths) {
        $matchesForPath = @($rules | Where-Object { $_.ApplicationName -ieq $path })
        $valid = @($matchesForPath | Where-Object { $_.Enabled -and $_.Action -eq 0 -and $_.Direction -eq 2 -and $_.Protocol -eq 256 -and $_.Profiles -eq 2147483647 -and $_.RemoteAddresses -ieq $range })
        if ($valid.Count) { continue }
        $missing++
        if ($mode -eq 'on') {
            $rule = New-Object -ComObject HNetCfg.FWRule
            $rule.Name = $group+'.'+[guid]::NewGuid().ToString('N')
            $rule.Grouping = $group
            $rule.Description = 'Claude Proxy: '+$service+' clients use the local proxy'
            $rule.Direction=2; $rule.Action=0; $rule.Protocol=256
            $rule.ApplicationName=$path; $rule.RemoteAddresses=$range
            $rule.Profiles=2147483647; $rule.Enabled=$true; $fw.Rules.Add($rule)
            foreach ($obsolete in $matchesForPath) { $fw.Rules.Remove($obsolete.Name) }
        }
    }
    if ($mode -eq 'check') { return @{ready=($missing -eq 0); owned=($rules.Count -gt 0); missing=$missing; found=@($paths).Count} }
}

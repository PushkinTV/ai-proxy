# Explicit integration test for Windows PowerShell running as an administrator.
# Every mutation below uses a unique test firewall group and disposable client paths.
param([Parameter(Mandatory=$true)][string]$Receipt)
$ErrorActionPreference='Stop'
$id = [guid]::NewGuid().ToString('N')
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$base = Join-Path ([IO.Path]::GetTempPath()) ('ClaudeProxyGuardTest-'+$id)
$scope = 'ClaudeProxy.GuardTest.'+$id+'.'
$group = $scope+$sid
$rules = New-Object -ComObject HNetCfg.FwPolicy2
$source = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\client_guard.ps1'))
$source = $source.Replace("'ClaudeProxy.Clients.'",("'"+$scope+"'"))
if ($source.Contains('Registry::HKEY_USERS') -or $source.Contains("'ClaudeProxy.Clients.'")) {throw 'Test namespace isolation failed'}
. ([scriptblock]::Create($source))
# Replace only the source of the Windows profile directory. Exercise the real path discovery.
$fn = (Get-Item Function:\Invoke-ClaudeGuard).ScriptBlock.ToString()
$line = [regex]::Match($fn,'(?m)^    \$profile = .+$').Value
if (!$line){throw 'Could not isolate test client paths'}
Set-Item Function:\Invoke-ClaudeGuard -Value ([scriptblock]::Create($fn.Replace($line,'    $profile = $base')))
try {
    $exe1=Join-Path $base 'AppData\Local\AnthropicClaude\claude.exe'
    $exe2=Join-Path $base '.vscode\extensions\anthropic.claude-code-99-win32-x64\resources\native-binary\claude.exe'
    [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($exe1))|Out-Null
    [IO.File]::WriteAllBytes($exe1,[byte[]]@())
    if ((Invoke-ClaudeGuard check $sid).ready){throw 'Unprotected install looks ready'}
    Invoke-ClaudeGuard on $sid
    $first=Invoke-ClaudeGuard check $sid
    if (!$first.ready -or !$first.owned){throw 'Protection not installed'}
    Invoke-ClaudeGuard on $sid
    if (@($rules.Rules | Where-Object Grouping -eq $group).Count -ne 1){throw 'Duplicate client rule'}
    [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($exe2))|Out-Null
    [IO.File]::WriteAllBytes($exe2,[byte[]]@())
    if ((Invoke-ClaudeGuard check $sid).missing -ne 1){throw 'Updated client not detected'}
    Invoke-ClaudeGuard on $sid
    if (!(Invoke-ClaudeGuard check $sid).ready){throw 'Updated client not protected'}
    $all = @($rules.Rules | Where-Object Grouping -eq $group)
    if ($all.Count -ne 2 -or @($all|Where-Object {$_.ApplicationName -notin @($exe1,$exe2)}).Count){throw 'Wrong client paths'}
    Invoke-ClaudeGuard off $sid
    if ((Invoke-ClaudeGuard check $sid).owned -or @($rules.Rules|Where-Object Grouping -eq $group).Count){throw 'Removal was incomplete'}
    'OK: install, idempotence, new version discovery, firewall readback, removal' | Set-Content -Encoding UTF8 -LiteralPath $Receipt
} catch {
    ('FAILED: '+$_.Exception.Message+' at '+$_.ScriptStackTrace) | Set-Content -Encoding UTF8 -LiteralPath $Receipt
    exit 1
} finally {
    foreach($r in @($rules.Rules | Where-Object Grouping -eq $group)){$rules.Rules.Remove($r.Name)}
    if(Test-Path -LiteralPath $base){
        $verified=(Resolve-Path -LiteralPath $base).Path
        if($verified -ieq (Join-Path ([IO.Path]::GetTempPath()) ('ClaudeProxyGuardTest-'+$id))){Remove-Item -LiteralPath $verified -Recurse -Force}
    }
}

@echo off
chcp 65001 >nul
rem Claude Proxy emergency unbind: works even when ClaudeProxy.exe does not start. The PowerShell part is below.
powershell -NoProfile -ExecutionPolicy Bypass -Command "$Mode='%~1'; $Sid='%~2'; $Self='%~f0'; $src = Get-Content -LiteralPath $Self -Encoding UTF8 -Raw; iex (($src -split '(?m)^#PS#\s*$', 2)[1])"
exit /b %errorlevel%
#PS#
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$Data = Join-Path $env:LOCALAPPDATA 'ClaudeProxy'
$Settings = Join-Path $env:USERPROFILE '.claude\settings.json'
$PolicyKey = 'SOFTWARE\Policies\Claude'
$Rule = 'ClaudeProxy_block_direct_Anthropic'
$Ours = '^http://127\.0\.0\.1:\d+$'
$OurPac = '^http://127\.0\.0\.1:\d+/proxy\.pac(\?.*)?$'
$HostsFile = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$HostsBlock = '(\r?\n)*# >>> ClaudeProxy.*?# <<< ClaudeProxy[^\r\n]*(\r?\n)*'

function Remove-AdminParts($sid) {
  # runs elevated; the policy lives in the hive of the user who started the script
  $k = "Registry::HKEY_USERS\$sid\$PolicyKey"
  if (Test-Path -LiteralPath $k) {
    $v = (Get-ItemProperty -LiteralPath $k -Name egressProxyUrl -ErrorAction SilentlyContinue).egressProxyUrl
    if ($v -match $Ours) { Remove-ItemProperty -LiteralPath $k -Name egressProxyUrl }
    if (-not (Get-Item -LiteralPath $k).Property -and -not (Get-ChildItem -LiteralPath $k)) { Remove-Item -LiteralPath $k }
  }
  $group = 'ClaudeProxy.Clients.' + $sid
  $ggroup = 'ClaudeProxy.Google.' + $sid
  $fw = New-Object -ComObject HNetCfg.FwPolicy2
  foreach ($r in @($fw.Rules | Where-Object { $_.Grouping -eq $group -or $_.Grouping -eq $ggroup -or $_.Grouping -eq ($ggroup.Replace('ClaudeProxy.Google.','ClaudeProxy.OpenAI.')) })) { $fw.Rules.Remove($r.Name) }
  netsh advfirewall firewall delete rule name=$Rule | Out-Null
  # ChatGPT's block in the hosts file; the other lines stay byte for byte (Latin-1 keeps every byte)
  if (Test-Path -LiteralPath $HostsFile) {
    $enc = [Text.Encoding]::GetEncoding(28591)
    $old = $enc.GetString([IO.File]::ReadAllBytes($HostsFile))
    $new = [regex]::Replace($old, $HostsBlock, '', 'Singleline')
    if ($new -ne $old) {
      if ($new.Trim() -and -not $new.EndsWith("`n")) { $new += "`r`n" }
      $item = Get-Item -LiteralPath $HostsFile
      $readonly = $item.IsReadOnly
      if ($readonly) { $item.IsReadOnly = $false }
      [IO.File]::WriteAllBytes($HostsFile, $enc.GetBytes($new))
      if ($readonly) { $item.IsReadOnly = $true }
      ipconfig /flushdns | Out-Null
    }
  }
}

function Unbind-ClaudeCode {
  if (-not (Test-Path -LiteralPath $Settings)) { return 'файла настроек нет — нечего убирать' }
  $d = Get-Content -LiteralPath $Settings -Raw -Encoding UTF8 | ConvertFrom-Json
  if (-not $d.env) { return 'прокси в настройках не было' }
  $prev = @{}
  $bk = Join-Path $Data 'claude-code-env.json'
  if (Test-Path -LiteralPath $bk) { (Get-Content -LiteralPath $bk -Raw | ConvertFrom-Json).PSObject.Properties | ForEach-Object { $prev[$_.Name] = $_.Value } }
  $changed = $false
  foreach ($n in 'HTTPS_PROXY', 'HTTP_PROXY') {
    if ($d.env.$n -match $Ours) {
      if ($prev.ContainsKey($n)) { $d.env.$n = $prev[$n] } else { $d.env.PSObject.Properties.Remove($n) }
      $changed = $true
    }
  }
  if (-not $changed) { return 'прокси в настройках не было' }
  if ($d.env.NO_PROXY -eq 'localhost,127.0.0.1,::1' -and -not $prev.ContainsKey('NO_PROXY')) { $d.env.PSObject.Properties.Remove('NO_PROXY') }
  if (@($d.env.PSObject.Properties).Count -eq 0) { $d.PSObject.Properties.Remove('env') }
  Copy-Item -LiteralPath $Settings -Destination ($Settings + '.bak-emergency') -Force
  [IO.File]::WriteAllText($Settings, ($d | ConvertTo-Json -Depth 100), (New-Object Text.UTF8Encoding $false))
  'прокси убран (прежний файл сохранён как settings.json.bak-emergency)'
}

Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class CPInet {
  [StructLayout(LayoutKind.Sequential)] struct Opt { public int Option; public IntPtr Value; }
  [StructLayout(LayoutKind.Sequential)] struct List { public int Size; public IntPtr Conn; public int Count; public int Error; public IntPtr Options; }
  [DllImport("wininet.dll", SetLastError = true)] static extern bool InternetQueryOptionW(IntPtr h, int o, ref List l, ref int s);
  [DllImport("wininet.dll", SetLastError = true)] static extern bool InternetSetOptionW(IntPtr h, int o, ref List l, int s);
  [DllImport("wininet.dll")] static extern bool InternetSetOptionW(IntPtr h, int o, IntPtr b, int s);
  [DllImport("kernel32.dll")] static extern IntPtr GlobalFree(IntPtr p);
  static readonly int OptSize = Marshal.SizeOf(typeof(Opt));
  // flags and autoconfig URL of the LAN connection, as Internet Options shows them
  public static object[] Get() {
    IntPtr buf = Marshal.AllocHGlobal(OptSize * 2);
    try {
      Opt a = new Opt(); a.Option = 1; Opt b = new Opt(); b.Option = 4;
      Marshal.StructureToPtr(a, buf, false); Marshal.StructureToPtr(b, IntPtr.Add(buf, OptSize), false);
      List l = new List(); l.Size = Marshal.SizeOf(typeof(List)); l.Count = 2; l.Options = buf;
      int size = l.Size;
      if (!InternetQueryOptionW(IntPtr.Zero, 75, ref l, ref size)) throw new System.ComponentModel.Win32Exception();
      a = (Opt)Marshal.PtrToStructure(buf, typeof(Opt)); b = (Opt)Marshal.PtrToStructure(IntPtr.Add(buf, OptSize), typeof(Opt));
      string url = b.Value == IntPtr.Zero ? "" : Marshal.PtrToStringUni(b.Value);
      if (b.Value != IntPtr.Zero) GlobalFree(b.Value);
      return new object[] { (int)(a.Value.ToInt64() & 0xFFFFFFFF), url };
    } finally { Marshal.FreeHGlobal(buf); }
  }
  public static void Set(int flags, string url) {
    IntPtr buf = Marshal.AllocHGlobal(OptSize * 2), s = Marshal.StringToHGlobalUni(url);
    try {
      Opt a = new Opt(); a.Option = 1; a.Value = new IntPtr(flags); Opt b = new Opt(); b.Option = 4; b.Value = s;
      Marshal.StructureToPtr(a, buf, false); Marshal.StructureToPtr(b, IntPtr.Add(buf, OptSize), false);
      List l = new List(); l.Size = Marshal.SizeOf(typeof(List)); l.Count = 2; l.Options = buf;
      if (!InternetSetOptionW(IntPtr.Zero, 75, ref l, l.Size)) throw new System.ComponentModel.Win32Exception();
      InternetSetOptionW(IntPtr.Zero, 39, IntPtr.Zero, 0);
      InternetSetOptionW(IntPtr.Zero, 37, IntPtr.Zero, 0);
    } finally { Marshal.FreeHGlobal(buf); Marshal.FreeHGlobal(s); }
  }
}
'@

function Clear-Pac {
  $flags, $url = [CPInet]::Get()
  if ($url -notmatch $OurPac) { return 'системный PAC не наш — не трогаю' }
  [CPInet]::Set(($flags -band -bnot 4), '')
  'системный PAC убран'
}

function Unbind-Codex {
  # the line codex.py adds to Codex's settings; an empty [features] header left behind is harmless
  $f = Join-Path $env:USERPROFILE '.codex\config.toml'
  if (-not (Test-Path -LiteralPath $f)) { return 'Codex не установлен' }
  $old = [IO.File]::ReadAllText($f)
  $new = [regex]::Replace($old, '(?m)^respect_system_proxy = true  # Claude Proxy[^\r\n]*\(was false\)[^\r\n]*', 'respect_system_proxy = false')
  $new = [regex]::Replace($new, '(?m)^respect_system_proxy = true  # Claude Proxy[^\r\n]*\r?\n', '')
  $new = [regex]::Replace($new, '(?m)^\[features\]  # Claude Proxy[^\r\n]*', '[features]')
  if ($new -eq $old) { return 'настройки прокси в Codex не было' }
  [IO.File]::WriteAllText($f, $new, (New-Object Text.UTF8Encoding $false))
  'настройка прокси убрана'
}

function Test-State {
  $out = [ordered]@{}
  $env1 = if (Test-Path -LiteralPath $Settings) { (Get-Content -LiteralPath $Settings -Raw -Encoding UTF8 | ConvertFrom-Json).env } else { $null }
  $out['Claude Code без прокси'] = -not ($env1 -and $env1.HTTPS_PROXY -match $Ours)
  $out['Браузеры без PAC программы'] = -not (([CPInet]::Get())[1] -match $OurPac)
  $pol = (Get-ItemProperty -LiteralPath "HKCU:\$PolicyKey" -Name egressProxyUrl -ErrorAction SilentlyContinue).egressProxyUrl
  $out['Настольный Claude без прокси'] = -not ($pol -match $Ours)
  $fw = $false; try { $null = (New-Object -ComObject HNetCfg.FwPolicy2).Rules.Item($Rule); $fw = $true } catch { }
  $out['Брандмауэр не блокирует Anthropic'] = -not $fw
  $group = 'ClaudeProxy.Clients.' + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
  $ggroup = 'ClaudeProxy.Google.' + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
  $out['Правила для клиентов сняты'] = @((New-Object -ComObject HNetCfg.FwPolicy2).Rules | Where-Object { $_.Grouping -eq $group -or $_.Grouping -eq $ggroup -or $_.Grouping -eq ($ggroup.Replace('ClaudeProxy.Google.','ClaudeProxy.OpenAI.')) }).Count -eq 0
  $h = if (Test-Path -LiteralPath $HostsFile) { [IO.File]::ReadAllText($HostsFile) } else { '' }
  $out['ChatGPT не закрыт в файле hosts'] = -not ($h -match '# >>> ClaudeProxy')
  $out
}

if ($Mode -eq 'test') { return }
if ($Mode -eq 'admin') { Remove-AdminParts $Sid; exit 0 }

Write-Host ''
Write-Host '  Claude Proxy — аварийное отключение' -ForegroundColor Yellow
Write-Host '  Claude и ChatGPT снова пойдут напрямую: через ваш VPN или домашний интернет, НЕ с адреса прокси.'
Write-Host ''
if ((Read-Host '  Продолжить? (д/н)') -notmatch '^(д|да|y|yes)$') { exit 1 }
Get-Process ClaudeProxy -ErrorAction SilentlyContinue | Stop-Process -Force
foreach ($spec in @(
  @('Programs', 'Claude — защищённый браузер.lnk', '--browser'),
  @('Programs', 'Google - US.lnk', '--google-browser'),
  @('Programs', 'Antigravity (Google) — защищённый браузер.lnk', '--google-browser'),
  @('Programs', 'Google — защищённый браузер.lnk', '--google-browser'),
  @('Programs', 'Antigravity — через прокси.lnk', '--antigravity'),
  @('Desktop', 'Antigravity — через прокси.lnk', '--antigravity')
)) {
  $lnk = Join-Path ([Environment]::GetFolderPath($spec[0])) $spec[1]
  if (Test-Path -LiteralPath $lnk) {
    $l = (New-Object -ComObject WScript.Shell).CreateShortcut($lnk)
    if ($l.TargetPath -ieq (Join-Path $Data 'ClaudeProxy.exe') -and $l.Arguments -eq $spec[2]) { Remove-Item -LiteralPath $lnk }
  }
}
$agExe = Join-Path $env:LOCALAPPDATA 'Programs\antigravity\Antigravity.exe'
foreach ($folder in 'Programs', 'Desktop') {
  $agLnk = Join-Path ([Environment]::GetFolderPath($folder)) 'Antigravity.lnk'
  if (Test-Path -LiteralPath $agLnk) {
    $l = (New-Object -ComObject WScript.Shell).CreateShortcut($agLnk)
    if ($l.TargetPath -ieq (Join-Path $Data 'ClaudeProxy.exe') -and $l.Arguments -eq '--antigravity') {
      if (Test-Path -LiteralPath $agExe) {
        $l.TargetPath = $agExe; $l.Arguments = ''; $l.WorkingDirectory = Split-Path $agExe
        $l.IconLocation = $agExe + ',0'; $l.Description = 'Antigravity'; $l.Save()
      }
    }
  }
}
Write-Host '  1. Программа Claude Proxy остановлена.'
try { Write-Host ('  2. Claude Code: ' + (Unbind-ClaudeCode)) } catch { Write-Host ('  2. Claude Code: ошибка — ' + $_) -ForegroundColor Red }
try { Write-Host ('  3. Браузеры: ' + (Clear-Pac)) } catch { Write-Host ('  3. Браузеры: ошибка — ' + $_) -ForegroundColor Red }
try { Write-Host ('     Codex: ' + (Unbind-Codex)) } catch { Write-Host ('     Codex: ошибка — ' + $_) -ForegroundColor Red }
Write-Host '  4. Настольный Claude, брандмауэр и файл hosts (ChatGPT): Windows спросит разрешение администратора — нажмите «Да».'
try {
  Start-Process -FilePath $Self -ArgumentList 'admin', ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value) -Verb RunAs -Wait -WindowStyle Hidden
} catch { Write-Host '     В правах администратора отказано — эта часть не снята.' -ForegroundColor Red }
Write-Host ''
$ok = $true
(Test-State).GetEnumerator() | ForEach-Object {
  if ($_.Value) { Write-Host ('  ✓ ' + $_.Key) -ForegroundColor Green } else { Write-Host ('  ✗ ' + $_.Key) -ForegroundColor Red; $ok = $false }
}
Write-Host ''
if ($ok) { Write-Host '  Готово. Перезапустите Claude Code (VS Code), настольный Claude и браузер.' -ForegroundColor Green }
Write-Host '  Вернуть защиту: запустить «Claude Proxy» и нажать «Исправить» в карточке сервиса.'
Write-Host '  Учтите: Claude Proxy стоит в автозапуске и при следующем входе в Windows снова привяжет Claude Code и браузеры.'
Read-Host '  Нажмите Enter, чтобы закрыть'

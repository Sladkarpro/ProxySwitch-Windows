param(
    [string]$LegacyRoot = '',
    [string]$OwnerSid = '',
    [Alias('SourceDir')]
    [string]$DistDir = '',
    [string]$InstallDir = '',
    [string]$DataDir = ''
)

$ErrorActionPreference = 'Stop'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Установщик должен запускаться от имени администратора.'
}

$ScriptDir = $PSScriptRoot
$RustRoot = Split-Path -Parent $ScriptDir
if (-not $LegacyRoot) { $LegacyRoot = Split-Path -Parent $RustRoot }
if (-not $OwnerSid) { $OwnerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
if (-not $DistDir) { $DistDir = Join-Path $RustRoot 'dist' }
if (-not $InstallDir) { $InstallDir = Join-Path $env:ProgramFiles 'ProxySwitch' }
if (-not $DataDir) { $DataDir = Join-Path $env:ProgramData 'ProxySwitch' }

$ServiceName = 'ProxySwitchSvc'
$PinnedSingBoxHashes = @{
    'sing-box.exe' = 'D514023DF6F91150E86D53A24320FBAD02F2B6D745416687B5EE01BA1005A116'
}

function Wait-ProxySwitchControl([string]$ControlExe) {
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    $serviceExe = Join-Path (Split-Path -Parent $ControlExe) 'proxyswitch-svc.exe'
    do {
        $probe = Start-Process -FilePath $ControlExe -ArgumentList 'status' -WindowStyle Hidden -PassThru
        try {
            if ($probe.WaitForExit(2000)) {
                if ($probe.ExitCode -eq 0) {
                    $boot = Start-Process -FilePath $serviceExe -ArgumentList 'check-boot' -WindowStyle Hidden -PassThru
                    try {
                        if ($boot.WaitForExit(2000)) {
                            if ($boot.ExitCode -eq 0) { return }
                        } else { $boot.Kill() }
                    } finally { $boot.Dispose() }
                }
            } else { $probe.Kill() }
        } finally { $probe.Dispose() }
        Start-Sleep -Milliseconds 400
    } while ([DateTime]::UtcNow -lt $deadline)
    throw 'За 30 секунд не удалось подтвердить доступность службы и обе группы фильтров защиты при загрузке Windows.'
}

function Backup-ProxySwitchSettings {
    $root = Join-Path $env:ProgramData 'ProxySwitch'
    foreach ($path in $env:ProgramData,$root) {
        if ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint) {
            throw 'ProxySwitch data path cannot be a reparse point.'
        }
    }
    $acl = Get-Acl -LiteralPath $root -ErrorAction Stop
    if (-not $acl.AreAccessRulesProtected) { throw 'ProxySwitch data directory must have a protected ACL.' }
    $allowed = [Security.AccessControl.FileSystemRights]'Traverse, ReadAttributes, Synchronize'
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin 'S-1-5-18','S-1-5-32-544' -and
            ($rule.InheritanceFlags -ne 'None' -or ($rule.FileSystemRights -band (-bnot [int]$allowed)))) {
            throw 'Unsafe access to ProxySwitch data directory.'
        }
    }
    $sources = @(Get-ChildItem -LiteralPath $root -Force -ErrorAction Stop | Where-Object { $_.Name -in 'settings.json','secret.bin' })
    foreach ($source in $sources) {
        if ($source.Attributes -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Directory)) {
            throw 'ProxySwitch backup source must be a regular file.'
        }
    }
    if (!$sources.Count) { return }
    $backup = Join-Path $root ('backup-before-tsubasa-' + [guid]::NewGuid())
    New-Item -ItemType Directory -Path $backup -ErrorAction Stop | Out-Null
    foreach ($source in $sources) {
        [IO.File]::Copy($source.FullName, (Join-Path $backup $source.Name), $false)
    }
}

function Install-VerifiedFiles([string]$DistDir, [string]$InstallDir, $manifest, [hashtable]$PinnedSingBoxHashes, $existingSvc) {
    $ServiceName = 'ProxySwitchSvc'
    $manifestPath = Join-Path $DistDir 'manifest.json'
    # Validate the entire bundle before interrupting a running tunnel.
    $requiredFiles = @('proxyswitch-svc.exe','proxyswitch-ui.exe','proxyswitch-ctl.exe','sing-box.exe')
    if (-not $manifest.files -or (Compare-Object $requiredFiles @($manifest.files.PSObject.Properties.Name))) {
        throw 'Манифест должен содержать полный комплект ProxySwitch.'
    }

    foreach ($prop in $manifest.files.PSObject.Properties) {
        $rel = $prop.Name
        $expectedHash = ([string]$prop.Value).ToUpperInvariant()
        $srcFile = Join-Path $DistDir $rel
        if (-not (Test-Path -LiteralPath $srcFile)) {
            throw "В каталоге сборки отсутствует файл: $srcFile"
        }
        $actualSrcHash = (Get-FileHash -LiteralPath $srcFile -Algorithm SHA256).Hash.ToUpperInvariant()
        if ($actualSrcHash -ne $expectedHash) {
            throw "Не совпал SHA-256 исходного файла ${rel}: ожидается $expectedHash, получено $actualSrcHash"
        }
        if ($PinnedSingBoxHashes.ContainsKey($rel) -and $actualSrcHash -ne $PinnedSingBoxHashes[$rel]) {
            throw "Хэш $rel не соответствует сборке ProxySwitch."
        }
    }

    $wasRunning = $existingSvc -and $existingSvc.Status -ne 'Stopped'
    $resolvedInstall = [IO.Path]::GetFullPath($InstallDir)
    $stageDir = Join-Path $resolvedInstall ('.update-' + [guid]::NewGuid())
    New-Item -ItemType Directory -Path $stageDir -Force | Out-Null
    $replaced = @()
    $stoppedForUpdate = $false
    $keepStage = $false
    try {
        foreach ($rel in @($requiredFiles + 'manifest.json')) {
            $src = Join-Path $DistDir $rel
            $staged = Join-Path $stageDir $rel
            Copy-Item -LiteralPath $src -Destination $staged
            $expected = if ($rel -eq 'manifest.json') { (Get-FileHash -LiteralPath $manifestPath).Hash } else { $manifest.files.$rel }
            if ((Get-FileHash -LiteralPath $staged).Hash -ne $expected) { throw "Не совпал SHA-256 копии $rel." }
        }
        if ($wasRunning) {
            Stop-Service -Name $ServiceName -ErrorAction Stop
            $stoppedForUpdate = $true
            $existingSvc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
        }
        $oldEngine = Join-Path $resolvedInstall 'sing-box.exe'
        if ($existingSvc -and [IO.File]::Exists($oldEngine) -and
            (Get-FileHash -LiteralPath $oldEngine -ErrorAction Stop).Hash -eq 'D002E27AEC1839AD6C325BF147C826C6BB4E6836F400CB3961FB763CE147CF16') {
            Backup-ProxySwitchSettings
        }
        foreach ($rel in @($requiredFiles + 'manifest.json')) {
            $staged = Join-Path $stageDir $rel
            $dst = Join-Path $resolvedInstall $rel
            if ([IO.File]::Exists($dst)) {
                if ((Get-FileHash -LiteralPath $dst).Hash -eq (Get-FileHash -LiteralPath $staged).Hash) { continue }
                [IO.File]::Replace($staged, $dst, "$staged.previous")
            } else {
                [IO.File]::Move($staged, $dst)
            }
            $replaced += $rel
        }
        if ($wasRunning) {
            Start-Service -Name $ServiceName -ErrorAction Stop
            $existingSvc.WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
            Wait-ProxySwitchControl (Join-Path $resolvedInstall 'proxyswitch-ctl.exe')
        }
        foreach ($obsolete in 'libcronet.dll','scripts\WindowsProfile.ps1') {
            $file = Join-Path $resolvedInstall $obsolete
            if ([IO.File]::Exists($file)) {
                Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
            }
        }
    } catch {
        $updateError = $_
        try {
            if ($stoppedForUpdate -and (Get-Service -Name $ServiceName).Status -ne 'Stopped') {
                Stop-Service -Name $ServiceName -ErrorAction Stop
                $existingSvc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
            }
            [array]::Reverse($replaced)
            foreach ($rel in $replaced) {
                $old = (Join-Path $stageDir $rel) + '.previous'
                $dst = Join-Path $resolvedInstall $rel
                if ([IO.File]::Exists($old)) { Copy-Item -LiteralPath $old -Destination $dst -Force }
                else { Remove-Item -LiteralPath $dst -Force }
            }
            if ($stoppedForUpdate) { Start-Service -Name $ServiceName -ErrorAction Stop }
        } catch {
            $keepStage = $true
            throw "Не удалось завершить обновление и откат. Предыдущие файлы сохранены в $stageDir. $($_.Exception.Message)"
        }
        throw $updateError
    } finally {
        if (-not $keepStage -and [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($stageDir)) -eq $resolvedInstall.TrimEnd('\')) {
            Remove-Item -LiteralPath $stageDir -Recurse -Force
        }
    }
}

# 1. Verify legacy PowerShell ProxySwitch is in clean Off state.
$legacyState = Join-Path $LegacyRoot 'private\state.json'
$legacyFwRules = @(Get-NetFirewallRule -Group 'ProxySwitch-2072412236' -ErrorAction SilentlyContinue)
$activeBlock = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction SilentlyContinue |
    Where-Object { $_.DefaultOutboundAction -eq 'Block' })
if ((Test-Path -LiteralPath $legacyState) -or $legacyFwRules.Count -gt 0 -or $activeBlock.Count -gt 0) {
    throw 'Выполните Off в PowerShell-версии и повторите установку'
}

# 2. Check legacy scheduled task and prepare migration metadata.
$legacyTaskName = "ProxySwitch-Logon-$OwnerSid"
$legacyTask = Get-ScheduledTask -TaskName $legacyTaskName -ErrorAction SilentlyContinue
$legacyTaskExists = $null -ne $legacyTask
$legacyTaskEnabled = if ($legacyTask) { $legacyTask.State -ne 'Disabled' -and [bool]$legacyTask.Settings.Enabled } else { $false }

$manifestPath = Join-Path $DistDir 'manifest.json'
if (-not (Test-Path -LiteralPath $manifestPath)) {
    throw "Не найден манифест сборки: $manifestPath. Сначала запустите build-release.ps1."
}
$manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json

$existingSvc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
$wasDisabled = $existingSvc -and $existingSvc.StartType -eq 'Disabled'
Install-VerifiedFiles $DistDir $InstallDir $manifest $PinnedSingBoxHashes $existingSvc

# 4. Create %ProgramData%\ProxySwitch with protected ACL.
$logsDir = Join-Path $DataDir 'logs'
New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
New-Item -ItemType Directory -Path $logsDir -Force | Out-Null

$ownerAccount = [Security.Principal.SecurityIdentifier]::new($OwnerSid)
$systemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$adminsSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')

$inheritBoth = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
$noProp = [Security.AccessControl.PropagationFlags]::None

$dataAcl = [Security.AccessControl.DirectorySecurity]::new()
$dataAcl.SetAccessRuleProtection($true, $false)
$dataAcl.SetAccessRule([Security.AccessControl.FileSystemAccessRule]::new($systemSid, [Security.AccessControl.FileSystemRights]::FullControl, $inheritBoth, $noProp, [Security.AccessControl.AccessControlType]::Allow))
$dataAcl.SetAccessRule([Security.AccessControl.FileSystemAccessRule]::new($adminsSid, [Security.AccessControl.FileSystemRights]::FullControl, $inheritBoth, $noProp, [Security.AccessControl.AccessControlType]::Allow))
$dataAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($ownerAccount, ([Security.AccessControl.FileSystemRights]::Traverse -bor [Security.AccessControl.FileSystemRights]::ReadAttributes -bor [Security.AccessControl.FileSystemRights]::Synchronize), [Security.AccessControl.InheritanceFlags]::None, $noProp, [Security.AccessControl.AccessControlType]::Allow))
Set-Acl -LiteralPath $DataDir -AclObject $dataAcl

$logsAcl = [Security.AccessControl.DirectorySecurity]::new()
$logsAcl.SetAccessRuleProtection($true, $false)
$logsAcl.SetAccessRule([Security.AccessControl.FileSystemAccessRule]::new($systemSid, [Security.AccessControl.FileSystemRights]::FullControl, $inheritBoth, $noProp, [Security.AccessControl.AccessControlType]::Allow))
$logsAcl.SetAccessRule([Security.AccessControl.FileSystemAccessRule]::new($adminsSid, [Security.AccessControl.FileSystemRights]::FullControl, $inheritBoth, $noProp, [Security.AccessControl.AccessControlType]::Allow))
$logsAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($ownerAccount, [Security.AccessControl.FileSystemRights]::ReadAndExecute, $inheritBoth, $noProp, [Security.AccessControl.AccessControlType]::Allow))
Set-Acl -LiteralPath $logsDir -AclObject $logsAcl

$migrationPath = Join-Path $DataDir 'migration.json'
$migrationObj = [ordered]@{
    ownerSid               = $OwnerSid
    legacyRoot             = $LegacyRoot
    legacyLogonTaskName    = $legacyTaskName
    legacyLogonTaskExists  = $legacyTaskExists
    legacyLogonTaskEnabled = $legacyTaskEnabled
    version                = [string]$manifest.version
}
if (-not [IO.File]::Exists($migrationPath)) {
    [IO.File]::WriteAllText($migrationPath, ($migrationObj | ConvertTo-Json -Depth 4), [Text.UTF8Encoding]::new($false))
}
$migAcl = Get-Acl -LiteralPath $migrationPath
$migAcl.SetAccessRule([Security.AccessControl.FileSystemAccessRule]::new($ownerAccount, [Security.AccessControl.FileSystemRights]::Read, [Security.AccessControl.AccessControlType]::Allow))
Set-Acl -LiteralPath $migrationPath -AclObject $migAcl

# 5. Migrate machine settings and diagnostics history (without overwriting existing Rust data on upgrades).
$svcExe = Join-Path $InstallDir 'proxyswitch-svc.exe'
$machineSettings = Join-Path $DataDir 'settings.json'
$legacySettings = Join-Path $LegacyRoot 'private\settings.json'
if ((-not (Test-Path -LiteralPath $machineSettings)) -and
    (-not (Test-Path -LiteralPath "$machineSettings.bak")) -and
    (Test-Path -LiteralPath $legacySettings)) {
    & $svcExe import-settings $legacySettings --owner-sid $OwnerSid
    if ($LASTEXITCODE -ne 0) {
        throw "Не удалось перенести настройки: код выхода $LASTEXITCODE"
    }
}

$legacyPrecheck = Join-Path $LegacyRoot 'private\precheck.json'
$dstPrecheck = Join-Path $DataDir 'precheck.json'
if ((-not (Test-Path -LiteralPath $dstPrecheck)) -and (Test-Path -LiteralPath $legacyPrecheck)) {
    Copy-Item -LiteralPath $legacyPrecheck -Destination $dstPrecheck -Force
}
foreach ($logName in @('recovery.jsonl', 'recovery.jsonl.previous')) {
    $srcLog = Join-Path $LegacyRoot "private\$logName"
    $dstLog = Join-Path $logsDir $logName
    if ((-not (Test-Path -LiteralPath $dstLog)) -and (Test-Path -LiteralPath $srcLog)) {
        Copy-Item -LiteralPath $srcLog -Destination $dstLog -Force
    }
}

# 6. Register and start ProxySwitchSvc.
if ($wasDisabled) {
    & $svcExe check-off
    if ($LASTEXITCODE -ne 0) {
        throw 'Служба оставлена отключённой. Выполните Restore.vbs с обновлённой службой, затем повторите установку.'
    }
}
$binPathArg = "`"$svcExe`" service"
$scExe = Join-Path $env:WINDIR 'System32\sc.exe'
$scCmd = if ($existingSvc) { 'config' } else { 'create' }
$scArgs = "$scCmd $ServiceName binPath= `"\`"$svcExe\`" service`" start= auto depend= BFE obj= LocalSystem DisplayName= `"ProxySwitch`""
$scProc = Start-Process -FilePath $scExe -ArgumentList $scArgs -Wait -PassThru -NoNewWindow
if ($scProc.ExitCode -ne 0) {
    throw "Ошибка sc.exe $scCmd ($($scProc.ExitCode)) для $binPathArg"
}
$failProc = Start-Process -FilePath $scExe -ArgumentList "failure $ServiceName reset= 86400 actions= restart/5000/restart/5000/restart/30000" -Wait -PassThru -NoNewWindow
if ($failProc.ExitCode -ne 0) {
    throw "Ошибка sc.exe failure ($($failProc.ExitCode))"
}
$flagProc = Start-Process -FilePath $scExe -ArgumentList "failureflag $ServiceName 1" -Wait -PassThru -NoNewWindow
if ($flagProc.ExitCode -ne 0) { throw "Ошибка sc.exe failureflag ($($flagProc.ExitCode))" }

Start-Service -Name $ServiceName
$svcObj = Get-Service -Name $ServiceName
$svcObj.WaitForStatus('Running', [TimeSpan]::FromSeconds(30))

Wait-ProxySwitchControl (Join-Path $InstallDir 'proxyswitch-ctl.exe')

if (-not (Get-PSDrive -Name HKU -ErrorAction SilentlyContinue)) {
    New-PSDrive -Name HKU -PSProvider Registry -Root HKEY_USERS | Out-Null
}
$ownerHive = "HKU:\$OwnerSid"
if (-not (Test-Path -LiteralPath $ownerHive)) {
    throw "Куст реестра владельца $OwnerSid не загружен (войдите под учётной записью владельца)."
}

$profileRegPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$OwnerSid"
$profileDir = (Get-ItemProperty -LiteralPath $profileRegPath).ProfileImagePath

if ($legacyTaskEnabled) {
    $runKey = Join-Path $ownerHive 'Software\Microsoft\Windows\CurrentVersion\Run'
    if (-not (Test-Path -LiteralPath $runKey)) { New-Item -Path $runKey -Force | Out-Null }
    $uiExe = Join-Path $InstallDir 'proxyswitch-ui.exe'
    Set-ItemProperty -LiteralPath $runKey -Name 'ProxySwitch' -Value "`"$uiExe`" --startup" -Type String
}
if ($legacyTaskExists) {
    Disable-ScheduledTask -TaskName $legacyTaskName | Out-Null
}

# 8. Opening a shell link shows the current mode. Connection is an explicit action.
$uiExe = Join-Path $InstallDir 'proxyswitch-ui.exe'
$menuLink = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\ProxySwitch.lnk'
$desktop = if ($OwnerSid -eq [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) {
    [Environment]::GetFolderPath('DesktopDirectory')
} else {
    (Get-ItemProperty -LiteralPath (Join-Path $ownerHive 'Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders') -ErrorAction SilentlyContinue).Desktop
}
if (-not $desktop) { $desktop = Join-Path $profileDir 'Desktop' }
$links = @($menuLink)
if (Test-Path -LiteralPath $desktop -PathType Container) { $links += Join-Path $desktop 'Proxy Switch.lnk' }
$wsShell = New-Object -ComObject WScript.Shell
foreach ($path in $links) {
    $shortcut = $wsShell.CreateShortcut($path)
    if ((Test-Path -LiteralPath $path) -and $shortcut.TargetPath -notin @($uiExe, (Join-Path $LegacyRoot 'Launch.vbs'))) {
        Write-Warning "Существующий ярлык ведёт к другой программе: $path"
        continue
    }
    $shortcut.TargetPath = $uiExe
    $shortcut.Arguments = '--show'
    $shortcut.WorkingDirectory = $InstallDir
    $shortcut.IconLocation = "$uiExe,0"
    $shortcut.Description = 'ProxySwitch'
    $shortcut.Save()
}

Write-Output "Установка ProxySwitch завершена."
Write-Output "Откройте ProxySwitch с рабочего стола или из меню «Пуск». Для подключения нажмите «Включить»."

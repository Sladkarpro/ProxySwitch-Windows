param(
    [switch]$RestoreNetwork,
    [switch]$RemoveData,
    [switch]$RestoreLegacy,
    [string]$InstallDir = '',
    [string]$DataDir = ''
)

$ErrorActionPreference = 'Stop'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Деинсталлятор должен запускаться от имени администратора.'
}

if (-not $InstallDir) { $InstallDir = Join-Path $env:ProgramFiles 'ProxySwitch' }
if (-not $DataDir) { $DataDir = Join-Path $env:ProgramData 'ProxySwitch' }

$ServiceName = 'ProxySwitchSvc'
$svcExe = Join-Path $InstallDir 'proxyswitch-svc.exe'

function Get-BundledRecovery {
    $dist = Join-Path (Split-Path -Parent $PSScriptRoot) 'dist'
    $exe = Join-Path $dist 'proxyswitch-svc.exe'
    $manifest = Get-Content -LiteralPath (Join-Path $dist 'manifest.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    if (-not $manifest.files.'proxyswitch-svc.exe' -or (Get-FileHash -LiteralPath $exe).Hash -ne $manifest.files.'proxyswitch-svc.exe') {
        throw 'Для проверки сети нужен исправный комплект ProxySwitch. Удаление остановлено.'
    }
    $exe
}

$recovery = if (Test-Path -LiteralPath $svcExe -PathType Leaf) { $svcExe } else { Get-BundledRecovery }
& $recovery check-off
if ($LASTEXITCODE -eq 2) { $recovery = Get-BundledRecovery }
if ($RestoreNetwork) {
    & $recovery off
    if ($LASTEXITCODE -ne 0) { throw "Аварийный Off завершился с кодом $LASTEXITCODE. Комплект сохранён." }
}
& $recovery check-off
if ($LASTEXITCODE -ne 0) { throw 'Off и снятие защиты не подтверждены. Используйте -RestoreNetwork.' }

$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
$wasRunning = $svc -and $svc.Status -ne 'Stopped'
$previousStart = if ($svc) { $svc.StartType }
try {
    if ($svc -and $previousStart -ne 'Disabled') {
        Set-Service -Name $ServiceName -StartupType Disabled -ErrorAction Stop
    }
    if ($wasRunning) {
        Stop-Service -Name $ServiceName -Force -ErrorAction Stop
        $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(20))
    }
    & $recovery check-off
    if ($LASTEXITCODE -ne 0) { throw 'Состояние сети изменилось до остановки службы. Удаление отменено.' }
    & $recovery release-boot
    if ($LASTEXITCODE -eq 2) {
        $recovery = Get-BundledRecovery
        & $recovery release-boot
    }
    if ($LASTEXITCODE -ne 0) { throw 'Не удалось снять загрузочные фильтры. Программа восстановления сохранена.' }
    if ($svc) {
        $scExe = Join-Path $env:WINDIR 'System32\sc.exe'
        $delProc = Start-Process -FilePath $scExe -ArgumentList "delete $ServiceName" -Wait -PassThru -NoNewWindow
        if ($delProc.ExitCode -ne 0) {
            throw "Не удалось удалить службу $ServiceName (код $($delProc.ExitCode))."
        }
    }
} catch {
    if ($svc -and $previousStart -ne 'Disabled') {
        Set-Service -Name $ServiceName -StartupType $previousStart -ErrorAction Stop
        if ($wasRunning -and (Get-Service -Name $ServiceName).Status -eq 'Stopped') {
            Start-Service -Name $ServiceName -ErrorAction Stop
        }
    }
    throw
}

$migrationPath = Join-Path $DataDir 'migration.json'
$mig = if (Test-Path -LiteralPath $migrationPath) {
    Get-Content -LiteralPath $migrationPath -Raw -Encoding UTF8 | ConvertFrom-Json
}
$desktop = if (-not $mig.ownerSid -or $mig.ownerSid -eq [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) {
    [Environment]::GetFolderPath('DesktopDirectory')
} else {
    (Get-ItemProperty -LiteralPath "Registry::HKEY_USERS\$($mig.ownerSid)\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" -ErrorAction SilentlyContinue).Desktop
}
$links = @(Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\ProxySwitch.lnk')
$desktopLink = if ($desktop) { Join-Path $desktop 'Proxy Switch.lnk' }
if ($desktopLink) { $links += $desktopLink }
$legacyLauncher = if ($RestoreLegacy -and $mig.legacyRoot) {
    $launcher = Join-Path $mig.legacyRoot 'Launch.vbs'
    if ((Test-Path -LiteralPath $launcher -PathType Leaf) -and
        (Test-Path -LiteralPath (Join-Path $mig.legacyRoot 'ProxySwitch.ps1') -PathType Leaf)) { $launcher }
}
$wsShell = New-Object -ComObject WScript.Shell
foreach ($path in $links) {
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        $shortcut = $wsShell.CreateShortcut($path)
        if ($shortcut.TargetPath -eq (Join-Path $InstallDir 'proxyswitch-ui.exe')) {
            if ($path -eq $desktopLink -and $legacyLauncher) {
                $shortcut.TargetPath = $legacyLauncher
                $shortcut.Arguments = ''
                $shortcut.WorkingDirectory = $mig.legacyRoot
                $shortcut.IconLocation = "$env:SystemRoot\System32\shell32.dll,47"
                $shortcut.Save()
            } else {
                Remove-Item -LiteralPath $path -Force
            }
        }
    }
}

$installedFiles = 'proxyswitch-svc.exe','proxyswitch-ui.exe','proxyswitch-ctl.exe','sing-box.exe','libcronet.dll','scripts\WindowsProfile.ps1','manifest.json'
foreach ($rel in $installedFiles) {
    $file = Join-Path $InstallDir $rel
    if (Test-Path -LiteralPath $file -PathType Leaf) { Remove-Item -LiteralPath $file -Force }
}
foreach ($dir in @((Join-Path $InstallDir 'scripts'), $InstallDir)) {
    if ((Test-Path -LiteralPath $dir -PathType Container) -and -not (Get-ChildItem -LiteralPath $dir -Force)) {
        [IO.Directory]::Delete($dir)
    }
}

$runOwner = if ($mig.ownerSid) { [string]$mig.ownerSid } else { [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
$runKey = "Registry::HKEY_USERS\$runOwner\Software\Microsoft\Windows\CurrentVersion\Run"
$uiExe = Join-Path $InstallDir 'proxyswitch-ui.exe'
$runValue = (Get-ItemProperty -LiteralPath $runKey -Name 'ProxySwitch' -ErrorAction SilentlyContinue).ProxySwitch
if ($runValue -eq ('"{0}" --startup' -f $uiExe)) {
    Remove-ItemProperty -LiteralPath $runKey -Name 'ProxySwitch'
}

if ($legacyLauncher) {
    if ($mig.legacyLogonTaskExists -and $mig.legacyLogonTaskName) {
        $taskName = [string]$mig.legacyLogonTaskName
        if ($mig.legacyLogonTaskEnabled) {
            Enable-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue | Out-Null
        } else {
            Disable-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue | Out-Null
        }
    }
}

if ($RemoveData -and (Test-Path -LiteralPath $DataDir)) {
    Remove-Item -LiteralPath $DataDir -Recurse -Force
}

Write-Output 'Удаление ProxySwitch (Rust) завершено.'

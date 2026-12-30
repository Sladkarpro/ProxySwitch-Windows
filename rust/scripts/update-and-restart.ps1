# Обновляет установленный ProxySwitch из rust\dist и перезапускает службу и окно.
# Во время замены файлов служба остановлена, а блокировка прямого выхода остаётся:
# интернет пропадает примерно на 10-30 секунд.
param([string]$DistDir = (Join-Path (Split-Path -Parent $PSScriptRoot) 'dist'))

$ErrorActionPreference = 'Stop'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -NoExit -File `"$PSCommandPath`" -DistDir `"$DistDir`""
    return
}

$installDir = Join-Path $env:ProgramFiles 'ProxySwitch'
$uiExe = Join-Path $installDir 'proxyswitch-ui.exe'

# The running window holds proxyswitch-ui.exe open, so it is closed before the files are replaced.
$ui = @(Get-Process -Name 'proxyswitch-ui' -ErrorAction SilentlyContinue)
$ui | Stop-Process -Force
$ui | Wait-Process -Timeout 10 -ErrorAction SilentlyContinue

$installArgs = @{ DistDir = $DistDir }
$migration = Join-Path $env:ProgramData 'ProxySwitch\migration.json'
if (Test-Path -LiteralPath $migration) {
    # Keep the original owner even when UAC elevates under another account.
    $installArgs.OwnerSid = [string](Get-Content -LiteralPath $migration -Raw -Encoding UTF8 | ConvertFrom-Json).ownerSid
}

try {
    & (Join-Path $PSScriptRoot 'install-service.ps1') @installArgs
} finally {
    if ($ui.Count -gt 0) {
        # explorer.exe starts the window as the signed-in user, not elevated.
        Start-Process explorer.exe -ArgumentList "`"$uiExe`""
    }
}

& (Join-Path $installDir 'sing-box.exe') version | Select-Object -First 1
Get-Service -Name 'ProxySwitchSvc' | Format-Table -AutoSize Name, Status

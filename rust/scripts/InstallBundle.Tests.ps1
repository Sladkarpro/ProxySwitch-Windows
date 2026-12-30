$installerPath = Join-Path $PSScriptRoot 'install-service.ps1'
$ast = [Management.Automation.Language.Parser]::ParseFile($installerPath, [ref]$null, [ref]$null)
foreach ($name in 'Install-VerifiedFiles','Wait-ProxySwitchControl','Backup-ProxySwitchSettings') {
    $fn = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
    . ([scriptblock]::Create($fn.Extent.Text))
}

Describe 'Importing legacy settings' {
    It 'imports only when neither machine settings nor their backup exist' {
        $migration = $ast.Find({
            param($n)
            $n -is [Management.Automation.Language.IfStatementAst] -and $n.Extent.Text -like '*import-settings*'
        }, $true)
        $shouldImport = [scriptblock]::Create($migration.Clauses[0].Item1.Extent.Text)
        $machineSettings = Join-Path $TestDrive 'settings.json'
        $legacySettings = Join-Path $TestDrive 'legacy.json'
        & $shouldImport | Should Be $false
        [IO.File]::WriteAllText($legacySettings, 'legacy')
        & $shouldImport | Should Be $true
        [IO.File]::WriteAllText("$machineSettings.bak", 'backup')
        & $shouldImport | Should Be $false
        [IO.File]::Move("$machineSettings.bak", $machineSettings)
        & $shouldImport | Should Be $false
    }
}

Describe 'Confirming the first protected boot during installation' {
    It 'waits for both a responsive service and a verified boot policy' {
        $script:bootChecks = 0
        Mock Start-Sleep {}
        Mock Start-Process {
            $exitCode = 0
            if ($ArgumentList -contains 'check-boot') {
                $script:bootChecks++
                if ($script:bootChecks -eq 1) { $exitCode = 1 }
            }
            $process = [pscustomobject]@{ ExitCode = $exitCode }
            $process | Add-Member ScriptMethod WaitForExit { param($timeout) $true }
            $process | Add-Member ScriptMethod Dispose {}
            $process
        }
        Wait-ProxySwitchControl (Join-Path $TestDrive 'proxyswitch-ctl.exe')
        Assert-MockCalled Start-Process 2 -Exactly -Scope It -ParameterFilter { $ArgumentList -contains 'check-boot' -and $FilePath -like '*proxyswitch-svc.exe' }
        Assert-MockCalled Start-Process 2 -Exactly -Scope It -ParameterFilter { $ArgumentList -contains 'status' -and $FilePath -like '*proxyswitch-ctl.exe' }
    }
}

Describe 'Updating files while a tunnel service is running' {
    BeforeEach {
        $script:dist = Join-Path $TestDrive ('dist-' + [guid]::NewGuid())
        $script:installed = Join-Path $TestDrive ('installed-' + [guid]::NewGuid())
        $script:service = [pscustomobject]@{Status = 'Running'}
        $script:service | Add-Member ScriptMethod WaitForStatus { param($status,$timeout) }
        Mock Stop-Service { $script:service.Status = 'Stopped' }
        Mock Start-Service { $script:service.Status = 'Running' }
        Mock Get-Service { $script:service }
        Mock Wait-ProxySwitchControl {}

        foreach ($dir in $dist,$installed) {
            New-Item -ItemType Directory -Path (Join-Path $dir 'scripts') -Force | Out-Null
        }
        [IO.File]::WriteAllText((Join-Path $installed 'scripts\WindowsProfile.ps1'), 'old language switch')
        $hashes = [ordered]@{}
        foreach ($rel in 'proxyswitch-svc.exe','proxyswitch-ui.exe','proxyswitch-ctl.exe','sing-box.exe') {
            [IO.File]::WriteAllText((Join-Path $dist $rel), "new $rel")
            [IO.File]::WriteAllText((Join-Path $installed $rel), "old $rel")
            $hashes[$rel] = (Get-FileHash -LiteralPath (Join-Path $dist $rel)).Hash
        }
        $script:manifest = @{ files = [pscustomobject]$hashes }
        [IO.File]::WriteAllText((Join-Path $dist 'manifest.json'), ($manifest | ConvertTo-Json))
        [IO.File]::WriteAllText((Join-Path $installed 'manifest.json'), 'old manifest')
    }

    It 'rejects a corrupt candidate before stopping the service' {
        [IO.File]::WriteAllText((Join-Path $dist 'proxyswitch-ui.exe'), 'unexpected bytes')
        { Install-VerifiedFiles $dist $installed $manifest @{} $service } | Should Throw
        Assert-MockCalled Stop-Service 0 -Exactly -Scope It
        [IO.File]::ReadAllText((Join-Path $installed 'proxyswitch-svc.exe')) | Should Be 'old proxyswitch-svc.exe'
    }

    It 'backs up the stopped .17 profile once per update without overwriting older copies' {
        $previous = $env:ProgramData
        try {
            $env:ProgramData = $TestDrive
            $root = Join-Path $TestDrive 'ProxySwitch'
            New-Item -ItemType Directory -Path $root | Out-Null
            $settings = Join-Path $root 'settings.json'
            $secret = Join-Path $root 'secret.bin'
            [IO.File]::WriteAllText($settings, 'original')
            [IO.File]::WriteAllBytes($secret, [byte[]](0,127,255))
            Mock Get-Acl {
                if ($script:service.Status -ne 'Stopped') { throw 'Service still running' }
                $acl = [Security.AccessControl.DirectorySecurity]::new()
                $acl.SetAccessRuleProtection($true, $false)
                $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-5-18'), 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
                $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-5-11'), 'Traverse, ReadAttributes, Synchronize', 'Allow'))
                $acl
            }
            $script:legacyEngine = Join-Path $installed 'sing-box.exe'
            Mock Get-FileHash { [pscustomobject]@{Hash='D002E27AEC1839AD6C325BF147C826C6BB4E6836F400CB3961FB763CE147CF16'} } -ParameterFilter {
                $LiteralPath -eq $script:legacyEngine
            }
            Install-VerifiedFiles $dist $installed $manifest @{} $service
            $first = Get-ChildItem -LiteralPath $root -Directory -Filter 'backup-before-tsubasa-*'
            [IO.File]::WriteAllText($settings, 'updated')
            [IO.File]::Delete($secret)
            Install-VerifiedFiles $dist $installed $manifest @{} $service
            @(Get-ChildItem -LiteralPath $root -Directory -Filter 'backup-before-tsubasa-*').Count | Should Be 2
            [IO.File]::ReadAllText((Join-Path $first.FullName 'settings.json')) | Should Be 'original'
            [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $first.FullName 'secret.bin'))) | Should Be 'AH//'
        } finally { $env:ProgramData = $previous }
    }

    It 'rejects a reparse point before creating any backup' {
        $previous = $env:ProgramData
        try {
            $env:ProgramData = Join-Path $TestDrive 'unsafe'
            $script:unsafeRoot = Join-Path $env:ProgramData 'ProxySwitch'
            New-Item -ItemType Directory -Path $unsafeRoot -Force | Out-Null
            Mock Get-Acl {
                $acl = [Security.AccessControl.DirectorySecurity]::new()
                $acl.SetAccessRuleProtection($true, $false)
                $acl
            }
            Mock Get-ChildItem {
                [pscustomobject]@{Name='secret.bin'; Attributes=[IO.FileAttributes]::ReparsePoint}
            } -ParameterFilter { $LiteralPath -eq $script:unsafeRoot }
            { Backup-ProxySwitchSettings } | Should Throw 'regular file'
            [IO.Directory]::GetDirectories($unsafeRoot, 'backup-before-tsubasa-*').Length | Should Be 0
        } finally { $env:ProgramData = $previous }
    }

    It 'rolls back the complete bundle when the new control channel never becomes ready' {
        Mock Wait-ProxySwitchControl { throw 'simulated service startup failure' }
        { Install-VerifiedFiles $dist $installed $manifest @{} $service } | Should Throw
        Assert-MockCalled Start-Service 2 -Exactly -Scope It
        $service.Status | Should Be 'Running'
        foreach ($rel in $manifest.files.PSObject.Properties.Name) {
            [IO.File]::ReadAllText((Join-Path $installed $rel)) | Should Be "old $rel"
        }
        [IO.File]::ReadAllText((Join-Path $installed 'manifest.json')) | Should Be 'old manifest'
    }

    It 'keeps unrelated files and starts the verified candidate' {
        [IO.File]::WriteAllText((Join-Path $installed 'keep.txt'), 'user file')
        Install-VerifiedFiles $dist $installed $manifest @{} $service
        Assert-MockCalled Wait-ProxySwitchControl 1 -Exactly -Scope It
        Test-Path -LiteralPath (Join-Path $installed 'scripts\WindowsProfile.ps1') | Should Be $false
        [IO.File]::ReadAllText((Join-Path $installed 'keep.txt')) | Should Be 'user file'
        [IO.File]::ReadAllText((Join-Path $installed 'proxyswitch-svc.exe')) | Should Be 'new proxyswitch-svc.exe'
        @(Get-ChildItem -LiteralPath $installed -Filter '.update-*' -Force).Count | Should Be 0
    }
}

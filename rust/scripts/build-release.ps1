param(
    [string]$OutDir = ''
)

$ErrorActionPreference = 'Stop'

$ScriptDir = $PSScriptRoot
$RustRoot = Split-Path -Parent $ScriptDir
$RepoRoot = Split-Path -Parent $RustRoot
if (-not $OutDir) {
    $OutDir = Join-Path $RustRoot 'dist'
}

$PinnedSingBoxVersion = '1.14.4-proxyswitch.18'
$PinnedHashes = @{
    'sing-box.exe' = 'D514023DF6F91150E86D53A24320FBAD02F2B6D745416687B5EE01BA1005A116'
}

Push-Location $RustRoot
try {
    & cargo build --release --workspace --locked
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build --release failed with exit code $LASTEXITCODE"
    }
} finally {
    Pop-Location
}

$ReleaseDir = Join-Path $RustRoot 'target\release'
$EngineExe = Join-Path $RustRoot 'target\engine\sing-box.exe'
& (Join-Path $RustRoot 'engine\build-engine.ps1') -OutFile $EngineExe

$Artifacts = @(
    @{ Rel = 'proxyswitch-svc.exe'; Src = (Join-Path $ReleaseDir 'proxyswitch-svc.exe') },
    @{ Rel = 'proxyswitch-ui.exe';  Src = (Join-Path $ReleaseDir 'proxyswitch-ui.exe') },
    @{ Rel = 'proxyswitch-ctl.exe'; Src = (Join-Path $ReleaseDir 'proxyswitch-ctl.exe') },
    @{ Rel = 'sing-box.exe';        Src = $EngineExe }
)

New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
foreach ($obsolete in @('libcronet.dll','scripts\WindowsProfile.ps1')) {
    $obsoletePath = Join-Path $OutDir $obsolete
    if (Test-Path -LiteralPath $obsoletePath) {
        Remove-Item -LiteralPath $obsoletePath -Force
    }
}

$FileHashes = [ordered]@{}
foreach ($item in $Artifacts) {
    if (-not (Test-Path -LiteralPath $item.Src)) {
        throw "Required build artifact missing: $($item.Src)"
    }
    $hash = (Get-FileHash -LiteralPath $item.Src -Algorithm SHA256).Hash.ToUpperInvariant()
    if ($PinnedHashes.ContainsKey($item.Rel) -and $hash -ne $PinnedHashes[$item.Rel]) {
        throw "SHA-256 mismatch for $($item.Rel): expected $($PinnedHashes[$item.Rel]), got $hash"
    }
    $dst = Join-Path $OutDir $item.Rel
    Copy-Item -LiteralPath $item.Src -Destination $dst -Force
    $dstHash = (Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash.ToUpperInvariant()
    if ($dstHash -ne $hash) {
        throw "SHA-256 verification failed after copying $($item.Rel)"
    }
    $FileHashes[$item.Rel] = $dstHash
}

$manifest = [ordered]@{
    version        = '0.1.0-beta.18'
    singBoxVersion = $PinnedSingBoxVersion
    builtAtUtc     = (Get-Date).ToUniversalTime().ToString('o')
    files          = $FileHashes
}
$manifestJson = $manifest | ConvertTo-Json -Depth 4
[IO.File]::WriteAllText((Join-Path $OutDir 'manifest.json'), $manifestJson, [Text.UTF8Encoding]::new($false))

Write-Output "Release bundle staged in: $OutDir"

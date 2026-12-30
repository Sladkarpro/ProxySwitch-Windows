param([string]$OutFile = (Join-Path $PSScriptRoot '../target/engine/sing-box.exe'))

$ErrorActionPreference = 'Stop'
$OutFile = [IO.Path]::GetFullPath($OutFile)
$stage = Join-Path ([IO.Path]::GetTempPath()) ('proxyswitch-engine-' + [guid]::NewGuid())
$originalEnv = @{}
foreach ($key in 'GOTOOLCHAIN','CGO_ENABLED','GOOS','GOARCH','GOAMD64','GOWORK','GOFLAGS') {
    $originalEnv[$key] = [Environment]::GetEnvironmentVariable($key, 'Process')
}

function Copy-PinnedModule([string]$Module, [string]$Sum, [string]$Name) {
    $json = & go mod download -json $Module
    if ($LASTEXITCODE -ne 0) { throw "Could not download $Module" }
    $info = $json | ConvertFrom-Json
    if ($info.Sum -cne $Sum) { throw "Unexpected Go module checksum for $Module" }
    # Extract verified module archives; the Go module cache stays read-only.
    $dest = Join-Path $stage $Name
    [IO.Compression.ZipFile]::ExtractToDirectory($info.Zip, $dest)
    return (Join-Path $dest $Module)
}

New-Item -ItemType Directory -Path $stage | Out-Null
Push-Location $stage
try {
    $env:GOTOOLCHAIN = 'go1.26.10'
    $env:GOOS = 'windows'
    $env:GOARCH = 'amd64'
    $env:GOAMD64 = 'v3'
    $env:CGO_ENABLED = '0'
    $env:GOWORK = 'off'
    $env:GOFLAGS = ''
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $box = Copy-PinnedModule 'github.com/sagernet/sing-box@v1.14.4' 'h1:KV6J8v1zMUu7BZA93nD9HGMmQnNC46VTuYaKEHkP+gA=' 'box'
    $sing = Copy-PinnedModule 'github.com/sagernet/sing@v0.9.7-0.20261023115459-5dc452e537bf' 'h1:qWlGERjsI0F1I9e1W5Z/ARk/9KEN7xIas6e2QHEypUM=' 'sing'
    $archive = Join-Path $PSScriptRoot '../target/tsubasa-beta/tsubasa-src.zip'
    if (!(Test-Path -LiteralPath $archive)) {
        $archive = Join-Path $stage 'tsubasa-src.zip'
        Invoke-WebRequest -UseBasicParsing -Uri 'https://codeload.github.com/AFK-in-RL/tsubasa/zip/refs/tags/v312.25' -OutFile $archive
    }
    if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -cne '0FF11AAE02236E5326F4FB667494B9837F4A1BB511AFB4B6140B18AA06C15A53') {
        throw 'Unexpected Tsubasa archive checksum'
    }
    [IO.Compression.ZipFile]::ExtractToDirectory($archive, $stage)
    $tsubasa = Join-Path $stage 'tsubasa-312.25'
    Set-Content -LiteralPath (Join-Path $tsubasa 'go.mod') -Encoding Ascii -Value "module github.com/AFK-in-RL/tsubasa`n`ngo 1.26.10"
    $http = Join-Path $sing 'protocol/http'
    Set-Location -LiteralPath $http
    & git apply --no-index --unidiff-zero --ignore-space-change (Join-Path $PSScriptRoot 'http-client.patch')
    if ($LASTEXITCODE -ne 0) { throw 'Cannot apply ProxySwitch HTTP client patch' }
    foreach ($file in 'connect_gate.go','connect_gate_test.go') {
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination $http
    }

    Set-Location -LiteralPath $box
    & git apply --no-index --unidiff-zero --ignore-space-change (Join-Path $PSScriptRoot 'tsubasa.patch')
    if ($LASTEXITCODE -ne 0) { throw 'Cannot register Tsubasa outbound' }
    New-Item -ItemType Directory -Path 'protocol/tsubasa' | Out-Null
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'tsubasa.go'),(Join-Path $PSScriptRoot 'tsubasa_test.go') -Destination 'protocol/tsubasa'
    & git apply --no-index --unidiff-zero (Join-Path $PSScriptRoot 'http-outbound.patch')
    if ($LASTEXITCODE -ne 0) { throw 'Cannot connect HTTP diagnostics to the engine log' }
    Push-Location (Join-Path $box 'route')
    try {
        & git apply --no-index --unidiff-zero --ignore-space-change (Join-Path $PSScriptRoot 'tun-web.patch')
        if ($LASTEXITCODE -ne 0) { throw 'Cannot apply TUN handshake patch' }
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'tun_web.go'),(Join-Path $PSScriptRoot 'tun_web_test.go') -Destination .
    } finally { Pop-Location }
    Push-Location (Join-Path $box 'cmd/sing-box')
    try {
        & git apply --no-index --unidiff-zero --ignore-space-change (Join-Path $PSScriptRoot 'cmd-run-stop.patch')
        if ($LASTEXITCODE -ne 0) { throw 'Cannot apply cmd-run stop event patch' }
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'stop_event_windows.go'),(Join-Path $PSScriptRoot 'stop_event_windows_test.go') -Destination .
    } finally { Pop-Location }
    $relativeSing = (Resolve-Path -LiteralPath $sing -Relative).Replace('\', '/')
    $relativeTsubasa = (Resolve-Path -LiteralPath $tsubasa -Relative).Replace('\', '/')
    & go mod edit "-replace=github.com/sagernet/sing=$relativeSing" '-go=1.26.10' '-require=github.com/AFK-in-RL/tsubasa@v0.0.0' "-replace=github.com/AFK-in-RL/tsubasa=$relativeTsubasa"
    if ($LASTEXITCODE -ne 0) { throw 'Cannot select patched sing module' }
    & go test -mod=readonly -count=1 -timeout 60s ./protocol/tsubasa
    if ($LASTEXITCODE -ne 0) { throw 'Tsubasa outbound tests failed' }
    & go test -mod=readonly github.com/sagernet/sing/protocol/http
    if ($LASTEXITCODE -ne 0) { throw 'HTTP CONNECT tests failed' }
    & go test -mod=readonly -run '^(TestWebClientBeforeProxyQueue|TestWatchHTTPClient)' ./route
    if ($LASTEXITCODE -ne 0) { throw 'TUN client handshake tests failed' }
    & go test -mod=readonly -run '^TestWatchStopEvent$' ./cmd/sing-box
    if ($LASTEXITCODE -ne 0) { throw 'Stop event tests failed' }
    $tags = 'with_gvisor,badlinkname,tfogo_checklinkname0'
    $shared = (Get-Content -LiteralPath 'release/LDFLAGS' -Raw).Trim()
    $ldflags = "-X github.com/sagernet/sing-box/constant.Version=1.14.4-proxyswitch.18 $shared -s -w -buildid="
    [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($OutFile)) | Out-Null
    & go build -mod=readonly -buildvcs=false -trimpath -tags $tags -ldflags $ldflags -o $OutFile ./cmd/sing-box
    if ($LASTEXITCODE -ne 0) { throw 'sing-box build failed' }
} finally {
    Pop-Location
    foreach ($key in $originalEnv.Keys) {
        [Environment]::SetEnvironmentVariable($key, $originalEnv[$key], 'Process')
    }
    $full = [IO.Path]::GetFullPath($stage)
    if ([IO.Path]::GetDirectoryName($full) -eq [IO.Path]::GetTempPath().TrimEnd('\') -and
        [IO.Path]::GetFileName($full) -match '^proxyswitch-engine-[0-9a-f-]{36}$') {
        Remove-Item -LiteralPath $full -Recurse -Force
    }
}

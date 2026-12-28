param(
    [Parameter(Mandatory)][string]$Tarball,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedSHA256
)
$ErrorActionPreference = 'Stop'
$expectedVersion = (Get-Content (Join-Path $PSScriptRoot '../package.json') -Raw | ConvertFrom-Json).version
$archive = (Resolve-Path -LiteralPath $Tarball).Path
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $ExpectedSHA256) { throw 'Archive checksum mismatch' }
$tempRoot = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString()))
Push-Location $tempRoot.FullName
try {
    npm.cmd install --offline --prefix ./installation --ignore-scripts --no-audit --no-fund $archive
    if ($LASTEXITCODE) { throw 'Offline package installation failed' }
    $cli = (Resolve-Path './installation/node_modules/.bin/zazaguard.cmd').Path
    New-Item -ItemType Directory project | Out-Null
    Set-Location project
    Set-Content -LiteralPath logger.ts -Value 'console.log(request.email);' -Encoding ascii
    $version = & $cli --version
    if ($LASTEXITCODE -or $version -ne $expectedVersion) { throw 'Unexpected CLI version' }
    $review = & $cli baseline create logger.ts
    if ($LASTEXITCODE) { throw 'Incomplete baseline' }
    $review | Out-File -LiteralPath before.json -Encoding utf8 -NoClobber -ErrorAction Stop
    $same = & $cli verify before.json logger.ts | ConvertFrom-Json
    if ($LASTEXITCODE -or $same.comparison.counts.remaining -ne 1) { throw 'Baseline verification failed' }
    Set-Content -LiteralPath check.ts -Value "const options = {rejectUnauthorized:false};" -Encoding ascii
    $strict = & $cli scan check.ts --strict | ConvertFrom-Json
    if ($LASTEXITCODE -ne 1 -or $strict.findings.id -notcontains 'APP-001') { throw 'Trailing strict option failed' }
    Remove-Item -LiteralPath check.ts, before.json
    & $cli setup --project-scan codex,claude-code,skill logger.ts
    if ($LASTEXITCODE) { throw 'Project setup failed' }
    $doctor = (& $cli doctor --project | ConvertFrom-Json)
    if ($LASTEXITCODE -or $doctor.engine -ne 'pass') { throw 'Doctor failed' }
    $discovery = (& $cli discover-project | ConvertFrom-Json)
    if ($LASTEXITCODE -or $discovery.files -notcontains 'logger.ts') { throw 'Discovery missed fixture' }
    $rpc = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scan_project","arguments":{"scope":"project"}}}'
    $reply = ($rpc | & $cli serve --root (Get-Location).Path --project-scan | ConvertFrom-Json)
    if ($LASTEXITCODE -or $reply.error) { throw 'Local MCP call failed' }
    $result = $reply.result.content[0].text | ConvertFrom-Json
    if ($result.detail -ne 'compact' -or $result.findings.id -notcontains 'PRIV-001') { throw 'Unexpected local MCP result' }
    [IO.File]::WriteAllText((Join-Path (Get-Location).Path 'selection.txt'), "logger.ts`r`n", [Text.UTF8Encoding]::new($true))
    $listed = (& $cli scan-project --files-from selection.txt --strict | ConvertFrom-Json)
    if ($LASTEXITCODE -ne 0 -or $listed.scannedFiles -ne 1 -or $listed.selectionStatus -ne 'selected-checks-complete') { throw 'CRLF list failed' }
    [IO.File]::WriteAllText((Join-Path (Get-Location).Path 'inventory.ts'), ("// RSA`r`n" * 160))
    $partial = (& $cli scan-project --strict inventory.ts logger.ts | ConvertFrom-Json)
    if ($LASTEXITCODE -ne 2 -or $partial.findings[0].id -ne 'PRIV-001' -or $partial.findingSummary.omittedBySeverity.info -ne 1) { throw 'Strict priority reporting failed' }
    & $cli uninstall codex,claude-code,skill
    if ($LASTEXITCODE -or (Test-Path .mcp.json) -or (Test-Path .codex/config.toml) -or (Test-Path .agents/skills/zazaguard-review/SKILL.md)) { throw 'Uninstall failed' }
    Write-Output 'PASS: exact archive, Windows command shim, baseline round trip, trailing strict option, setup, doctor, discovery, local MCP, CRLF, strict priority reporting and uninstall'
} finally {
    Pop-Location
    Remove-Item -LiteralPath $tempRoot.FullName -Recurse -Force
}

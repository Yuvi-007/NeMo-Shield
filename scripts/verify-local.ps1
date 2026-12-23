$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$python = Join-Path $root 'venv\Scripts\python.exe'
if (!(Test-Path -LiteralPath $python)) { throw 'Missing project venv' }
$previous = @{}
foreach ($key in 'NEMO_SHIELD_TEST_REDIS_URL','NEMO_SHIELD_FORCE_MOCK','NEMO_SHIELD_FORCE_MEMORY_DB','NEMO_SHIELD_REQUIRE_MONGODB','REDIS_URL') {
    $previous[$key] = [Environment]::GetEnvironmentVariable($key)
}
$id = docker run --detach --rm -p 127.0.0.1::6379 redis:8.2-alpine redis-server --appendonly no
if ($LASTEXITCODE -ne 0 -or $id -notmatch '^[0-9a-f]{64}$') { throw 'Cannot start isolated Redis' }
Push-Location $root
try {
    $address = docker port $id 6379
    if ($address -notmatch '^127\.0\.0\.1:\d+$') { throw 'Redis binding is not loopback' }
    for ($i = 0; $i -lt 30; $i++) {
        if ((docker exec $id redis-cli ping) -eq 'PONG') { break }
        Start-Sleep -Milliseconds 250
    }
    if ($i -eq 30) { throw 'Redis did not become ready' }
    $env:NEMO_SHIELD_TEST_REDIS_URL = "redis://$address/0"
    $env:NEMO_SHIELD_FORCE_MOCK = '1'
    $env:NEMO_SHIELD_FORCE_MEMORY_DB = '1'
    $env:NEMO_SHIELD_REQUIRE_MONGODB = '0'
    $env:REDIS_URL = ''
    & $python -B -m pytest -p no:cacheprovider -q --tb=short
    if ($LASTEXITCODE -ne 0) { throw 'Tests failed' }
} finally {
    Pop-Location
    foreach ($key in $previous.Keys) { [Environment]::SetEnvironmentVariable($key, $previous[$key]) }
    docker stop $id | Out-Null
}

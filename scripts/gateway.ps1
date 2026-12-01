# Run commands from the same persistent state directory, including enroll/revoke.
$ErrorActionPreference = 'Stop'
$state = if ($env:LLM_GATEWAY_HOME) { $env:LLM_GATEWAY_HOME } else { Join-Path $HOME '.llm-platform/server-state' }
$exe = Join-Path $PSScriptRoot 'bin/llm-gateway.exe'
if (-not (Test-Path -LiteralPath (Join-Path $state '.env') -PathType Leaf)) { throw 'Initialize the server first: python init_server.py' }
Push-Location -LiteralPath $state
try { & $exe @args; $result = $LASTEXITCODE } finally { Pop-Location }
exit $result

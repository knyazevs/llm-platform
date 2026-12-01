$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) { throw 'Install Rust: https://rustup.rs/ (MSVC build tools may be required on Windows).' }
if (-not (Test-Path '.env')) { Copy-Item '.env.example' '.env' }
cargo build --release --bins
if ($LASTEXITCODE -ne 0) { throw 'Cargo build failed' }
Write-Host 'Built. Start: .\target\release\llm-gateway.exe serve'

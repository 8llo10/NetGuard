# Launch NetGuard with optional private Telegram notifications.
# Credentials are kept only in this process environment, not in source or logs.
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
$python = '.\.venv\Scripts\python.exe'
if (-not (Test-Path $python)) { throw 'Run scripts\setup-netguard.bat first.' }
$secret = Read-Host 'Telegram bot token (private; never share it)' -AsSecureString
$ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secret)
try {
    $env:NETGUARD_TELEGRAM_TOKEN = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)
}
$env:NETGUARD_TELEGRAM_CHAT_ID = Read-Host 'Your private Telegram chat ID'
try {
    if ($env:NETGUARD_TELEGRAM_TOKEN -notmatch '^[0-9]+:[A-Za-z0-9_-]{20,}$' -or $env:NETGUARD_TELEGRAM_CHAT_ID -notmatch '^[1-9][0-9]{0,19}$') {
        throw 'Invalid bot token or private chat ID format.'
    }
    & $python -m netguard.web run --port 5000 --interval 10
    if ($LASTEXITCODE -ne 0) { throw 'NetGuard stopped with an error.' }
} finally {
    Remove-Item Env:NETGUARD_TELEGRAM_TOKEN -ErrorAction SilentlyContinue
    Remove-Item Env:NETGUARD_TELEGRAM_CHAT_ID -ErrorAction SilentlyContinue
}

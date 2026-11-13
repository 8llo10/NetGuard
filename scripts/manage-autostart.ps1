# NetGuard optional Windows per-user autostart; no changes without confirmation.
param([switch]$Remove)
$ErrorActionPreference = 'Stop'
$taskName = 'NetGuard Local Network Monitor'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$pythonw = Join-Path $root '.venv\Scripts\pythonw.exe'

if ($Remove) {
    $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if ($task) {
        Write-Host "This removes the task, not saved network evidence."
        if ((Read-Host "Type REMOVE to continue") -cne 'REMOVE') { exit 1 }
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
        Write-Host "NetGuard autostart removed."
    } else {
        Write-Host "NetGuard autostart is not installed."
    }
    exit 0
}

if (-not (Test-Path $pythonw)) {
    throw 'NetGuard Python environment not found. Run setup-netguard.bat first.'
}
Write-Host 'At your next Windows sign-in NetGuard will start locally.' -ForegroundColor Yellow
Write-Host 'Its authorized private LAN monitor runs only while Windows is awake.'
Write-Host 'Browser windows may be closed. Port 8765 is bound to localhost only.'
Write-Host 'Do not run a second NetGuard server on the same port.'
if ((Read-Host 'Type ENABLE to install Windows sign-in autostart') -cne 'ENABLE') {
    Write-Host 'No change made.'
    exit 1
}
$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$action = New-ScheduledTaskAction -Execute $pythonw -WorkingDirectory $root -Argument '-m netguard.web run --host 127.0.0.1 --port 8765 --interval 10'
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $identity
$principal = New-ScheduledTaskPrincipal -UserId $identity -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -StartWhenAvailable
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Write-Host 'Installed. NetGuard will start at the next user sign-in.' -ForegroundColor Green
Write-Host 'To remove, run this same script with -Remove.'

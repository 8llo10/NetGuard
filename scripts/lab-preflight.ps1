# NetGuard real network lab preflight - Windows PowerShell
# Read-only diagnostics. Never scans a network, changes router settings or exports credentials.
param([switch]$SmokeTest)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$python = Join-Path $root ".venv\Scripts\python.exe"

Write-Host ""
Write-Host "NetGuard | Real LAN Lab Preflight" -ForegroundColor Magenta
Write-Host "This checks local active adapters and IPv4 subnets only."
Write-Host "No packets are sent. No MAC addresses or passwords are collected."
Write-Host ""

if ($SmokeTest) {
    Write-Host "SMOKE TEST PASSED: script parsed and started. No network adapter or live scan checks were performed."
    exit 0
}

if (-not (Test-Path $python)) {
    Write-Host "ERROR: Python environment not found. Run .\scripts\setup-netguard.bat first." -ForegroundColor Red
    exit 2
}

try {
    $adapters = @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' })
} catch {
    Write-Host "ERROR: Cannot read Windows network adapters: $($_.Exception.Message)" -ForegroundColor Red
    exit 3
}

$found = 0
foreach ($adapter in $adapters) {
    $addresses = @(
        Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -and $_.IPAddress -notlike '169.254.*' -and $_.IPAddress -ne '127.0.0.1' }
    )
    foreach ($address in $addresses) {
        $cidr = "$($address.IPAddress)/$($address.PrefixLength)"
        $network = (& $python -c "import ipaddress,sys; print(ipaddress.ip_interface(sys.argv[1]).network)" $cidr 2>&1)
        if ($LASTEXITCODE -ne 0) {
            Write-Host "ERROR: Could not calculate subnet for $($adapter.Name): $network" -ForegroundColor Red
            continue
        }
        $gateway = ''
        try {
            $config = Get-NetIPConfiguration -InterfaceIndex $adapter.ifIndex -ErrorAction SilentlyContinue
            if ($config -and $config.IPv4DefaultGateway) {
                $gateway = (@($config.IPv4DefaultGateway | ForEach-Object { $_.NextHop }) -join ', ')
            }
        } catch {
            $gateway = ''
        }
        if (-not $gateway) { $gateway = '(none; may be a hosted hotspot adapter)' }
        $found += 1
        Write-Host "Adapter: $($adapter.Name)"
        Write-Host "  Interface index:  $($adapter.ifIndex)"
        Write-Host "  IPv4:             $($address.IPAddress)"
        Write-Host "  Prefix length:    /$($address.PrefixLength)"
        Write-Host "  NetGuard network: $($network.ToString().Trim())"
        Write-Host "  Gateway:          $gateway"
        Write-Host ""
    }
}
if ($found -eq 0) {
    Write-Host "No active IPv4 adapters found. Connect the laptop to the test Wi-Fi first." -ForegroundColor Yellow
    exit 1
}
Write-Host "Next: confirm which listed adapter belongs to your TEST Wi-Fi (not the home Wi-Fi)." -ForegroundColor Magenta
Write-Host "In NetGuard Settings use its real IPv4 network and gateway. Never guess the subnet."
Write-Host "The scanner is authorized and launched separately; this script never runs it."

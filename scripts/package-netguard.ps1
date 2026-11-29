# Creates an export of only the NetGuard implementation and documentation.
# Never copies results/, .venv/, Git history, screenshots, or any local secrets.
param(
    [string] $OutputZip = ""
)
$ErrorActionPreference = "Stop"
$sourceRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
if ([string]::IsNullOrWhiteSpace($OutputZip)) {
    $OutputZip = Join-Path (Split-Path -Parent $sourceRoot) "NetGuard-Client-Delivery.zip"
}
$OutputZip = [System.IO.Path]::GetFullPath($OutputZip)
$staging = Join-Path ([System.IO.Path]::GetTempPath()) ("netguard-delivery-" + [guid]::NewGuid().ToString("N"))
$allowed = @('.py', '.md', '.html', '.css', '.js', '.svg', '.bat', '.ps1', '.txt')
$folders = @('scanner', 'netguard', 'scripts', 'docs', 'tests')
$forbidden = @('results', '.venv', '.git', '__pycache__', '.pytest_cache', '.mypy_cache', 'node_modules')

function Assert-SafeSource([string] $filePath) {
    $parts = $filePath.Substring($sourceRoot.Length).TrimStart([char[]]@('\', '/')) -split '[\\/]'
    foreach ($part in $parts) {
        if ($forbidden -contains $part) { return $false }
    }
    return $true
}

try {
    New-Item -ItemType Directory -Path $staging -Force | Out-Null
    foreach ($folder in $folders) {
        $absoluteFolder = Join-Path $sourceRoot $folder
        if (-not (Test-Path -LiteralPath $absoluteFolder -PathType Container)) {
            throw "Required source folder missing: $folder"
        }
        Get-ChildItem -LiteralPath $absoluteFolder -Recurse -File | ForEach-Object {
            $file = $_
            if (-not ($allowed -contains $file.Extension.ToLowerInvariant())) { return }
            if (-not (Assert-SafeSource $file.FullName)) { return }
            $relative = $file.FullName.Substring($sourceRoot.Length).TrimStart([char[]]@('\', '/'))
            $destination = Join-Path $staging $relative
            $parent = Split-Path -Parent $destination
            New-Item -ItemType Directory -Path $parent -Force | Out-Null
            Copy-Item -LiteralPath $file.FullName -Destination $destination -Force
        }
    }
    foreach ($filename in @('requirements.txt', 'README.md')) {
        $original = Join-Path $sourceRoot $filename
        if (-not (Test-Path -LiteralPath $original -PathType Leaf)) {
            throw "Required delivery file missing: $filename"
        }
        Copy-Item -LiteralPath $original -Destination (Join-Path $staging $filename)
    }

    $notes = @'
NetGuard - Client Source Delivery
---------------------------------
This ZIP contains the local Windows application source, tests, scripts and documentation.

FIRST RUN (Windows)
1. Extract the entire archive to a folder.
2. Install Python 3.11+ and Npcap.
3. Run scripts\setup-netguard.bat once and privately create the admin password.
4. Run scripts\start-netguard.bat and keep its window open.
5. On the same PC open http://127.0.0.1:8765 and sign in.
6. Configure the actual authorized Router/Hotspot in Networks, verify the Adapter/CIDR,
   then run an actual scan.

Client documentation: attach NetGuard_Final_Documentation.pdf SEPARATELY.
Hardware test evidence is not included or claimed.
This archive intentionally excludes your private results/, .venv/, .git and credentials.
See docs/CLIENT-HANDOVER-2026-11-29.md for the exact acceptance procedure.
'@
    Set-Content -LiteralPath (Join-Path $staging "READ-FIRST.txt") -Value $notes -Encoding UTF8

    # Do not accidentally overwrite anything inside the tracked source tree.
    $sourcePrefix = $sourceRoot.TrimEnd([char[]]@('\', '/')) + [System.IO.Path]::DirectorySeparatorChar
    if ($OutputZip.StartsWith($sourcePrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Choose a destination outside the NetGuard source folder."
    }
    if (Test-Path -LiteralPath $OutputZip) {
        Remove-Item -LiteralPath $OutputZip -Force
    }
    Compress-Archive -Path (Join-Path $staging '*') -DestinationPath $OutputZip -CompressionLevel Optimal
    if (-not (Test-Path -LiteralPath $OutputZip -PathType Leaf)) {
        throw "Could not create the delivery ZIP."
    }
    Write-Host ""
    Write-Host "Client ZIP created:" -ForegroundColor Green
    Write-Host $OutputZip
    Write-Host ""
    Write-Host "Private results and local credentials were intentionally excluded."
    Write-Host "Send the PDF documentation separately."
}
catch {
    Write-Error $_
    exit 1
}
finally {
    if (Test-Path -LiteralPath $staging) {
        Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue
    }
}

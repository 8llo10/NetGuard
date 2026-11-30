# Creates a minimal runnable NetGuard source archive. Documentation is delivered as a separate PDF.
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
$allowed = @('.py', '.html', '.css', '.js', '.svg', '.bat', '.ps1')
$folders = @('scanner', 'netguard', 'scripts', 'tests')
$forbidden = @('results', 'backups', 'future_work', '.venv', '.git', '__pycache__', '.pytest_cache', '.mypy_cache', 'node_modules')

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
            if ($file.Name -eq 'start-with-mobile-notifications.ps1') { return }
            if (($file.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return }
            if (-not ($allowed -contains $file.Extension.ToLowerInvariant())) { return }
            if (-not (Assert-SafeSource $file.FullName)) { return }
            $relative = $file.FullName.Substring($sourceRoot.Length).TrimStart([char[]]@('\', '/'))
            $destination = Join-Path $staging $relative
            $parent = Split-Path -Parent $destination
            New-Item -ItemType Directory -Path $parent -Force | Out-Null
            Copy-Item -LiteralPath $file.FullName -Destination $destination -Force
        }
    }
    foreach ($filename in @('requirements.txt', 'device_labels.example.json')) {
        $original = Join-Path $sourceRoot $filename
        if (-not (Test-Path -LiteralPath $original -PathType Leaf)) {
            throw "Required source file missing: $filename"
        }
        Copy-Item -LiteralPath $original -Destination (Join-Path $staging $filename)
    }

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

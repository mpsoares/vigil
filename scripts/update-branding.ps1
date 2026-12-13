# Regenerate derived assets from the approved, transparent PNG. Windows + Go required.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$repo = Split-Path $PSScriptRoot -Parent
$assets = Join-Path $repo 'docs/assets/branding'
$source = [System.Drawing.Image]::FromFile((Join-Path $assets 'vigil-logo.png'))
try {
    foreach ($size in @(16, 24, 32, 48, 64, 128, 180, 256, 512)) {
        $bitmap = [System.Drawing.Bitmap]::new($size, $size)
        $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
        try {
            $graphics.CompositingMode = [System.Drawing.Drawing2D.CompositingMode]::SourceCopy
            $graphics.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
            $graphics.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
            $graphics.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
            $graphics.Clear([System.Drawing.Color]::Transparent)
            $graphics.DrawImage($source, 0, 0, $size, $size)
            $bitmap.Save((Join-Path $assets "vigil-$size.png"), [System.Drawing.Imaging.ImageFormat]::Png)
        } finally {
            $graphics.Dispose()
            $bitmap.Dispose()
        }
    }
} finally { $source.Dispose() }

# ICO directory with PNG frames; retains alpha at every Windows icon size.
$sizes = @(16, 24, 32, 48, 64, 128, 256)
$frames = @($sizes | ForEach-Object { ,([IO.File]::ReadAllBytes((Join-Path $assets "vigil-$_.png"))) })
$stream = [IO.File]::Create((Join-Path $assets 'vigil.ico'))
$writer = [IO.BinaryWriter]::new($stream)
try {
    $writer.Write([uint16]0); $writer.Write([uint16]1); $writer.Write([uint16]$sizes.Count)
    $offset = 6 + 16 * $sizes.Count
    for ($i = 0; $i -lt $sizes.Count; $i++) {
        $dimension = if ($sizes[$i] -eq 256) { 0 } else { $sizes[$i] }
        $writer.Write([byte]$dimension); $writer.Write([byte]$dimension)
        $writer.Write([byte]0); $writer.Write([byte]0)
        $writer.Write([uint16]1); $writer.Write([uint16]32)
        $writer.Write([uint32]$frames[$i].Length); $writer.Write([uint32]$offset)
        $offset += $frames[$i].Length
    }
    foreach ($frame in $frames) { $writer.Write([byte[]]$frame) }
} finally { $writer.Dispose(); $stream.Dispose() }

New-Item -ItemType Directory -Force (Join-Path $repo 'internal/branding') | Out-Null
Copy-Item -LiteralPath (Join-Path $assets 'vigil-128.png') -Destination (Join-Path $repo 'internal/branding/logo.png')
Copy-Item -LiteralPath (Join-Path $assets 'vigil-128.png') -Destination (Join-Path $repo 'ci/azure-devops/icon.png')
Copy-Item -LiteralPath (Join-Path $assets 'vigil-128.png') -Destination (Join-Path $repo 'ci/azure-devops/VigilScan/icon.png')
Push-Location $repo
try {
    foreach ($arch in @('amd64', 'arm64')) {
        go run github.com/akavel/rsrc@v0.10.2 -arch $arch -ico docs/assets/branding/vigil.ico -o "cmd/vigil/rsrc_windows_$arch.syso"
        if ($LASTEXITCODE -ne 0) { throw "Windows resource generation failed for $arch" }
    }
} finally { Pop-Location }

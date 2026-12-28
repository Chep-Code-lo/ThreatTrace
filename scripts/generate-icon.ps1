# Original ThreatTrace mark; no external asset download is needed.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$threattraceIconDirectory = Join-Path $PSScriptRoot '..\src-tauri\icons'
[IO.Directory]::CreateDirectory($threattraceIconDirectory) | Out-Null
$threattraceBitmap = [Drawing.Bitmap]::new(256, 256)
$threattraceGraphics = [Drawing.Graphics]::FromImage($threattraceBitmap)
$threattraceGraphics.SmoothingMode = [Drawing.Drawing2D.SmoothingMode]::AntiAlias
# Keep the two desktop assets in sync with the original SVG artwork.
[xml]$mark = Get-Content -Raw -LiteralPath (Join-Path $threattraceIconDirectory 'icon.svg')
$scale = 256.0 / [int]$mark.svg.rect.width
$threattraceGraphics.ScaleTransform($scale, $scale)
$tile = [Drawing.Drawing2D.GraphicsPath]::new()
$brush = [Drawing.SolidBrush]::new([Drawing.ColorTranslator]::FromHtml($mark.svg.rect.fill))
try {
    $size = [int]$mark.svg.rect.width
    $diameter = [int]$mark.svg.rect.rx * 2
    $offset = $size - $diameter
    $tile.AddArc(0,0,$diameter,$diameter,180,90)
    $tile.AddArc($offset,0,$diameter,$diameter,270,90)
    $tile.AddArc($offset,$offset,$diameter,$diameter,0,90)
    $tile.AddArc(0,$offset,$diameter,$diameter,90,90)
    $tile.CloseFigure()
    $threattraceGraphics.FillPath($brush, $tile)
    foreach ($polygon in $mark.svg.polygon) {
        $points = foreach ($pair in ($polygon.points -split ' ')) {
            $x, $y = $pair -split ','
            [Drawing.PointF]::new([int]$x, [int]$y)
        }
        $brush.Color = [Drawing.ColorTranslator]::FromHtml($polygon.fill)
        $threattraceGraphics.FillPolygon($brush, [Drawing.PointF[]]$points)
    }
    $threattracePngPath = Join-Path $threattraceIconDirectory 'icon.png'
    $threattraceBitmap.Save($threattracePngPath, [Drawing.Imaging.ImageFormat]::Png)
} finally {
    $brush.Dispose()
    $tile.Dispose()
    $threattraceGraphics.Dispose()
    $threattraceBitmap.Dispose()
}
$threattracePng = [IO.File]::ReadAllBytes($threattracePngPath)
$threattraceStream = [IO.File]::Create((Join-Path $threattraceIconDirectory 'icon.ico'))
$threattraceWriter = [IO.BinaryWriter]::new($threattraceStream)
try {
    $threattraceWriter.Write([uint16]0); $threattraceWriter.Write([uint16]1); $threattraceWriter.Write([uint16]1)
    $threattraceWriter.Write([byte]0); $threattraceWriter.Write([byte]0); $threattraceWriter.Write([byte]0); $threattraceWriter.Write([byte]0)
    $threattraceWriter.Write([uint16]1); $threattraceWriter.Write([uint16]32)
    $threattraceWriter.Write([uint32]$threattracePng.Length); $threattraceWriter.Write([uint32]22)
    $threattraceWriter.Write($threattracePng)
} finally { $threattraceWriter.Dispose(); $threattraceStream.Dispose() }

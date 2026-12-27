# Original ThreatTrace mark; no external asset download is needed.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$threattraceIconDirectory = Join-Path $PSScriptRoot '..\src-tauri\icons'
[IO.Directory]::CreateDirectory($threattraceIconDirectory) | Out-Null
$threattraceBitmap = [Drawing.Bitmap]::new(256, 256)
$threattraceGraphics = [Drawing.Graphics]::FromImage($threattraceBitmap)
$threattraceGraphics.SmoothingMode = [Drawing.Drawing2D.SmoothingMode]::AntiAlias
$threattraceGraphics.Clear([Drawing.ColorTranslator]::FromHtml('#0B1120'))
$threattracePen = [Drawing.Pen]::new([Drawing.ColorTranslator]::FromHtml('#38BDF8'), 12)
$threattracePen.LineJoin = [Drawing.Drawing2D.LineJoin]::Round
$threattraceShield = [Drawing.PointF[]]@([Drawing.PointF]::new(128,32),[Drawing.PointF]::new(206,65),[Drawing.PointF]::new(193,158),[Drawing.PointF]::new(128,220),[Drawing.PointF]::new(63,158),[Drawing.PointF]::new(50,65))
$threattraceGraphics.DrawPolygon($threattracePen, $threattraceShield)
$threattraceTrace = [Drawing.PointF[]]@([Drawing.PointF]::new(80,128),[Drawing.PointF]::new(104,128),[Drawing.PointF]::new(120,88),[Drawing.PointF]::new(140,166),[Drawing.PointF]::new(158,128),[Drawing.PointF]::new(176,128))
$threattraceGraphics.DrawLines($threattracePen, $threattraceTrace)
$threattracePngPath = Join-Path $threattraceIconDirectory 'icon.png'
$threattraceBitmap.Save($threattracePngPath, [Drawing.Imaging.ImageFormat]::Png)
$threattraceGraphics.Dispose(); $threattracePen.Dispose(); $threattraceBitmap.Dispose()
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

# Generate the two standard WiX dialog bitmaps without external artwork.
param([Parameter(Mandatory)][string]$Out)
Add-Type -AssemblyName System.Drawing
foreach ($kind in 'Dialog','Banner','Icon') {
  $wide = $kind -eq 'Banner'
  $icon = $kind -eq 'Icon'
  $w, $h = if ($icon) { 64,64 } elseif ($wide) {493,58} else {493,312}
  $bmp = [Drawing.Bitmap]::new($w,$h)
  $g = [Drawing.Graphics]::FromImage($bmp)
  $g.SmoothingMode = 'AntiAlias'
  $g.Clear([Drawing.Color]::White)
  $rect = if ($wide -or $icon) { [Drawing.Rectangle]::new(0,0,$w,$h) } else { [Drawing.Rectangle]::new(0,0,156,$h) }
  $brush = [Drawing.Drawing2D.LinearGradientBrush]::new($rect,[Drawing.Color]::FromArgb(12,32,59),[Drawing.Color]::FromArgb(0,111,114),55)
  if (!$wide) { $g.FillRectangle($brush,$rect) }
  $mint = [Drawing.Color]::FromArgb(85,231,199)
  $teal = [Drawing.Color]::FromArgb(0,121,119)
  if ($wide) { $g.TranslateTransform(462,28);$g.ScaleTransform(0.72,0.72) }
  elseif ($icon) { $g.TranslateTransform(32,31) }
  else {
    $net = [Drawing.Pen]::new([Drawing.Color]::FromArgb(65,$mint),1)
    $points = @(@(0,168),@(29,208),@(99,180),@(155,216),@(55,264),@(142,300),@(12,311),@(0,238),@(155,262))
    foreach ($a in $points) {
      foreach ($b in $points) {
        if ([Math]::Abs($a[0]-$b[0])+[Math]::Abs($a[1]-$b[1]) -lt 137) { $g.DrawLine($net,$a[0],$a[1],$b[0],$b[1]) }
      }
      $g.FillEllipse([Drawing.Brushes]::White,($a[0]-2),($a[1]-2),4,4)
    }
    $net.Dispose()
    $font = [Drawing.Font]::new('Segoe UI',20,[Drawing.FontStyle]::Bold,[Drawing.GraphicsUnit]::Pixel)
    $g.DrawString('ZenTrust',$font,[Drawing.Brushes]::White,34,100)
    $font.Dispose()
    $g.TranslateTransform(78,65)
  }
  $ink = if ($wide) { $teal } else { [Drawing.Color]::White }
  $outline = [Drawing.Pen]::new($ink,3)
  $edge = [Drawing.Pen]::new($(if ($wide) {$teal} else {$mint}),2)
  $dot = [Drawing.SolidBrush]::new($ink)
  $g.DrawPolygon($outline,[Drawing.Point[]]@('0,-24','21,-16','19,7','12,17','0,25','-12,17','-19,7','-21,-16'))
  $g.DrawPolygon($edge,[Drawing.Point[]]@('0,-10','10,7','-10,7'))
  foreach ($pt in @(@(0,-10),@(10,7),@(-10,7))) { $g.FillEllipse($dot,($pt[0]-3),($pt[1]-3),6,6) }
  if ($icon) {
    $stream=[IO.File]::Create("$Out\ZenTrust.ico")
    try { [Drawing.Icon]::FromHandle($bmp.GetHicon()).Save($stream) } finally { $stream.Dispose() }
  } else { $bmp.Save("$Out\$kind.bmp",[Drawing.Imaging.ImageFormat]::Bmp) }
  foreach ($item in $outline,$edge,$dot,$brush,$g,$bmp) { $item.Dispose() }
}

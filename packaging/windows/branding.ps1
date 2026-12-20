# Generate the two standard WiX dialog bitmaps without external artwork.
param([Parameter(Mandatory)][string]$Out)
Add-Type -AssemblyName System.Drawing
foreach ($kind in 'Dialog','Banner') {
  $wide = $kind -eq 'Banner'
  $w, $h = if ($wide) {493,58} else {493,312}
  $bmp = [Drawing.Bitmap]::new($w,$h)
  $g = [Drawing.Graphics]::FromImage($bmp)
  $g.SmoothingMode = 'AntiAlias'
  $g.Clear([Drawing.Color]::White)
  $rect = if ($wide) { [Drawing.Rectangle]::new(0,0,$w,$h) } else { [Drawing.Rectangle]::new(0,0,156,$h) }
  $brush = [Drawing.Drawing2D.LinearGradientBrush]::new($rect,[Drawing.Color]::FromArgb(12,32,59),[Drawing.Color]::FromArgb(0,111,114),55)
  if (!$wide) { $g.FillRectangle($brush,$rect) }
  $mint = [Drawing.Color]::FromArgb(85,231,199)
  $teal = [Drawing.Color]::FromArgb(0,121,119)
  if ($wide) { $g.TranslateTransform(462,28);$g.ScaleTransform(0.72,0.72) }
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
  $bmp.Save("$Out\$kind.bmp",[Drawing.Imaging.ImageFormat]::Bmp)
  foreach ($item in $outline,$edge,$dot,$brush,$g,$bmp) { $item.Dispose() }
}

# PNG-compressed icon frames for Explorer, taskbar and notification area.
$frames=@()
$sizes=@(16,20,24,32,40,48,64,128,256)
foreach($size in $sizes){
  $bmp=[Drawing.Bitmap]::new($size,$size)
  $g=[Drawing.Graphics]::FromImage($bmp)
  $g.SmoothingMode='AntiAlias'
  $g.ScaleTransform(($size/64.0),($size/64.0))
  $shape=[Drawing.Drawing2D.GraphicsPath]::new()
  $shape.AddArc(1,1,26,26,180,90)
  $shape.AddArc(37,1,26,26,270,90)
  $shape.AddArc(37,37,26,26,0,90)
  $shape.AddArc(1,37,26,26,90,90)
  $shape.CloseFigure()
  $blue=[Drawing.Drawing2D.LinearGradientBrush]::new([Drawing.Rectangle]::new(1,1,62,62),[Drawing.Color]::FromArgb(0,155,235),[Drawing.Color]::FromArgb(11,53,174),62)
  $g.FillPath($blue,$shape)
  $shield=[Drawing.Drawing2D.GraphicsPath]::new()
  $shield.AddLines([Drawing.Point[]]@('32,9','51,16','51,28'))
  $shield.AddBezier(51,28,51,40,44,49,32,55)
  $shield.AddBezier(32,55,20,49,13,40,13,28)
  $shield.AddLine(13,28,13,16);$shield.CloseFigure()
  $edge=[Drawing.Pen]::new([Drawing.Color]::White,3.6)
  $edge.LineJoin='Round'
  $g.DrawPath($edge,$shield)
  $stroke=[Drawing.Pen]::new([Drawing.Color]::White,4.7)
  $stroke.LineJoin='Round'
  $stroke.StartCap='Round';$stroke.EndCap='Round'
  $g.DrawLines($stroke,[Drawing.Point[]]@('24,23','40,23','24,39','40,39'))
  $accent=[Drawing.SolidBrush]::new([Drawing.Color]::FromArgb(88,244,221))
  $g.FillEllipse($accent,36,35,8,8)
  $buffer=[IO.MemoryStream]::new()
  $bmp.Save($buffer,[Drawing.Imaging.ImageFormat]::Png)
  $frames+=,($buffer.ToArray())
  foreach($item in @($buffer,$stroke,$accent,$edge,$shield,$blue,$shape,$g,$bmp)){$item.Dispose()}
}
$writer=[IO.BinaryWriter]::new([IO.File]::Create("$Out\ZenTrust.ico"))
try{
  $writer.Write([uint16]0);$writer.Write([uint16]1);$writer.Write([uint16]$sizes.Count)
  $start=6+16*$sizes.Count
  for($i=0;$i -lt $sizes.Count;$i++){
    $writer.Write([byte]($sizes[$i]%256));$writer.Write([byte]($sizes[$i]%256))
    $writer.Write([uint16]0);$writer.Write([uint16]1);$writer.Write([uint16]32)
    $writer.Write([int]$frames[$i].Length);$writer.Write([int]$start)
    $start+=$frames[$i].Length
  }
  foreach($frame in $frames){$writer.Write([byte[]]$frame)}
}finally{$writer.Dispose()}

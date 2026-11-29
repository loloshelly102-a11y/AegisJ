param([string]$Path = "$env:TEMP\gui-snap.png")

Add-Type -AssemblyName System.Drawing
$bitmap = [System.Drawing.Bitmap]::FromFile($Path)
Write-Output ("size={0}x{1}" -f $bitmap.Width, $bitmap.Height)

function Pixel([int]$x, [int]$y) {
    $c = $bitmap.GetPixel($x, $y)
    return ("#{0:X2}{1:X2}{2:X2}" -f $c.R, $c.G, $c.B)
}

Write-Output ("corner      = " + (Pixel 3 3))
Write-Output ("titlebar    = " + (Pixel 400 22))
Write-Output ("input card  = " + (Pixel 320 210))
Write-Output ("config card = " + (Pixel 320 430))
Write-Output ("console     = " + (Pixel 900 300))
Write-Output ("footer      = " + (Pixel 200 758))

$set = New-Object 'System.Collections.Generic.HashSet[int]'
for ($y = 0; $y -lt $bitmap.Height; $y += 5) {
    for ($x = 0; $x -lt $bitmap.Width; $x += 5) {
        [void]$set.Add($bitmap.GetPixel($x, $y).ToArgb())
    }
}
Write-Output ("distinct(sampled) = " + $set.Count)

# A crude "is there text" probe: count very light pixels (the palette's text is #E6EAF2).
$light = 0
for ($y = 0; $y -lt $bitmap.Height; $y += 2) {
    for ($x = 0; $x -lt $bitmap.Width; $x += 2) {
        $c = $bitmap.GetPixel($x, $y)
        if ($c.R -gt 190 -and $c.G -gt 195 -and $c.B -gt 200) { $light++ }
    }
}
Write-Output ("light pixels (text) = " + $light)

$bitmap.Dispose()

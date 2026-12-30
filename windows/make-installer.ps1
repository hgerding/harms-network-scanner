# Makes the installer (.msi) from the folder that make-zip.ps1 made, so run that one first.
# Needs WiX Toolset 3.14.1, which is free:  winget install WiXToolset.WiXToolset --version 3.14.1.8722
# Run it in PowerShell:  powershell -ExecutionPolicy Bypass -File windows\make-installer.ps1
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
$name = 'harms-network-scanner'
$version = [regex]::Match((Get-Content Cargo.toml -Raw), '(?m)^version = "(.+?)"').Groups[1].Value
$here = (Get-Location).ProviderPath
$files = "$here\target\zip\$name"
if (-not (Test-Path "$files\$name.exe")) { throw 'Run windows\make-zip.ps1 first.' }
$made = @(& "$files\$name.exe" --version)[0]
if ($made -ne "$name $version") { throw "The program there is '$made', not $version. Run windows\make-zip.ps1 again." }

$wix = @("$env:WIX\bin", "${env:ProgramFiles(x86)}\WiX Toolset v3.14\bin") | Where-Object { Test-Path "$_\candle.exe" } |
    Select-Object -First 1
if (-not $wix) { throw 'WiX Toolset 3.14 is missing. The first lines of this script say how to get it.' }

$drafts = "$here\target\installer"
New-Item $drafts -ItemType Directory -Force | Out-Null
# WiX wants this file for a page that the installer leaves out.
Set-Content "$drafts\license.rtf" '{\rtf1 GNU Affero General Public License, version 3 or later}' -Encoding ASCII
# The logo for the pages of the installer: on the left of the first and last one, and at the top of the others.
Add-Type -AssemblyName System.Drawing
$logo = [Drawing.Image]::FromFile("$here\logo\logo.png")
foreach ($page in @('dialog', 493, 312, 164, 18, 92, 128), @('banner', 493, 58, 0, 439, 6, 46)) {
    $file, $width, $height, $panel, $left, $top, $size = $page
    $image = New-Object Drawing.Bitmap $width, $height, ([Drawing.Imaging.PixelFormat]::Format24bppRgb)
    $draw = [Drawing.Graphics]::FromImage($image)
    $draw.Clear([Drawing.Color]::White)
    $draw.InterpolationMode = 'HighQualityBicubic'
    $green = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(221, 235, 230))
    $draw.FillRectangle($green, 0, 0, $panel, $height)
    $draw.DrawImage($logo, $left, $top, $size, $size)
    $draw.Dispose()
    $image.Save("$drafts\$file.bmp", [Drawing.Imaging.ImageFormat]::Bmp)
}
$msi = "$here\target\$name-$version-windows.msi"
& "$wix\candle.exe" -nologo -arch x64 "-dVersion=$version" "-dFiles=$files" "-dLogo=$here\logo\logo.ico" `
    "-dDrafts=$drafts" -out "$drafts\installer.wixobj" windows\installer.wxs
if ($LASTEXITCODE -ne 0) { throw 'candle.exe stopped, so there is no installer.' }
# -spdb: no extra file with the names of your own folders.
# -sice: these two checks are about shortcuts for a single person, and here they are for everybody.
& "$wix\light.exe" -nologo -spdb -sice:ICE43 -sice:ICE57 -ext WixUIExtension -cultures:en-us -out $msi "$drafts\installer.wixobj"
if ($LASTEXITCODE -ne 0) { throw 'light.exe stopped, so there is no installer.' }

$bytes = [IO.File]::ReadAllBytes($msi)
foreach ($encoding in [Text.Encoding]::GetEncoding(28591), [Text.Encoding]::Unicode) {
    if ($encoding.GetString($bytes).IndexOf($env:USERPROFILE, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
        throw 'The installer contains the name of your own folder. Do not share it.'
    }
}
# The checksum, by which people can see that they got this very file. README.md says how.
$sum = (Get-FileHash $msi -Algorithm SHA256).Hash.ToLower()
[IO.File]::WriteAllText("$msi.sha256", "$sum  $(Split-Path $msi -Leaf)`n")
Write-Output $msi "$msi.sha256"

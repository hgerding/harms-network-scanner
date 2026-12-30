# Installs, updates, uses and removes the installer that make-installer.ps1 made. For the test computers of
# GitHub, not for your own: it removes the installed program, and it needs an administrator.
#   powershell -ExecutionPolicy Bypass -File windows\installer-test.ps1 <folder for pictures>
param([string]$Pictures = 'pictures')
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
New-Item $Pictures -ItemType Directory -Force | Out-Null
$Pictures = (Resolve-Path $Pictures).ProviderPath
$name = "Harm's Network Scanner"
$version = [regex]::Match((Get-Content Cargo.toml -Raw), '(?m)^version = "(.+?)"').Groups[1].Value
$msi = (Resolve-Path "target\harms-network-scanner-$version-windows.msi").ProviderPath
$folder = "$env:ProgramFiles\$name"
$program = "$folder\harms-network-scanner.exe"
$start = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\$name.lnk"
$desktop = "$env:PUBLIC\Desktop\$name.lnk"

function Check([bool]$good, [string]$what) { if ($good) { "ok   $what" } else { throw "NOT: $what" } }
function Install([string]$arguments, [int[]]$good = @(0)) {
    $log = "$env:TEMP\msi.log"
    $done = Start-Process msiexec "$arguments /l*v `"$log`"" -Wait -PassThru
    if ($good -notcontains $done.ExitCode) {
        Get-Content $log -Tail 60
        throw "msiexec $arguments ended with $($done.ExitCode)"
    }
    "msiexec $arguments ended with $($done.ExitCode)"
}
function Entries { @(Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\* | Where-Object DisplayName -eq $name) }
function InPath { @([Environment]::GetEnvironmentVariable('Path', 'Machine').Split(';') | Where-Object { $_.TrimEnd('\') -eq $folder }).Count }

# An older version, with another text in one file, to update from.
$wix = "$env:WIX\bin"
$old = "$env:TEMP\old"
Copy-Item target\zip\harms-network-scanner $old -Recurse
Set-Content "$old\LICENSE.txt" 'old'
& "$wix\candle.exe" -nologo -arch x64 "-dVersion=0.0.1" "-dFiles=$old" "-dLogo=logo\logo.ico" "-dDrafts=target\installer" -out "$old\old.wixobj" windows\installer.wxs
& "$wix\light.exe" -nologo -spdb -sval -ext WixUIExtension -out "$old\old.msi" "$old\old.wixobj"
if ($LASTEXITCODE -ne 0) { throw 'The older version for the test could not be made.' }

$before = [Environment]::GetEnvironmentVariable('Path', 'Machine')
Install "/i `"$old\old.msi`" /qn DESKTOP=1"
Check ((Get-Content "$folder\LICENSE.txt") -eq 'old') 'the older version is installed'
Check (Test-Path $desktop) 'DESKTOP=1 makes a shortcut on the desktop'

Install "/i `"$msi`" /qn"
Check ((Get-Content "$folder\LICENSE.txt" -Raw) -match 'AFFERO') 'the update replaced the files'
$entries = @(Entries)
Check ($entries.Count -eq 1 -and $entries[0].DisplayVersion -eq $version) "Windows lists it once, as $version"
Check (Test-Path $start) 'it is in the Start menu'
Check (Test-Path $desktop) 'the shortcut on the desktop stays after the update'
Check ((InPath) -eq 1) 'its folder is in PATH once'
$target = (New-Object -ComObject WScript.Shell).CreateShortcut($start).TargetPath
Check ($target -eq $program) "the Start menu opens $target"
$env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine')
$said = @(harms-network-scanner --version)[0]
Check ($said -eq "harms-network-scanner $version") "a new terminal knows it: $said"
harms-network-scanner --data-dir "$env:TEMP\installed" scan 127.0.0.1 -p 445 -q
Check ($LASTEXITCODE -eq 0) 'it scans'

# An older one must not replace it.
Install "/i `"$old\old.msi`" /qn" @(1603)
Check (@(Entries)[0].DisplayVersion -eq $version) 'an older version does not replace it'

# Remove it while its window is open: 3010 means that Windows finishes after a restart.
$open = Start-Process $program -PassThru
Start-Sleep 8
Install "/x `"$msi`" /qn /norestart" @(0, 3010)
if (-not $open.HasExited) { Stop-Process $open }
Start-Sleep 2
Check (@(Entries).Count -eq 0) 'Windows does not list it any more'
Check (-not (Test-Path $start) -and -not (Test-Path $desktop)) 'its shortcuts are gone'
Check (-not (Test-Path "$folder\LICENSE.txt")) 'its files are gone'
Check ([Environment]::GetEnvironmentVariable('Path', 'Machine') -eq $before) 'PATH is as it was before'

# The pages, as somebody sees them who double-clicks the file.
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$shell = New-Object -ComObject WScript.Shell
function Picture([string]$file) {
    $size = [Windows.Forms.Screen]::PrimaryScreen.Bounds
    $image = New-Object Drawing.Bitmap $size.Width, $size.Height
    [Drawing.Graphics]::FromImage($image).CopyFromScreen(0, 0, 0, 0, $image.Size)
    $image.Save("$Pictures\$file.png")
}
$setup = Start-Process msiexec "/i `"$msi`"" -PassThru
foreach ($page in '1-welcome', '2-folder', '3-ready', '4-finish') {
    if ($page -eq '4-finish') {
        for ($i = 0; $i -lt 60 -and -not (Entries); $i++) { Start-Sleep 1 }
    }
    Start-Sleep 6
    [void]$shell.AppActivate("$name Setup")
    Start-Sleep 1
    Picture "installer-$page"
    $shell.SendKeys('{ENTER}')
}
Start-Sleep 12
Picture 'installer-5-started'
Check ($setup.HasExited) 'the installer closed after the last page'
$running = @(Get-Process harms-network-scanner -ErrorAction SilentlyContinue)
Check ($running.Count -eq 1) 'the last page started the program'
$running | Stop-Process
Start-Sleep 2
Install "/x `"$msi`" /qn" @(0, 3010)
Check (@(Entries).Count -eq 0) 'removed again'

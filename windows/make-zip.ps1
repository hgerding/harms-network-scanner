# Makes a zip with the finished program for other Windows computers. They need nothing else: no Rust,
# no Visual C++ package. Nothing about this computer, such as your name in a folder, is left in it.
# Run it in PowerShell:  powershell -ExecutionPolicy Bypass -File windows\make-zip.ps1
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
$name = 'harms-network-scanner'
$version = [regex]::Match((Get-Content Cargo.toml -Raw), '(?m)^version = "(.+?)"').Groups[1].Value
$here = (Get-Location).ProviderPath
$own = $env:USERPROFILE

# In a folder of its own, because these options would make cargo compile everything anew each time.
$before = $env:CARGO_ENCODED_RUSTFLAGS
$env:CARGO_ENCODED_RUSTFLAGS = @(
    '-Ctarget-feature=+crt-static', "--remap-path-prefix=$own=home", "--remap-path-prefix=$here=$name"
) -join [char]0x1f
try { cargo build --release --locked --target-dir target\zip } finally { $env:CARGO_ENCODED_RUSTFLAGS = $before }
if ($LASTEXITCODE -ne 0) { throw 'The program did not compile, so there is no zip.' }

$program = "$here\target\zip\release\$name.exe"
$text = [Text.Encoding]::GetEncoding(28591).GetString([IO.File]::ReadAllBytes($program))
foreach ($part in $own, $own.Replace('\', '/'), $here, 'VCRUNTIME140') {
    if ($text.IndexOf($part, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
        throw "The program still contains '$part', so there is no zip."
    }
}

$folder = "$here\target\zip\$name"
if (Test-Path $folder) { Remove-Item $folder -Recurse }
New-Item $folder -ItemType Directory | Out-Null
Copy-Item $program $folder
Copy-Item LICENSE "$folder\LICENSE.txt"
Copy-Item CRATES.md "$folder\CRATES.txt"
@"
Harm's Network Scanner $version

Unpack this folder anywhere and double-click $name.exe. Nothing is installed.

Windows may say that it protected your PC, because the program is not signed by
a company that Windows knows. If you trust the person who sent it, choose
"More info" and then "Run anyway".

The window needs Microsoft's WebView2, which Windows 11 has and Windows 10
nearly always. If no window opens, get it from
https://developer.microsoft.com/microsoft-edge/webview2/

Scan only networks you own or have written permission to test.

This is free software under the GNU Affero General Public License, version 3 or
later (LICENSE.txt), without any warranty. The source code is at
https://github.com/hgerding/$name
"@ -replace "`r?`n", "`r`n" | Set-Content "$folder\README.txt" -Encoding ASCII

$zip = "$here\target\$name-$version-windows.zip"
if (Test-Path $zip) { Remove-Item $zip }
Compress-Archive $folder $zip
# The checksum, by which people can see that they got this very file. README.md says how.
$sum = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
[IO.File]::WriteAllText("$zip.sha256", "$sum  $(Split-Path $zip -Leaf)`n")
Write-Output $zip "$zip.sha256"

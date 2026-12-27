# Opens the window, visits every page with the keyboard and saves a picture of each. Fails if the
# window does not open, dies on the way, or does not close when asked.
param([string]$Program, [string]$Folder)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class Native {
    [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr window, IntPtr dc, uint how);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr window, out Rect area);
    [DllImport("user32.dll")] public static extern IntPtr SendMessage(IntPtr window, uint what, IntPtr w, IntPtr l);
    [DllImport("user32.dll")] public static extern IntPtr GetDlgItem(IntPtr window, int id);
    public struct Rect { public int Left, Top, Right, Bottom; }
}
'@
New-Item -ItemType Directory -Force $Folder | Out-Null
$data = Join-Path ([IO.Path]::GetTempPath()) "window-$PID"
$run = Start-Process -PassThru (Resolve-Path $Program) -ArgumentList '--data-dir', $data
for ($i = 0; $i -lt 50 -and $run.MainWindowHandle -eq 0; $i++) { Start-Sleep -Milliseconds 200; $run.Refresh() }
if ($run.HasExited -or $run.MainWindowHandle -eq 0) { throw 'The window did not open.' }
$window = $run.MainWindowHandle
$pages = 'scan', 'history', 'profiles', 'adapters', 'settings', 'guide'
for ($page = 0; $page -lt $pages.Count; $page++) {
    # The menu items are buttons, and this is the message of a press.
    $id = 100 + $page
    [Native]::SendMessage($window, 0x111, [IntPtr]$id, [Native]::GetDlgItem($window, $id)) | Out-Null
    Start-Sleep -Milliseconds 700
    $run.Refresh()
    if ($run.HasExited) { throw "The program ended on the page $($pages[$page])." }
    $area = New-Object Native+Rect
    [Native]::GetWindowRect($window, [ref]$area) | Out-Null
    $picture = New-Object Drawing.Bitmap ($area.Right - $area.Left), ($area.Bottom - $area.Top)
    $graphics = [Drawing.Graphics]::FromImage($picture)
    $dc = $graphics.GetHdc()
    [Native]::PrintWindow($window, $dc, 2) | Out-Null
    $graphics.ReleaseHdc($dc)
    $picture.Save((Join-Path (Resolve-Path $Folder) "$($pages[$page]).png"))
}
$run.CloseMainWindow() | Out-Null
if (-not $run.WaitForExit(5000)) { $run.Kill(); throw 'The window did not close.' }
if ($run.ExitCode -ne 0) { throw "The program ended with $($run.ExitCode)." }
